import json
import os
import pathlib
import platform
import shutil
import signal
import socket
import subprocess
import sys
import time
from collections import Counter

import pytest

from conftest import has_ipv6


def own_addresses():
    """This machine's addresses on real interfaces, reachable without isolation."""
    for family, target in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
        if family == socket.AF_INET6 and not has_ipv6():
            continue
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            if s.connect_ex((target, 9)) == 0 and not s.getsockname()[0].startswith(("127.", "::1", "fe80")):
                yield family, s.getsockname()[0]


def test_nothing_reaches_the_outside(tool):
    """A real listener outside: reached without isolation, not reached with it."""
    addresses = list(own_addresses())
    assert addresses, "needs a non-loopback address to test against"
    for family, ip in addresses:
        with socket.create_server((ip, 0), family=family) as server:
            server.settimeout(1)
            port = server.getsockname()[1]
            code = f"import socket\ntry: socket.create_connection(({ip!r}, {port}), 2)\nexcept OSError as e: print(e)"
            subprocess.run([sys.executable, "-c", code], check=True)
            server.accept()[0].close()  # the control; raises if nothing came
            r = tool.python("update", code)
            assert "unreachable" in r.out
            with pytest.raises(TimeoutError):
                server.accept()
            assert len(r.lock) == 1 and r.lock[0].endswith(f":{port}")


def test_host_files_are_untouched(tool):
    files = [p for p in map(pathlib.Path, ("/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf")) if p.exists()]
    before = [(p.read_bytes(), p.stat().st_ino) for p in files]
    r = tool("init", "cat", "/etc/resolv.conf")
    assert "127.0.0.53" in r.out and "search ." in r.out
    assert [(p.read_bytes(), p.stat().st_ino) for p in files] == before


def test_identity_environment_and_signals_are_kept(tool):
    show = """
import os, re
print(os.getuid(), os.getgid(), os.getcwd(), oct(os.umask(0)))
print([int(m, 16) & 0x7fffffff for m in re.findall(r"Sig(?:Blk|Ign):\\s*(\\w+)", open("/proc/self/status").read())])
print(sorted(e for e in open("/proc/self/environ").read().split("\\0") if not e.startswith(("_=", "SHLVL="))))
"""
    env = {"ODD": "a b\n=c", "LD_LIBRARY_PATH": "/opt/x"}
    old = os.umask(0o027)
    try:
        want = subprocess.run([sys.executable, "-c", show], cwd=tool.dir, env={**os.environ, **env},
                              capture_output=True, text=True, stdin=subprocess.DEVNULL).stdout
        got = tool.python("init", show, env=env).out
    finally:
        os.umask(old)
    assert got.splitlines() == want.splitlines()


@pytest.mark.parametrize("files", [300, 3000])
def test_resource_limits_are_kept(tool, files):
    import resource
    hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    if hard != resource.RLIM_INFINITY and hard < 3000:
        pytest.skip("the hard limit is too low")
    limits = f"ulimit -Sn {files}; ulimit -Sc 0; "
    show = "ulimit -Sa; ulimit -Ha"
    want = subprocess.run(["bash", "-c", limits + show], capture_output=True, text=True, check=True).stdout
    got = subprocess.run(["bash", "-c", limits + 'exec "$@"', "bash", *tool.args("init", "bash", "-c", show)],
                         cwd=tool.dir, capture_output=True, text=True).stdout
    assert str(files) in want and got.splitlines() == want.splitlines()


def test_command_has_no_privileges_over_the_namespace(tool):
    r = tool("init", "sh", "-c", "grep -E 'CapEff|NoNewPrivs' /proc/self/status; ip link set lo down 2>&1; umount /proc 2>&1; true")
    if os.getuid():
        assert "CapEff:\t0000000000000000" in r.out
    assert "NoNewPrivs:\t1" in r.out
    assert "not permitted" in r.out.lower() or "must be superuser" in r.out


@pytest.mark.skipif(subprocess.run("sudo -n true", shell=True, capture_output=True).returncode != 0,
                    reason="needs passwordless sudo")
def test_root_caller_cannot_undo_the_isolation(tool):
    script = "id -u; umount /proc && echo ESCAPED; ip link set lo down && echo ESCAPED; curl -s http://root.example.com; true"
    r = subprocess.run(["sudo", "-n", *tool.args("init", "sh", "-c", script)], cwd=tool.dir, capture_output=True, text=True)
    assert (r.returncode, r.stdout) == (0, "0\n"), r.stderr
    assert tool.entries() == ["root.example.com:80"]


def failing_unshare(tmp_path, failures):
    """Put an unshare in front that fails this many times per method, then works.

    Returns the environment to use, and a function giving the calls per method.
    """
    fake, log = tmp_path / "bin", tmp_path / "calls"
    fake.mkdir()
    log.touch()
    (fake / "unshare").write_text(f"""#!/bin/sh
case " $* " in *" --user "*) method=userns;; *) method=sudo;; esac
echo $method >> '{log}'
[ "$(grep -c $method '{log}')" -gt {failures} ] && exec '{shutil.which("unshare")}' "$@"
echo 'no namespaces today' >&2
exit 7
""")
    (fake / "unshare").chmod(0o755)
    return {"PATH": f"{fake}:{os.environ['PATH']}", "MY_TOKEN": "hunter2"}, lambda: Counter(log.read_text().split())


def check_details(text):
    for part in (f"Python {platform.python_version()}, kernel {platform.release()}", "isolation method: ",
                 "failed while: creating the namespaces", "exit code: 7", "stderr: no namespaces today"):
        assert part in text


def test_rehearsal_that_fails_once_is_retried_with_a_warning(tool, tmp_path):
    env, calls = failing_unshare(tmp_path, 1)
    r = tool("init", "sh", "-c", "echo x >> ran", env=env)
    assert r.code == 0 and r.lock == [], r.err
    assert r.err.count("warning: the isolation rehearsal failed") == 1
    check_details(r.err)
    assert "MY_TOKEN" not in r.err and "hunter2" not in r.err
    assert (tool.dir / "ran").read_text() == "x\n", "the command ran once"
    assert max(calls().values()) == 3, "two rehearsals and the command"


def test_rehearsal_that_fails_twice_never_runs_the_command(tool, tmp_path):
    env, calls = failing_unshare(tmp_path, 99)
    r = tool("init", "touch", "ran", env=env)
    assert r.code == 2 and not (tool.dir / "ran").exists() and r.lock is None
    first, second = r.err.split("failed twice, so the command was not run")
    assert first.count("warning: the isolation rehearsal failed") == 1
    check_details(first)
    check_details(second)
    assert "MY_TOKEN" not in r.err and "hunter2" not in r.err
    assert set(calls().values()) == {2}, "one retry, no more"


def test_unshare_that_isolates_nothing_is_caught(tool, tmp_path):
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "unshare").write_text('#!/bin/sh\nwhile [ "$1" != -- ]; do shift; done; shift; exec "$@"\n')
    (fake / "unshare").chmod(0o755)
    r = tool("init", "touch", "ran", env={"PATH": f"{fake}:{os.environ['PATH']}"})
    assert r.code == 2 and "still in the host" in r.err
    assert "failed while: setting up the isolation" in r.err and "exit code: 2" in r.err
    assert not (tool.dir / "ran").exists()


def running(marker):
    return subprocess.run(["pgrep", "-f", f"^sleep {marker}$"], capture_output=True, text=True).stdout.split()


def gone(marker, within=5):
    end = time.monotonic() + within
    while time.monotonic() < end:
        if not running(marker):
            return True
        time.sleep(0.05)
    return False


def marker():
    return f"{os.getpid()}{time.monotonic_ns() % 10**8}"


def test_leftover_processes_are_killed_when_the_command_exits(tool):
    m = marker()
    start = time.monotonic()
    # One plain background process, and one daemon in its own session.
    r = tool("init", "sh", "-c", f"sleep {m} & setsid sleep {m} & sleep 0.3; pgrep -fc '^sleep {m}$'; exit 7")
    assert r.out.strip() == "2", "control: both were running"
    assert time.monotonic() - start < 20
    assert r.code == 3 and "exit code 7" in r.err
    assert "left running: sleep, sleep" in r.err
    assert gone(m)


def test_timeout_kills_everything(tool):
    m = marker()
    tool.lock()
    start = time.monotonic()
    r = tool("run", "sh", "-c", f"sleep {m} & exec sleep {m}", options=["--timeout", "1"])
    assert 1 <= time.monotonic() - start < 20
    assert r.code == 3 and "timed out after 1 s" in r.err
    assert gone(m)


def test_timeout_still_reports_new_destinations(tool):
    tool.lock()
    r = tool("run", "sh", "-c", "curl -s http://early.example.com; sleep 60", options=["--timeout", "2"])
    assert r.code == 1 and "early.example.com:80" in r.err


def test_timeout_does_not_write_a_partial_lockfile(tool):
    r = tool("init", "sleep", "60", options=["--timeout", "0.5"])
    assert r.code == 3 and r.lock is None


@pytest.mark.parametrize("sig", [signal.SIGKILL, signal.SIGTERM])
def test_killing_airgap_lock_kills_the_command(tool, sig):
    m = marker()
    p = subprocess.Popen(tool.args("init", "sleep", m), cwd=tool.dir, stderr=subprocess.DEVNULL)
    end = time.monotonic() + 15
    while not running(m) and time.monotonic() < end:
        time.sleep(0.05)
    assert running(m), "control: the command was running"
    p.send_signal(sig)
    assert p.wait(15) == (2 if sig == signal.SIGTERM else -signal.SIGKILL)
    assert gone(m)


def status(pid):
    """(name, state, parent) of a process, or None if it is gone."""
    try:
        text = pathlib.Path(f"/proc/{pid}/status").read_text()
    except (FileNotFoundError, ProcessLookupError):
        return None
    fields = dict(line.split(":\t", 1) for line in text.splitlines() if ":\t" in line)
    return fields["Name"], fields["State"][0], int(fields["PPid"])


def below(ancestor):
    """{pid: (name, state, parent)} of everything under a process."""
    everything = {int(p): s for p in os.listdir("/proc") if p.isdigit() and (s := status(p))}
    found = {ancestor}
    while more := {p for p, s in everything.items() if s[2] in found} - found:
        found |= more
    return {p: everything[p] for p in found if p in everything}


def wait_for(condition, what, within=20):
    end = time.monotonic() + within
    while time.monotonic() < end:
        if result := condition():
            return result
        time.sleep(0.01)
    pytest.fail(f"control: {what}")


def send(pid, name):
    """Signal a process, which belongs to root if the namespaces were made with sudo."""
    root = pathlib.Path(f"/proc/{pid}").stat().st_uid == 0 and os.getuid() != 0
    subprocess.run([*(["sudo", "-n"] if root else []), "kill", f"-{name}", str(pid)], check=True)


# The command stops its own tracer. Killing the command then leaves strace
# behind, which airgap-lock waits for but can't stop.
STOP_TRACER = "kill -STOP $(pgrep -x strace); sleep 60"


def test_process_that_cannot_be_stopped_is_an_error(tool):
    tool.lock()
    start = time.monotonic()
    r = tool("run", "sh", "-c", STOP_TRACER, options=["--timeout", "2"])
    assert r.code == 2 and "could not be stopped" in r.err
    assert "warning:" not in r.err, "the rehearsal was fine, and the command is not retried"
    assert time.monotonic() - start < 20


def test_stall_during_cleanup_with_nothing_left_passes(tool):
    """Pause PID 1 until its time limit is over, and let the rest exit meanwhile."""
    tool.lock()
    p = subprocess.Popen(tool.args("run", "sh", "-c", STOP_TRACER, options=["--timeout", "3"]), cwd=tool.dir,
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    strace, init = wait_for(lambda: next(((pid, s[2]) for pid, s in below(p.pid).items() if s[:2] == ("strace", "T")), None),
                            "the command stopped strace")
    config = json.loads(pathlib.Path(f"/proc/{init}/cmdline").read_text().split("\0")[-2])
    step = pathlib.Path(config["dir"], "step")
    wait_for(lambda: step.read_text().startswith("stopping"), "cleanup has begun")
    send(init, "STOP")
    wait_for(lambda: status(init)[1] == "T", "PID 1 is paused")
    for pid in below(init).keys() - {init, strace}:
        send(pid, "KILL")  # in case PID 1 was paused before it got to this
    send(strace, "CONT")
    wait_for(lambda: status(strace)[1] == "Z", "strace has exited")
    time.sleep(5.5)
    send(init, "CONT")
    _, err = p.communicate(timeout=20)
    assert p.returncode == 3 and "timed out after 3 s" in err, err
    assert "could not be stopped" not in err


def test_a_command_that_kills_its_tracer_is_an_error(tool):
    tool.lock()
    r = tool("run", "sh", "-c", "echo x >> ran; kill -9 -1; exit 0")
    assert r.code == 2 and "incomplete" in r.err
    assert (tool.dir / "ran").read_text() == "x\n", "the command itself is never retried"
