"""Launch a command in isolation and collect what it tried to reach.

launcher (you) -> [sudo] unshare -> inner.py (PID 1, privileged only inside
the namespaces) -> strace and the command (both you)
"""
import json
import os
import platform
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
from typing import NamedTuple

from airgap_lock import sockets, trace

BOOT = "import sys; sys.path.append(sys.argv.pop(1)); from airgap_lock.inner import main; main()"


LIMITS = sorted({v for k, v in vars(resource).items() if k.startswith("RLIMIT_")})
SIGNALS = (signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGHUP)


class IsolationError(Exception):
    """step, code and stderr say where a run failed, as far as that is known."""
    def __init__(self, message, step="", code=None, stderr=""):
        super().__init__(message)
        self.step, self.code, self.stderr = step, code, stderr


class Interrupted(Exception):
    pass


class Result(NamedTuple):
    code: int | None  # None when it timed out; negative for a signal
    timed_out: bool
    leftovers: list
    seen: dict  # Destination -> process names
    blocked: dict  # path of a blocked host socket it tried -> process names


def find_tools():
    path = os.environ.get("PATH", os.defpath) + ":/usr/sbin:/sbin"
    tools = {t: shutil.which(t, path=path) for t in ("strace", "unshare", "ip")}
    missing = [t for t, p in tools.items() if not p]
    if missing:
        raise IsolationError(f"not installed: {', '.join(missing)}")
    return tools


def command_line(method, cfg, tools):
    python = [sys.executable, "-I", "-c", BOOT, os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
              json.dumps(cfg)]
    ns = [tools["unshare"], "--net", "--mount", "--pid", "--fork", "--kill-child"]
    if method == "userns":
        return [*ns, "--user", "--map-current-user", "--keep-caps", "--", *python]
    # sudo drops LD_LIBRARY_PATH, which a Python from setup-python may need.
    lib = os.environ.get("LD_LIBRARY_PATH")
    return ["sudo", "-n", "--", *ns, "--", *(["env", f"LD_LIBRARY_PATH={lib}"] if lib else []), *python]


def may_ping():
    """Whether the host lets this user open ICMP sockets, as most systems do."""
    try:
        with open("/proc/sys/net/ipv4/ping_group_range") as f:
            low, high = map(int, f.read().split())
    except (OSError, ValueError):
        return False
    return any(low <= g <= high for g in (os.getgid(), *os.getgroups()))


def original_environ():
    """The environment as we received it, before Python's own locale changes."""
    with open("/proc/self/environ", "rb") as f:
        return dict(e.split(b"=", 1) for e in f.read().split(b"\0") if b"=" in e)


def attempt(method, cmd, timeout, tools, allowed=(), quiet=False):
    """One isolated run. Raises IsolationError if the command wasn't fully traced."""
    umask = os.umask(0o077)
    os.umask(umask)
    with tempfile.TemporaryDirectory(prefix="airgap-lock-", ignore_cleanup_errors=True) as d:
        alive, log = os.path.join(d, "alive"), os.path.join(d, "trace")
        os.mkfifo(alive, 0o600)
        os.close(os.open(log, os.O_CREAT | os.O_WRONLY, 0o600))
        with open(os.path.join(d, "step"), "w") as f:
            f.write("creating the namespaces")  # inner.py takes over from here
        keep = os.open(alive, os.O_RDWR | os.O_CLOEXEC)
        cfg = dict(dir=d, cmd=cmd, method=method, timeout=timeout, launcher=os.getpid(), umask=umask,
                   uid=os.getuid(), gid=os.getgid(), groups=os.getgroups(), strace=tools["strace"], ip=tools["ip"],
                   ping=may_ping(),
                   limits=[(n, *resource.getrlimit(n)) for n in LIMITS], sockets=sockets.listed(), allowed=[os.path.abspath(p) for p in allowed],
                   signals=SIGNALS, ignored=[s for s in SIGNALS if signal.getsignal(s) == signal.SIG_IGN],
                   host_ns={n: os.stat(f"/proc/self/ns/{n}").st_ino for n in ("net", "mnt", "pid")})
        pipes = dict(stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE) if quiet else {}
        try:
            proc = subprocess.Popen(command_line(method, cfg, tools), env=original_environ(), **pipes)
        except OSError as e:
            os.close(keep)
            raise IsolationError(str(e), "creating the namespaces") from None
        try:
            _, err = proc.communicate()
        except BaseException:
            os.close(keep)  # PID 1 inside notices and takes everything down
            keep = None
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                pass
            raise
        finally:
            if keep is not None:
                os.close(keep)
        err = (err or b"").decode(errors="replace").strip()
        try:
            with open(os.path.join(d, "result.json")) as f:
                r = json.load(f)
        except FileNotFoundError:
            with open(os.path.join(d, "step")) as f:
                step = f.read()
            raise IsolationError(err or "no result from the isolated run", step, proc.returncode, err) from None
        with open(log, errors="replace") as f:
            seen, paths, started, complete = trace.parse(f, r["names"], r["pid"])
    if not started:
        raise IsolationError(f"could not start {cmd[0]!r}", "starting the command under strace", r["code"], err)
    if not complete:
        raise IsolationError("the trace is incomplete, so destinations may be missing", "reading the trace", r["code"], err)
    blocked = {}
    for path, programs in paths.items():
        if (real := os.path.realpath(path)) in r["blocked"]:
            blocked.setdefault(real, set()).update(programs)
    return Result(r["code"], r["timed_out"], r["leftovers"], seen, blocked)


def explain(method, e):
    """One rehearsal failure in detail. Never add the environment: it may hold secrets."""
    code = "none" if e.code is None else f"signal {-e.code}" if e.code < 0 else e.code
    error = "" if str(e) == e.stderr else f"    error: {e}\n"
    stderr = e.stderr.replace("\n", "\n      ") or "(empty)"
    return f"  isolation method: {method}\n    failed while: {e.step}\n{error}    exit code: {code}\n    stderr: {stderr}"


def rehearse(methods, tools, allowed):
    """Try the whole chain, tracing included, on a command that does nothing.

    Return the first method that works, or None and what went wrong.
    """
    problems = [f"  Python {platform.python_version()}, kernel {platform.release()}"]
    for m in methods:
        try:
            attempt(m, [shutil.which("true") or "/bin/true"], 20, tools, allowed, quiet=True)
        except IsolationError as e:
            problems.append(explain(m, e))
        else:
            return m, ""
    return None, "\n".join(problems)


def run(cmd, timeout=None, method="auto", allowed=(), warn=print):
    tools = find_tools()
    if not shutil.which(cmd[0]):
        raise IsolationError(f"command not found: {cmd[0]}")

    def stop(signum, _):
        raise Interrupted(signal.Signals(signum).name)
    for s in (signal.SIGTERM, signal.SIGHUP):
        if signal.getsignal(s) != signal.SIG_IGN:  # nohup
            signal.signal(s, stop)
    methods = ("userns", "sudo") if method == "auto" else (method,)
    works, problems = rehearse(methods, tools, allowed)
    if not works:  # a busy machine can cause this, so try again, but only once
        warn(f"warning: the isolation rehearsal failed, trying once more. First failure:\n{problems}")
        works, problems = rehearse(methods, tools, allowed)
    if not works:
        raise IsolationError(f"the isolation rehearsal failed twice, so the command was not run. Second failure:\n{problems}")
    # The real command starts only now, and is never retried.
    return attempt(works, cmd, timeout, tools, allowed)
