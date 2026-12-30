"""Runs inside the new namespaces, as PID 1: set up isolation, then the command.

Any error before the command starts means it is not run. When this process
exits the kernel kills everything left in the PID namespace.
"""
import ctypes
import errno
import json
import os
import re
import resource
import select
import signal
import socket
import subprocess
import sys
import time

from airgap_lock import dns, sockets
from airgap_lock.dns import LOCAL

MS_NOSUID, MS_NODEV, MS_NOEXEC, MS_BIND = 2, 4, 8, 4096
PR_CAPBSET_DROP, PR_SET_NO_NEW_PRIVS, PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL = 24, 38, 47, 4
# Enough to leave the namespaces or undo the setup. Only matters when the
# caller is root; everyone else loses all capabilities on exec anyway.
# NET_ADMIN, SYS_MODULE, SYS_RAWIO, SYS_PTRACE, SYS_ADMIN, BPF
ESCAPE_CAPS = (12, 16, 17, 19, 21, 39)
TICK = 0.02
libc = ctypes.CDLL(None, use_errno=True)


def check(rc, what):
    if rc != 0:
        e = ctypes.get_errno()
        raise OSError(e, f"{what}: {os.strerror(e)}")


def bind_over(src, dst):
    check(libc.mount(os.fsencode(src), os.fsencode(os.path.realpath(dst)), None, MS_BIND, None),
          f"bind mount over {dst}")


def run_ip(cfg, *args):
    return subprocess.run([cfg["ip"], *args], check=True, capture_output=True, text=True, env={}).stdout


def read_hosts(hostname):
    """New contents for /etc/hosts, and the names in it.

    Keeps loopback lines, plus every name this machine has for itself. Other
    entries are dropped, so those hosts are reported by name.
    """
    keep, own, local = ["127.0.0.1 localhost\n"], {hostname}, set()
    try:
        lines = open("/etc/hosts", errors="replace").readlines()
    except FileNotFoundError:
        lines = []
    for line in lines:
        addr, *names = line.split("#")[0].split() or [""]
        if hostname in names:
            own.update(names)
        elif addr.startswith("127.") or addr == "::1":
            keep.append(line.rstrip("\n") + "\n")
            local.update(names)
    own.discard("localhost")
    return "".join(keep) + f"127.0.0.1 {' '.join(sorted(own))}\n", own | local


def isolate(cfg):
    """Fail closed: every step raises rather than carrying on half isolated."""
    for ns, host in cfg["host_ns"].items():
        if os.stat(f"/proc/self/ns/{ns}").st_ino == host:
            raise RuntimeError(f"still in the host {ns} namespace")
    if os.getpid() != 1:
        raise RuntimeError("not PID 1 of a new PID namespace")
    check(libc.mount(b"proc", b"/proc", b"proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, None), "mount /proc")

    run_ip(cfg, "link", "set", "lo", "up")
    # With AI_ADDRCONFIG, glibc doesn't even ask DNS for a family that has only
    # a loopback address, and the lookup would go unseen. These add no route.
    run_ip(cfg, "addr", "add", LOCAL[0], "dev", "lo")
    try:
        run_ip(cfg, "addr", "add", LOCAL[1], "dev", "lo")
    except subprocess.CalledProcessError:
        pass  # IPv6 is turned off in this kernel

    if cfg["ping"]:  # off in a new namespace, so ping would fail before trying
        try:
            with open("/proc/sys/net/ipv4/ping_group_range", "w") as f:
                f.write(f"{cfg['gid']} {cfg['gid']}")
        except OSError:
            pass

    def replace(path, body):
        copy = os.path.join(cfg["dir"], os.path.basename(path))
        with open(copy, "w") as f:
            f.write(body)
        os.chmod(copy, 0o644)
        bind_over(copy, path)

    replace("/etc/resolv.conf", f"nameserver {dns.ADDRESS}\nsearch .\noptions timeout:2 attempts:1\n")
    hosts, local_names = read_hosts(socket.gethostname())
    if os.path.exists("/etc/hosts"):
        replace("/etc/hosts", hosts)
    # nss-resolve and nss-mdns ask host daemons instead. Force plain DNS.
    if os.path.exists("/etc/nsswitch.conf"):
        with open("/etc/nsswitch.conf") as f:
            lines = [l for l in f if not l.startswith("hosts:")]
        replace("/etc/nsswitch.conf", "".join(lines) + "\nhosts: files dns\n")
    blocked = list(sockets.to_block(cfg["sockets"], cfg["allowed"]))
    for path in blocked:
        try:
            bind_over("/dev/null", path)
        except FileNotFoundError:
            pass  # closed in the meantime

    up = [l["ifname"] for l in json.loads(run_ip(cfg, "-j", "link", "show", "up")) if l]
    if up != ["lo"]:
        raise RuntimeError(f"unexpected interfaces: {up}")
    # A UDP connect sends no packet but does need a route.
    for family, target in ((socket.AF_INET, "198.51.100.1"), (socket.AF_INET, str(dns.POOL[1])),
                           (socket.AF_INET6, "2001:db8:1::1")):
        try:
            s = socket.socket(family, socket.SOCK_DGRAM)
        except OSError as e:
            if e.errno == errno.EAFNOSUPPORT:
                continue
            raise
        with s:
            if s.connect_ex((target, 9)) not in (errno.ENETUNREACH, errno.EADDRNOTAVAIL):
                raise RuntimeError(f"a route to {target} still exists")
    return local_names, blocked


def read_environ(cfg):
    # sudo rewrites the environment, so take the launcher's original copy.
    # In a user namespace that file is unreadable, but ours is the original.
    source = cfg["launcher"] if cfg["method"] == "sudo" else "self"
    with open(f"/proc/{source}/environ", "rb") as f:
        return dict(e.split(b"=", 1) for e in f.read().split(b"\0") if b"=" in e)


def drop_privileges(cfg):
    check(libc.prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0), "drop ambient capabilities")
    for cap in ESCAPE_CAPS:
        if libc.prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) and ctypes.get_errno() != errno.EINVAL:
            check(1, f"drop capability {cap}")
    check(libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "no_new_privs")


def restore_limits(cfg):
    """sudo sets some resource limits (ulimit) of its own."""
    for which, *limit in cfg["limits"]:
        if resource.getrlimit(which) != tuple(limit):
            try:
                resource.setrlimit(which, limit)
            except (OSError, ValueError):
                pass  # a container may not let root raise it


def restore_signals(cfg):
    """unshare leaves SIGTERM ignored, which the command would inherit."""
    for s in cfg["signals"]:
        if s in cfg["ignored"]:
            signal.signal(s, signal.SIG_IGN)
        elif s in (signal.SIGINT, signal.SIGQUIT):
            # The terminal sends these to the command too, so let it decide.
            # Handlers, unlike SIG_IGN, are not inherited across exec.
            signal.signal(s, lambda *_: None)
        else:
            signal.signal(s, signal.SIG_DFL)


def start(cfg, env):
    ids = {}
    if cfg["method"] == "sudo":
        ids = dict(user=cfg["uid"], group=cfg["gid"], extra_groups=cfg["groups"])
    # -D makes the command our own child, with strace as its detached tracer, so
    # we learn when the command exits even if it left processes behind.
    return subprocess.Popen(
        [cfg["strace"], "-D", "-f", "--quiet=attach,path-resolution,personality", "-Y", "-yy",
         # Keep payloads out of the log. That also shortens arrays to nothing,
         # which would hide sendmmsg's addresses, hence the abbrev exception.
         "-s", "0", "-e", "abbrev=!sendmmsg", "--seccomp-bpf",
         "-e", "trace=execve,connect,sendto,sendmsg,sendmmsg,io_uring_setup",
         # io_uring can connect without a connect() call; make it unavailable.
         "-e", "inject=io_uring_setup:error=ENOSYS",
         "-o", os.path.join(cfg["dir"], "trace"), "--", *cfg["cmd"]],
        env=env, umask=cfg["umask"], **ids)


def reap(pid=None):
    """Collect exited children. Return pid's exit code if it is among them."""
    code = None
    while True:
        try:
            done, status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return code
        if done == 0:
            return code
        if done == pid:
            code = os.waitstatus_to_exitcode(status)


def traced():
    """PIDs being traced: all that is left of the command, but not strace."""
    for entry in os.listdir("/proc"):
        if entry.isdigit() and entry != "1":
            try:
                with open(f"/proc/{entry}/status") as f:
                    status = f.read()
            except (FileNotFoundError, ProcessLookupError):
                continue
            if not re.search(r"^TracerPid:\s+0$", status, re.M) and not re.search(r"^State:\s+Z", status, re.M):
                yield int(entry), re.search(r"^Name:\s+(.*)$", status, re.M)[1]


def alone(names):
    """Kill what is still traced, adding it to names. True once only we are left."""
    for pid, name in traced():
        names[pid] = name
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    reap()
    return [p for p in os.listdir("/proc") if p.isdigit()] == ["1"]


def kill_leftovers():
    """Kill what the command left, then let strace finish writing its log."""
    names, deadline = {}, time.monotonic() + 5
    while not alone(names):
        if time.monotonic() >= deadline:
            # If the whole machine stalled, the time is up although nothing had
            # a chance to exit. Give it a moment and look once more.
            time.sleep(1)
            if alone(names):
                break
            raise RuntimeError("processes left by the command could not be stopped")
        time.sleep(TICK / 4)
    return sorted(names.values())


def supervise(cfg, proc, launcher):
    deadline = time.monotonic() + cfg["timeout"] if cfg["timeout"] else None
    while True:
        code = reap(proc.pid)
        if code is not None:
            return code, False
        if deadline and time.monotonic() >= deadline:
            return None, True
        if launcher.poll(TICK * 1000):  # the launcher is gone: so are we
            sys.exit(2)


def main():
    cfg = json.loads(sys.argv[1])
    restore_signals(cfg)

    def step(text):  # for the launcher's error message
        with open(os.path.join(cfg["dir"], "step"), "w") as f:
            f.write(text)

    try:
        step("setting up the isolation")
        # The launcher holds the other end open for as long as it lives. sudo
        # stands between us, so a parent-death signal would not work.
        launcher = select.poll()
        launcher.register(os.open(os.path.join(cfg["dir"], "alive"), os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC), 0)
        env = read_environ(cfg)  # needs the host's /proc
        local_names, blocked = isolate(cfg)
        server = dns.FakeDNS(local_names)
        drop_privileges(cfg)
        sockets.refuse_vsock(libc)
        restore_limits(cfg)
        step("starting the command under strace")
        proc = start(cfg, env)
        step("running the command")
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as e:
        print(f"{e} {getattr(e, 'stderr', '') or ''}".strip(), file=sys.stderr)
        sys.exit(2)
    code, timed_out = supervise(cfg, proc, launcher)
    proc.returncode = code or 0  # already reaped
    try:
        step("stopping what the command left running")
        leftovers = kill_leftovers()
    except (OSError, RuntimeError) as e:
        print(e, file=sys.stderr)
        sys.exit(2)
    path = os.path.join(cfg["dir"], "result.json")
    with open(path + ".part", "w") as f:
        json.dump({"code": code, "timed_out": timed_out, "leftovers": leftovers,
                   "pid": proc.pid, "names": server.names(), "blocked": blocked}, f)
    os.chmod(path + ".part", 0o644)
    os.rename(path + ".part", path)
