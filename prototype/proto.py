#!/usr/bin/env python3
"""Prototype: namespace + fake DNS + strace. Not the final tool.

usage: proto.py [--method auto|userns|sudo] -- CMD...

launcher (user) -> [sudo] unshare -> inner (this file, privileged only inside
the namespaces) -> strace (original user) -> CMD (original user)
"""
import argparse, ctypes, errno, ipaddress, json, os, re, shutil, socket
import struct, subprocess, sys, tempfile, threading

DNS_ADDR = "127.0.0.53"
POOL = int(ipaddress.ip_address("127.64.0.1"))
MS_BIND = 4096
PR_SET_NO_NEW_PRIVS, PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL = 38, 47, 4
SETUP_FAILED = 2
libc = ctypes.CDLL(None, use_errno=True)


def die(msg):
    print(f"airgap-proto: error: {msg}", file=sys.stderr)
    sys.exit(SETUP_FAILED)


def check(rc, what):
    if rc != 0:
        e = ctypes.get_errno()
        raise OSError(e, f"{what}: {os.strerror(e)}")


# ---------------------------------------------------------------- fake DNS
class FakeDNS:
    def __init__(self):
        self.by_name, self.by_addr, self.lock = {}, {}, threading.Lock()
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind((DNS_ADDR, 53))
        self.tcp = socket.create_server((DNS_ADDR, 53))
        threading.Thread(target=self.serve_udp, daemon=True).start()
        threading.Thread(target=self.serve_tcp, daemon=True).start()

    def address(self, name):
        if name == "localhost" or name.endswith(".localhost") or name == socket.gethostname().lower():
            return "127.0.0.1"
        with self.lock:
            if name not in self.by_name:
                addr = str(ipaddress.ip_address(POOL + len(self.by_name)))
                self.by_name[name], self.by_addr[addr] = addr, name
            return self.by_name[name]

    def answer(self, q):
        qid, flags, qd = struct.unpack("!HHH", q[:6])
        labels, i = [], 12
        while q[i]:
            labels.append(q[i + 1:i + 1 + q[i]].decode("ascii", "backslashreplace"))
            i += 1 + q[i]
        qtype, = struct.unpack("!H", q[i + 1:i + 3])
        question = q[12:i + 5]
        # Register the name for every query type, but only answer A. AAAA gets
        # NOERROR with no records, so clients fall back to the mapped 127.x.
        addr = self.address(".".join(labels).lower())
        rr = b""
        if qtype == 1:
            rr = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 5, 4) + socket.inet_aton(addr)
        head = struct.pack("!HHHHHH", qid, 0x8180 | (flags & 0x0100), 1, bool(rr), 0, 0)
        return head + question + rr

    def serve_udp(self):
        while True:
            q, peer = self.udp.recvfrom(4096)
            try:
                self.udp.sendto(self.answer(q), peer)
            except (IndexError, struct.error, OSError):
                pass

    def serve_tcp(self):
        while True:
            c, _ = self.tcp.accept()
            with c:
                try:
                    c.settimeout(2)
                    q = c.recv(4096)
                    r = self.answer(q[2:])
                    c.sendall(struct.pack("!H", len(r)) + r)
                except (IndexError, struct.error, OSError):
                    pass


# ---------------------------------------------------------------- inner
def bind_over(src, dst):
    check(libc.mount(os.fsencode(src), os.fsencode(os.path.realpath(dst)), None, MS_BIND, None),
          f"bind mount over {dst}")


def isolate(cfg):
    if os.stat("/proc/self/ns/net").st_ino == cfg["host_net"]:
        raise RuntimeError("still in the host network namespace")
    if os.stat("/proc/self/ns/mnt").st_ino == cfg["host_mnt"]:
        raise RuntimeError("still in the host mount namespace")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True, capture_output=True, text=True)

    def text(name, body):
        p = os.path.join(cfg["dir"], name)
        with open(p, "w") as f:
            f.write(body)
        os.chmod(p, 0o644)
        return p
    bind_over(text("resolv.conf", f"nameserver {DNS_ADDR}\noptions timeout:2 attempts:1\n"), "/etc/resolv.conf")
    # nss-resolve, nss-mdns and nscd talk to host daemons over unix sockets and
    # would do the lookup outside. Force plain DNS and hide those sockets.
    if os.path.exists("/etc/nsswitch.conf"):
        lines = [l for l in open("/etc/nsswitch.conf") if not l.startswith("hosts:")]
        bind_over(text("nsswitch.conf", "".join(lines) + "hosts: files dns\n"), "/etc/nsswitch.conf")
    for sock in ("/run/systemd/resolve/io.systemd.Resolve", "/run/nscd/socket", "/run/avahi-daemon/socket"):
        if os.path.exists(sock):
            bind_over("/dev/null", sock)

    # Fail closed. A UDP connect sends no packet but does need a route.
    links = [n for _, n in socket.if_nameindex()]
    up = json.loads(subprocess.run(["ip", "-j", "link", "show", "up"], check=True, capture_output=True, text=True).stdout)
    if [l["ifname"] for l in up if l] != ["lo"]:
        raise RuntimeError(f"unexpected interfaces: {links}")
    for fam, target in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
        try:
            s = socket.socket(fam, socket.SOCK_DGRAM)
        except OSError as e:
            if e.errno == errno.EAFNOSUPPORT:
                continue
            raise
        with s:
            if s.connect_ex((target, 9)) not in (errno.ENETUNREACH, errno.EADDRNOTAVAIL):
                raise RuntimeError(f"a route to {target} still exists")


def inner(cfg):
    try:
        isolate(cfg)
        dns = FakeDNS()
        if cfg["probe"]:
            sys.exit(0)
        # sudo rewrites the environment, so take the launcher's original copy.
        # Under a user namespace ours is already the original.
        src = cfg["launcher"] if os.geteuid() == 0 and cfg["uid"] != 0 else "self"
        raw = open(f"/proc/{src}/environ", "rb").read()
        env = dict(e.split(b"=", 1) for e in raw.split(b"\0") if b"=" in e)
        check(libc.prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0), "drop ambient capabilities")
        check(libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "no_new_privs")
        os.umask(cfg["umask"])
        ids = {}
        if os.geteuid() == 0 and cfg["uid"] != 0:
            ids = dict(user=cfg["uid"], group=cfg["gid"], extra_groups=cfg["groups"])
        trace = os.path.join(cfg["dir"], "trace")
        p = subprocess.Popen(
            [cfg["strace"], "-f", "-qq", "-Y", "-yy", "-s", "0", "--seccomp-bpf", "-e", "signal=none",
             "-e", "trace=execve,connect,sendto,sendmsg,sendmmsg,io_uring_setup",
             # io_uring can connect without a connect() syscall; make it unavailable.
             "-e", "inject=io_uring_setup:error=ENOSYS",
             "-o", trace, "--", *cfg["cmd"]], env=env, **ids)
    except (OSError, RuntimeError, subprocess.CalledProcessError) as e:
        die(f"isolation failed, command not run: {e} {getattr(e, 'stderr', '') or ''}".strip())
    rc = p.wait()
    with open(os.path.join(cfg["dir"], "result.json"), "w") as f:
        json.dump({"rc": rc, "dns": dns.by_addr}, f)
    os.chmod(f.name, 0o644)


# ---------------------------------------------------------------- launcher
LINE = re.compile(r"^(\d+)(?:<(.*?)>)?\s+(\w+)\((.*)$")
RESUMED = re.compile(r"^(\d+)(?:<.*?>)?\s+<\.\.\. execve resumed>")
ADDR = re.compile(r'sin6?_port=htons\((\d+)\).*?(?:inet_addr\("([^"]+)"\)|inet_pton\(AF_INET6, "([^"]+)")')


def parse(path, names):
    seen, looked_up, ran = {}, set(names.values()), False
    # strace -Y keeps the name a process had when first seen, so follow execve.
    execed, pending = {}, {}
    for line in open(path, errors="replace"):
        done = RESUMED.match(line)
        if done:
            pid = done[1]
            if pid in pending and line.rstrip().endswith("= 0"):
                execed[pid], ran = pending[pid], True
            continue
        m = LINE.match(line)
        if not m:
            continue
        pid, comm, call, rest = m.groups()
        if call == "execve":
            pending[pid] = os.path.basename(rest.split('"')[1]) if '"' in rest else comm
            if rest.rstrip().endswith("= 0"):
                execed[pid], ran = pending[pid], True
            continue
        comm = execed.get(pid, comm)
        proto = "udp" if re.match(r"\d+<UDP", rest) else "tcp" if re.match(r"\d+<TCP", rest) else "?"
        for port, v4, v6 in ADDR.findall(rest):
            ip = ipaddress.ip_address(v4 or v6)
            ip = getattr(ip, "ipv4_mapped", None) or ip
            host = names.get(str(ip))
            if host is None and (ip.is_loopback or ip.is_unspecified) or port == "0":
                continue
            looked_up.discard(host)
            seen.setdefault((host or str(ip), int(port), proto), set()).add(comm or "?")
    return seen, looked_up, ran


def launch(method, cfg):
    me = [sys.executable, "-I", os.path.abspath(__file__), "--inner", json.dumps(cfg)]
    ns = ["unshare", "--net", "--mount"]
    if method == "userns":
        return [*ns, "--user", "--map-current-user", "--keep-caps", "--", *me]
    return ["sudo", "-n", "--", *ns, "--", *me]


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--inner":
        return inner(json.loads(sys.argv[2]))
    ap = argparse.ArgumentParser()
    ap.add_argument("--method", choices=["auto", "userns", "sudo"], default="auto")
    ap.add_argument("--keep-trace")
    ap.add_argument("cmd", nargs="+")
    a = ap.parse_args()
    if sys.platform != "linux":
        die("Linux only")
    for t in ("strace", "unshare", "ip"):
        if not shutil.which(t):
            die(f"{t} not found")
    with tempfile.TemporaryDirectory(prefix="airgap-") as d:
        um = os.umask(0); os.umask(um)
        cfg = dict(dir=d, cmd=a.cmd, launcher=os.getpid(), uid=os.getuid(), gid=os.getgid(),
                   groups=os.getgroups(), umask=um, strace=shutil.which("strace"), probe=True,
                   host_net=os.stat("/proc/self/ns/net").st_ino, host_mnt=os.stat("/proc/self/ns/mnt").st_ino)
        # The environment as we received it, before Python's own locale changes.
        raw = open("/proc/self/environ", "rb").read()
        environ = dict(e.split(b"=", 1) for e in raw.split(b"\0") if b"=" in e)
        for method in ["userns", "sudo"] if a.method == "auto" else [a.method]:
            r = subprocess.run(launch(method, cfg), env=environ, capture_output=True, text=True, stdin=subprocess.DEVNULL)
            if r.returncode == 0:
                break
            print(f"[proto] {method}: unavailable: {r.stderr.strip()}", file=sys.stderr)
        else:
            die("could not create an isolated namespace; command not run")
        cfg["probe"] = False
        subprocess.run(launch(method, cfg), env=environ)
        try:
            res = json.load(open(os.path.join(d, "result.json")))
        except FileNotFoundError:
            die("no result from the isolated run")
        if a.keep_trace:
            shutil.copy(os.path.join(d, "trace"), a.keep_trace)
        seen, looked_up, ran = parse(os.path.join(d, "trace"), res["dns"])
        if not ran:
            die("strace could not start the command")
    print(f"[proto] method={method} command_exit={res['rc']} destinations={len(seen)}", file=sys.stderr)
    for (host, port, proto), comms in sorted(seen.items()):
        print(f"[proto]   {'[%s]' % host if ':' in host else host}:{port}/{proto}  by {', '.join(sorted(comms))}", file=sys.stderr)
    for h in sorted(looked_up):
        print(f"[proto]   {h}  looked up, never contacted", file=sys.stderr)


if __name__ == "__main__":
    main()
