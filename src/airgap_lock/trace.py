"""Turn an strace log into the destinations a command tried to reach."""
import ipaddress
import os
import re

from airgap_lock.dns import LOCAL
from airgap_lock.lockfile import Destination

LINE = re.compile(r"^(\d+)(?:<(.*?)>)?\s+(.*)$")
RESUMED = re.compile(r"^<\.\.\. (\w+) resumed>")
CALL = re.compile(r"^(\w+)\((.*)$")
ADDR = re.compile(r'sin6?_port=htons\((\d+)\).*?(?:inet_addr\("([^"]+)"\)|inet_pton\(AF_INET6, "([^"]+)")')
UNIX = re.compile(r'sun_path="([^"]+)"')
UNFINISHED = " <unfinished ...>"


def calls(lines):
    """Yield (pid, traced name, text), joining calls split over two lines."""
    pending = {}
    for line in lines:
        m = LINE.match(line.rstrip("\n"))
        if not m:
            continue
        pid, comm, text = m.groups()
        if text.endswith(UNFINISHED):
            pending[pid] = (comm, text.removesuffix(UNFINISHED))
            continue
        if r := RESUMED.match(text):
            comm, start = pending.pop(pid, (comm, r[1] + "("))
            text = start + text[r.end():]
        yield pid, comm, text
    # Cut off by a kill: the arguments were logged, so the attempt still counts.
    for pid, (comm, text) in pending.items():
        yield pid, comm, text


def parse(lines, by_name, root_pid):
    """Return ({Destination: {process names}}, {Unix socket path: {process names}},
    command started, trace complete)."""
    by_addr = {a: n for n, a in by_name.items() if a}
    found, paths, contacted, program = {}, {}, set(), {}
    started = complete = False
    for pid, comm, text in calls(lines):
        if text.startswith(("+++ exited", "+++ killed")):  # not "superseded by execve"
            program.pop(pid, None)
            complete = complete or int(pid) == root_pid
        m = CALL.match(text)
        if not m:
            continue
        call, rest = m.groups()
        if call == "execve":
            # strace -Y keeps the name a process had when first seen.
            if rest.endswith("= 0"):
                started = True
                if '"' in rest:
                    program[pid] = os.path.basename(rest.split('"')[1])
            continue
        if call == "connect":
            udp = re.match(r"\d+<UDP", rest)
        else:  # a send that names its destination: UDP, unless it is TCP Fast Open
            udp = not re.match(r"\d+<TCP", rest)
        for path in UNIX.findall(rest):
            paths.setdefault(path, set()).add(program.get(pid) or comm or "?")
        for port, v4, v6 in ADDR.findall(rest):
            ip = ipaddress.ip_address(v4 or v6)
            ip = getattr(ip, "ipv4_mapped", None) or ip
            host = by_addr.get(str(ip))
            own = ip.is_loopback or ip.is_unspecified or str(ip) in LOCAL
            if port == "0" or host is None and own:
                continue
            if host:
                contacted.add(host)
            dest = Destination(host or str(ip), int(port), "udp" if udp else "tcp")
            found.setdefault(dest, set()).add(program.get(pid) or comm or "?")
    for name in by_name.keys() - contacted:
        found[Destination(name)] = set()
    return found, paths, started, complete


