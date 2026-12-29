"""Read, match and write airgap-lock.lock."""
import ipaddress
import re
from typing import NamedTuple

LOOKUP = "lookup only"
HEADER = """\
# Destinations this command tries to reach when it runs offline.
# Written by airgap-lock; `airgap-lock update` rewrites it and drops comments.
# host:port is TCP, host:port/udp is UDP. Wildcards work: *.example.com:443
# "lookup only" means the name was looked up but never contacted.
"""
ENTRY = re.compile(r"(?:\[(?P<v6>[^\]]+)\]|(?P<host>[^\s:\[\]]+))"
                   r"(?::(?P<port>\d+)(?P<udp>/udp)?|\s+(?P<lookup>lookup only))")


class LockfileError(Exception):
    pass


class Destination(NamedTuple):
    host: str
    port: int | None = None  # None: looked up, never contacted
    proto: str = "tcp"

    def __str__(self):
        if self.port is None:
            return f"{self.host}  {LOOKUP}"
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}" + ("/udp" if self.proto == "udp" else "")

    def host_matches(self, host):
        if self.host.startswith("*."):
            return host.endswith(self.host[1:]) and len(host) >= len(self.host)
        return self.host == host

    def same_kind(self, seen):
        """This lockfile entry describes exactly what was seen."""
        return self.host_matches(seen.host) and self[1:] == seen[1:]

    def allows(self, seen):
        """As same_kind, but any entry for a host also allows looking it up."""
        return self.same_kind(seen) or seen.port is None and self.host_matches(seen.host)


def sort_key(d):
    return d.host.removeprefix("*."), d.host, d.port or 0, d.proto


def parse(text, name="lockfile"):
    entries = set()
    for number, line in enumerate(text.splitlines(), 1):
        line = re.sub(r"(^|\s)#.*", "", line).strip()
        if not line:
            continue
        m = ENTRY.fullmatch(line)
        host = (m["v6"] or m["host"]).lower() if m else ""
        try:
            if m and m["v6"]:
                host = str(ipaddress.IPv6Address(host))
            if not m or m["port"] and not 0 < int(m["port"]) < 65536 or "*" in host.removeprefix("*."):
                raise ValueError
        except ValueError:
            raise LockfileError(f"{name}:{number}: not a valid entry: {line!r}") from None
        port = int(m["port"]) if m["port"] else None
        entries.add(Destination(host, port, "udp" if m["udp"] else "tcp"))
    return entries


def render(entries):
    return HEADER + "".join(f"{e}\n" for e in sorted(entries, key=sort_key))


def new(entries, seen):
    return sorted((s for s in seen if not any(e.allows(s) for e in entries)), key=sort_key)


def unused(entries, seen):
    return sorted((e for e in entries if not any(e.same_kind(s) for s in seen)), key=sort_key)


def updated(entries, seen):
    """What was seen now, keeping the wildcards that still match something."""
    def covers(e, s):
        return e.allows(s) if e.host.startswith("*.") else e.same_kind(s)
    kept = {e for e in entries if any(covers(e, s) for s in seen)}
    return kept | {s for s in seen if not any(covers(e, s) for e in kept)}
