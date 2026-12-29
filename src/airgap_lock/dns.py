"""Fake DNS server: gives every hostname its own unreachable address."""
import ipaddress
import re
import socket
import struct
import threading

ADDRESS = "127.0.0.53"
# Benchmarking range (RFC 2544). The namespace has no route to it, so a connect
# fails at once and can never reach a server the command itself started, which
# a 127.x address would if that server listened on 0.0.0.0.
POOL = ipaddress.ip_network("198.18.0.0/15")
# The namespace's own addresses besides loopback; see inner.isolate(). Both are
# from benchmarking ranges: tests often use 192.0.2.1 or 2001:db8::1 as a host
# that doesn't answer, so those must stay outside.
LOCAL = (str(POOL[-2]), "2001:2:0:ffff::1")
OWN_POINTERS = {ipaddress.ip_address(a).reverse_pointer for a in (*LOCAL, "::1")}
A, PTR = 1, 12


def encode_name(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


def clean(label):
    """Names end up in the lockfile, so escape anything that has meaning there."""
    return re.sub(rb"[^a-z0-9_-]", lambda m: b"\\%03d" % m[0][0], label.lower()).decode()


class FakeDNS:
    def __init__(self, local_names=()):
        self.local = {n.lower() for n in local_names}
        self.by_name = {}  # name -> address, or None once the pool is used up
        self.lock = threading.Lock()
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind((ADDRESS, 53))
        self.tcp = socket.create_server((ADDRESS, 53))
        for serve in (self._serve_udp, self._serve_tcp):
            threading.Thread(target=serve, daemon=True).start()

    def names(self):
        with self.lock:
            return dict(self.by_name)

    def resolve(self, name):
        base = name.removesuffix(".localdomain")
        if base == "localhost" or base.endswith(".localhost") or name in self.local:
            return "127.0.0.1"
        with self.lock:
            if name not in self.by_name:
                n = len(self.by_name) + 1
                self.by_name[name] = str(POOL[n]) if n < POOL.num_addresses - 2 else None
            return self.by_name[name]

    def reverse(self, name):
        """Name for a PTR query about our own or a fake address, else None."""
        if name in OWN_POINTERS:
            return "localhost"
        m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)\.(\d+)\.in-addr\.arpa", name)
        if not m:
            return None
        addr = ".".join(reversed(m.groups()))
        if addr.startswith("127."):
            return "localhost"
        with self.lock:
            return next((n for n, a in self.by_name.items() if a == addr), None)

    def answer(self, query):
        qid, flags, _ = struct.unpack("!HHH", query[:6])
        labels, i = [], 12
        while query[i]:
            labels.append(clean(query[i + 1:i + 1 + query[i]]))
            i += 1 + query[i]
        qtype, = struct.unpack("!H", query[i + 1:i + 3])
        question, name, data, rcode = query[12:i + 5], ".".join(labels), b"", 0
        if qtype == PTR and (target := self.reverse(name)):
            data = encode_name(target)
        elif name:
            # Every query type registers the name, but only A gets an address.
            # AAAA gets an empty answer, so clients fall back to IPv4.
            addr = self.resolve(name)
            if addr is None:
                rcode = 2
            elif labels[-1] == "invalid":
                rcode = 3  # reserved for names that don't exist (RFC 6761)
            elif qtype == A:
                data = socket.inet_aton(addr)
        record = b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 5, len(data)) + data if data else b""
        head = struct.pack("!HHHHHH", qid, 0x8180 | (flags & 0x0100) | rcode, 1, bool(record), 0, 0)
        return head + question + record

    def _serve_udp(self):
        while True:
            try:
                query, peer = self.udp.recvfrom(4096)
                self.udp.sendto(self.answer(query), peer)
            except (IndexError, struct.error, OSError):
                pass

    def _serve_tcp(self):
        while True:
            conn, _ = self.tcp.accept()
            threading.Thread(target=self._converse, args=(conn,), daemon=True).start()

    def _converse(self, conn):
        """One TCP client. It may send several queries, in pieces of any size."""
        with conn, conn.makefile("rb") as stream:
            try:
                conn.settimeout(10)
                while len(size := stream.read(2)) == 2:
                    reply = self.answer(stream.read(int.from_bytes(size, "big")))
                    conn.sendall(struct.pack("!H", len(reply)) + reply)
            except (IndexError, struct.error, OSError):
                pass
