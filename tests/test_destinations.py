"""What gets seen: each test makes a real attempt and checks the lockfile."""
import os
import shutil
import subprocess

import pytest

from airgap_lock.runner import may_ping
from conftest import needs_ipv6

CONNECT = "import socket\ntry: socket.create_connection(({!r}, {}), 3)\nexcept OSError as e: print(e)"


def test_dns_and_tcp(tool):
    r = tool.python("init", CONNECT.format("api.example.com", 443))
    assert (r.code, r.lock) == (0, ["api.example.com:443"])
    assert "unreachable" in r.out


def test_hardcoded_ipv4(tool):
    assert tool.python("init", CONNECT.format("93.184.216.34", 443)).lock == ["93.184.216.34:443"]


@needs_ipv6
def test_hardcoded_ipv6(tool):
    assert tool.python("init", CONNECT.format("2606:4700::1111", 443)).lock == ["[2606:4700::1111]:443"]


def test_udp(tool):
    r = tool.python("init", """
import socket
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for target in (("8.8.8.8", 53), ("metrics.example.org", 8125)):
    try: u.sendto(b"secret-payload", target)
    except OSError: pass
""")
    assert r.lock == ["8.8.8.8:53/udp", "metrics.example.org:8125/udp"]


def test_sendmmsg_addresses_are_seen(tool):
    r = tool.python("init", """
import ctypes, socket, struct
class Iov(ctypes.Structure): _fields_ = [("b", ctypes.c_char_p), ("l", ctypes.c_size_t)]
class Hdr(ctypes.Structure): _fields_ = [("name", ctypes.c_void_p), ("nl", ctypes.c_uint), ("iov", ctypes.POINTER(Iov)),
    ("il", ctypes.c_size_t), ("c", ctypes.c_void_p), ("cl", ctypes.c_size_t), ("f", ctypes.c_int)]
class Msg(ctypes.Structure): _fields_ = [("h", Hdr), ("len", ctypes.c_uint)]
msgs, keep = (Msg * 2)(), []
for i, host in enumerate(("one.example.com", "two.example.com")):
    addr = struct.pack("=H", 2) + struct.pack("!H", 7000 + i) + socket.inet_aton(socket.gethostbyname(host)) + bytes(8)
    addr, iov = ctypes.create_string_buffer(addr, 16), Iov(b"x", 1)
    keep += [addr, iov]
    msgs[i].h = Hdr(ctypes.addressof(addr), 16, ctypes.pointer(iov), 1, None, 0, 0)
ctypes.CDLL(None).sendmmsg(socket.socket(socket.AF_INET, socket.SOCK_DGRAM).fileno(), msgs, 2, 0)
""")
    assert r.lock == ["one.example.com:7000/udp", "two.example.com:7001/udp"]


def test_child_process_is_seen_and_named(tool):
    r = tool("init", "sh", "-c", "sh -c 'curl -s http://child.example.net:8080'; true")
    assert r.lock == ["child.example.net:8080"]
    assert "(by curl)" in r.err


@pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")
def test_node(tool):
    r = tool("init", "node", "-e", "require('https').get('https://registry.npmjs.org/x').on('error', () => {})")
    assert r.lock == ["registry.npmjs.org:443"]


def test_lookup_without_connection(tool):
    r = tool.python("init", "import socket; socket.gethostbyname('only.example.com')")
    assert r.lock == ["only.example.com  lookup only"]
    again = tool.python("run", "import socket; socket.gethostbyname('only.example.com')")
    assert again.code == 0
    connects = tool.python("run", CONNECT.format("only.example.com", 443))
    assert connects.code == 1 and "only.example.com:443" in connects.err


@pytest.mark.parametrize("family", ["AF_INET", pytest.param("AF_INET6", marks=needs_ipv6)])
@pytest.mark.parametrize("flags", ["0", "socket.AI_ADDRCONFIG"])
def test_single_family_lookups_are_seen(tool, family, flags):
    r = tool.python("init", f"""
import socket
try: socket.getaddrinfo("one-family.example.com", 443, socket.{family}, 0, 0, {flags})
except OSError: pass
""")
    assert r.lock == ["one-family.example.com  lookup only"]


def test_localhost_only_passes(tool):
    tool.lock()
    r = tool.python("run", """
import socket
s = socket.create_server(("127.0.0.1", 0)); port = s.getsockname()[1]
socket.create_connection(("localhost", port)); socket.create_connection((socket.gethostname(), port))
print("connected")
""")
    assert (r.code, r.out) == (0, "connected\n"), r.err
    assert "no destinations" in r.err


@needs_ipv6
def test_ipv6_localhost_only_passes(tool):
    tool.lock()
    r = tool.python("run", """
import socket
s = socket.create_server(("::1", 0), family=socket.AF_INET6); socket.create_connection(("::1", s.getsockname()[1]))
print("connected")
""")
    assert (r.code, r.out) == (0, "connected\n"), r.err


def test_own_server_on_all_interfaces_does_not_answer_for_other_hosts(tool):
    """Fake addresses must not lead back to a server the command started."""
    r = tool.python("init", """
import socket
s = socket.create_server(("0.0.0.0", 0)); s.settimeout(0.5); port = s.getsockname()[1]
socket.create_connection(("127.0.0.1", port), 2).close(); s.accept(); print("control: server works")
for host in ("somehost.example.com", "93.184.216.34"):
    try: socket.create_connection((host, port), 1); print("CONNECTED")
    except OSError as e: print(e.strerror)
try: s.accept(); print("SERVER REACHED")
except TimeoutError: print("server not reached")
print(port)
""")
    *lines, port = r.out.split("\n")[:-1]
    assert lines == ["control: server works", "Network is unreachable", "Network is unreachable", "server not reached"]
    assert r.lock == [f"93.184.216.34:{port}", f"somehost.example.com:{port}"]


def test_lookups_cannot_inject_lockfile_lines(tool):
    r = tool.python("init", """
import socket, struct
q = struct.pack("!HHHHHH", 1, 256, 1, 0, 0, 0)
for label in (b"*", b"a\\nevil.com:443"):
    q2 = q + bytes([len(label)]) + label + b"\\x03com\\0" + struct.pack("!HH", 1, 1)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.sendto(q2, ("127.0.0.53", 53)); u.recv(512)
""")
    assert r.lock == ["\\042.com  lookup only", "a\\010evil\\046com\\058443.com  lookup only"]


def test_documentation_addresses_are_outside(tool):
    """192.0.2.1 is a popular stand-in for a host that doesn't answer."""
    r = tool.python("init", """
import socket
s = socket.create_server(("0.0.0.0", 0)); port = s.getsockname()[1]
socket.create_connection(("127.0.0.1", port), 1); print("control: server works")
try: socket.create_connection(("192.0.2.1", port), 1); print("CONNECTED")
except OSError as e: print(e.strerror)
""")
    assert r.out.splitlines() == ["control: server works", "Network is unreachable"]
    assert len(r.lock) == 1 and r.lock[0].startswith("192.0.2.1:")


def test_names_for_this_machine_are_not_destinations(tool):
    """Neither its loopback names nor reverse lookups of its own addresses."""
    tool.lock()
    r = tool.python("run", """
import json, socket, subprocess
print(socket.gethostbyname("localhost.localdomain"), socket.gethostbyname("a.localhost"))
own = [a["local"] for l in json.loads(subprocess.check_output(["ip", "-j", "addr"])) for a in l["addr_info"]]
assert len(own) > 1
for ip in {*own, "::1"}: assert socket.gethostbyaddr(ip)[0], ip
""", env={"PATH": os.environ["PATH"] + ":/usr/sbin:/sbin"})
    assert (r.code, r.out) == (0, "127.0.0.1 127.0.0.1\n"), r.err
    assert "no destinations" in r.err


def test_loopback_names_in_etc_hosts_are_not_destinations(tool):
    names = [n for line in open("/etc/hosts") if line.startswith("127.") for n in line.split("#")[0].split()[1:]]
    if not names:
        pytest.skip("no loopback names in /etc/hosts")
    tool.lock()
    # getent asks for IPv6 first, which such a line doesn't answer.
    r = tool("run", "sh", "-c", 'for n; do getent ahostsv6 "$n"; getent hosts "$n"; done; true', "sh", *names)
    assert r.code == 0 and "no destinations" in r.err, r.err


def test_invalid_names_do_not_resolve(tool):
    r = tool.python("init", """
import socket
for name in ("nowhere.invalid", "somewhere.example.com"):
    try: print(socket.gethostbyname(name))
    except socket.gaierror: print("no such name")
""")
    assert r.out.startswith("no such name\n198.18.")
    assert "nowhere.invalid  lookup only" in r.lock


def test_dns_over_tcp(tool):
    """Several queries on one connection, with the length sent separately."""
    r = tool.python("init", """
import socket, struct, time
c = socket.create_connection(("127.0.0.53", 53)); c.settimeout(5); f = c.makefile("rb")
for label in (b"one", b"two"):
    q = struct.pack("!HHHHHH", 7, 256, 1, 0, 0, 0) + b"\\x03" + label + b"\\x07example\\x03com\\0" + struct.pack("!HH", 1, 1)
    c.sendall(struct.pack("!H", len(q))); time.sleep(0.1); c.sendall(q)
    print(socket.inet_ntoa(f.read(struct.unpack("!H", f.read(2))[0])[-4:]))
""")
    assert r.out == "198.18.0.1\n198.18.0.2\n", r.err
    assert r.lock == ["one.example.com  lookup only", "two.example.com  lookup only"]


def ping(target):
    return ["ping", "-4", "-c1", "-W1", target]


@pytest.mark.skipif(not shutil.which("ping") or not may_ping() or subprocess.run(
    ping("127.0.0.1"), capture_output=True).returncode != 0, reason="ping doesn't work here even without isolation")
def test_ping_works_and_is_seen(tool):
    r = tool("init", *ping("127.0.0.1"))
    assert r.code == 0 and "1 received" in r.out and r.lock == [], r.err
    # ping first makes a UDP connect to this port, to find its own address.
    assert tool("update", *ping("8.8.8.8")).lock == ["8.8.8.8:1025/udp"]
