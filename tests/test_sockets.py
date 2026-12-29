"""Local sockets must not lead out. Every check has a control without isolation."""
import os
import socket
import subprocess
import sys

import pytest

from airgap_lock import sockets

# Connects to each argument and prints those that accept. Sends nothing.
CONNECT = """
import socket, sys
for path in sys.argv[1:]:
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM, socket.SOCK_SEQPACKET):
        with socket.socket(socket.AF_UNIX, kind) as s:
            s.settimeout(2)
            try: s.connect(path.replace("@", "\\0") if path[0] == "@" else path)
            except OSError: continue
            print(path); break
"""


def outside(*paths):
    return subprocess.run([sys.executable, "-c", CONNECT, *paths], capture_output=True, text=True, check=True).stdout.split("\n")[:-1]


def isolated(tool, *paths, options=()):
    r = tool("update", sys.executable, "-c", CONNECT, *paths, options=options)
    assert r.code == 0, r.err
    return r.out.split("\n")[:-1], r.err


@pytest.fixture
def listener(tmp_path):
    path = str(tmp_path / "host.sock")
    with socket.socket(socket.AF_UNIX) as s:
        s.bind(path)
        s.listen(50)
        yield path


def test_host_socket_is_blocked_and_reported(tool, listener):
    assert outside(listener) == [listener]
    reached, err = isolated(tool, listener)
    assert reached == []
    assert f"blocked host socket: {listener}  (by python" in err
    assert outside(listener) == [listener], "the host's socket still works"


def test_allow_socket(tool, listener):
    reached, err = isolated(tool, listener, options=["--allow-socket", listener])
    assert reached == [listener] and "blocked" not in err


@pytest.mark.parametrize("path", [
    "/run/docker.sock", "/run/containerd/containerd.sock", "/run/podman/podman.sock", "/run/nscd/socket",
    "/run/systemd/resolve/io.systemd.Resolve", "/run/dbus/system_bus_socket", "/run/systemd/private",
    "/run/avahi-daemon/socket", "/run/snapd.socket", f"/run/user/{os.getuid()}/bus"])
def test_well_known_services_are_blocked(tool, path):
    if outside(path) != [path]:
        pytest.skip("not reachable on this machine even without isolation")
    assert isolated(tool, path)[0] == []


def test_no_host_socket_is_reachable(tool):
    """Everything on this machine, whatever it is, except the documented few."""
    paths = {os.path.realpath(p) for p in [*sockets.listed(), *sockets.on_disk()] if "\n" not in p}
    reachable = outside(*sorted(paths))
    if not reachable:
        pytest.skip("this machine has no reachable sockets")
    left = [p for p in isolated(tool, *reachable)[0] if not p.startswith(sockets.KEEP) and "/wayland-" not in p]
    assert left == []


def test_abstract_sockets_are_blocked(tool):
    name = f"@airgap-lock-test-{os.getpid()}"
    with socket.socket(socket.AF_UNIX) as s:
        s.bind(name.replace("@", "\0"))
        s.listen()
        assert outside(name) == [name]
        assert isolated(tool, name)[0] == []


def test_the_commands_own_sockets_work(tool):
    r = tool.python("init", """
import socket
for name in ("own.sock", "\\0own"):
    s = socket.socket(socket.AF_UNIX); s.bind(name); s.listen()
    socket.socket(socket.AF_UNIX).connect(name)
a, b = socket.socketpair(); a.send(b"x"); print("ok", b.recv(1))
""")
    assert r.out == "ok b'x'\n", r.err


def test_vsock_is_refused(tool):
    connect = "import socket; s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM); s.settimeout(2); s.connect((1, {}))"
    try:
        server = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
        server.bind((socket.VMADDR_CID_ANY, socket.VMADDR_PORT_ANY))
    except OSError:
        pytest.skip("no vsock on this machine")
    with server:
        server.listen()
        server.settimeout(1)
        connect = connect.format(server.getsockname()[1])
        if subprocess.run([sys.executable, "-c", connect], capture_output=True).returncode:
            pytest.skip("no vsock loopback on this machine")
        server.accept()[0].close()
        r = tool.python("init", connect)
        assert "Address family not supported" in r.err
        with pytest.raises(TimeoutError):
            server.accept()


def test_renamed_host_socket_is_blocked(tool, tmp_path):
    """As OpenSSH does for ControlMaster: bind, link to the real name, unlink."""
    first, real = str(tmp_path / "master.a8Xk2"), str(tmp_path / "master")
    with socket.socket(socket.AF_UNIX) as s:
        s.bind(first)
        s.listen(50)
        os.link(first, real)
        os.unlink(first)
        assert outside(real) == [real]
        reached, err = isolated(tool, real)
        assert reached == [] and f"blocked host socket: {real}" in err


def test_abandoned_socket_file_can_be_replaced(tool):
    """Left by an earlier run. A server deletes it before it binds again."""
    path = f"/tmp/airgap-lock-test-{os.getpid()}.sock"
    with socket.socket(socket.AF_UNIX) as s:
        s.bind(path)
    try:
        r = tool.python("init", f"import os, socket; os.unlink({path!r}); socket.socket(socket.AF_UNIX).bind({path!r}); print('ok')")
        assert r.out == "ok\n", r.err
    finally:
        os.unlink(path)


@pytest.mark.parametrize("kind", [socket.SOCK_STREAM, socket.SOCK_DGRAM, socket.SOCK_SEQPACKET])
def test_live_sockets_of_every_type_are_blocked(tool, tmp_path, kind):
    path = str(tmp_path / "live.sock")
    with socket.socket(socket.AF_UNIX, kind) as s:
        s.bind(path)
        if kind != socket.SOCK_DGRAM:
            s.listen()
        assert outside(path) == [path]
        assert isolated(tool, path)[0] == []
