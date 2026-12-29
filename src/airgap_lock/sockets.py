"""Find the host's Unix sockets, and refuse socket types namespaces don't cover.

A network namespace does not isolate Unix sockets that have a path. Whatever
listens on one (Docker, systemd, a resolver) could use the network for the
command, unseen. So every socket that exists when the run starts is blocked,
apart from a few that only show things, log things or look up users.
"""
import ctypes
import errno
import os
import platform
import socket
import stat
import struct

KEEP = ("/tmp/.X11-unix/",  # displays
        "/run/systemd/journal/", "/dev/log",  # logging
        "/run/systemd/userdb/", "/var/lib/sss/pipes/")  # user and group names
AF_VSOCK, EAFNOSUPPORT = 40, 97
PR_SET_SECCOMP, SECCOMP_MODE_FILTER = 22, 2


def listed():
    """Paths of the sockets in this network namespace, wherever they are."""
    with open("/proc/net/unix", errors="surrogateescape") as f:
        fields = [line.rstrip("\n").split(None, 7) for line in f][1:]
    return sorted({x[7] for x in fields if len(x) == 8 and x[7].startswith("/")})


def _tmpfs_mounts():
    with open("/proc/self/mountinfo") as f:
        for line in f:
            left, _, right = line.partition(" - ")
            if right.startswith("tmpfs "):
                yield left.split()[4]


def _walk(path, depth):
    """Socket files below path, staying on one file system."""
    try:
        device, entries = os.lstat(path).st_dev, list(os.scandir(path))
    except OSError:
        return
    for e in entries:
        try:
            info = e.stat(follow_symlinks=False)
        except OSError:
            continue
        if stat.S_ISSOCK(info.st_mode):
            yield e.path
        elif depth and stat.S_ISDIR(info.st_mode) and info.st_dev == device:
            yield from _walk(e.path, depth - 1)


def on_disk():
    """Socket files in the usual places. Finds what listed() can't: services
    that listen from another network namespace, such as containers."""
    # Only tmpfs under /run: it also holds FUSE mounts that can hang.
    for mount in {m for m in _tmpfs_mounts() if m == "/run" or m.startswith("/run/")} | {"/run"}:
        yield from _walk(mount, 8)
    yield from _walk("/tmp", 2)


def _renamed(host_listed):
    """Sockets next to a listed path that is gone. OpenSSH binds its shared
    connection under a temporary name and then renames it, and the kernel only
    remembers the first name."""
    for folder in {os.path.dirname(p) for p in host_listed if not os.path.lexists(p)}:
        yield from _walk(folder, 0)


def _abandoned(path):
    """Nobody listens there any more. Blocking such a file would only stop the
    command from replacing it. A datagram connect sends nothing, and fails
    differently if a socket of another type is listening."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.setblocking(False)
            return s.connect_ex(path) == errno.ECONNREFUSED
    except OSError:  # such as a path that is too long
        return False


def to_block(host_listed, allowed):
    """Real paths of the sockets to block."""
    allowed = {os.path.realpath(p) for p in allowed}
    for path in sorted({os.path.realpath(p) for p in [*host_listed, *on_disk(), *_renamed(host_listed)]} - allowed):
        name = os.path.basename(path)
        if path.startswith(KEEP) or path.startswith("/run/user/") and name.startswith("wayland-"):
            continue
        try:
            if stat.S_ISSOCK(os.lstat(path).st_mode) and not _abandoned(path):
                yield path
        except (FileNotFoundError, NotADirectoryError):
            pass
        except PermissionError:
            if os.geteuid() == 0:  # the command might still get there
                raise
            # In a user namespace the command has no more access than we do.


def refuse_vsock(libc):
    """vsock reaches the hypervisor, or other programs on this machine, from
    any network namespace. Make socket(AF_VSOCK) fail for this process's
    children. Needs no_new_privs."""
    # machine -> (audit architecture, number of the socket call)
    calls = {"x86_64": [(0xC000003E, 41), (0x40000003, 359)], "aarch64": [(0xC00000B7, 198)],
             "riscv64": [(0xC00000F3, 198)]}.get(platform.machine())
    if not calls:
        raise RuntimeError(f"unsupported processor: {platform.machine()}")
    load, equal, ret = 0x20, 0x15, 0x06
    allow, refuse = 0x7FFF0000, 0x00050000 | EAFNOSUPPORT
    code = [(load, 0, 0, 4)]  # architecture
    for arch, number in calls:
        code += [(equal, 0, 6, arch), (load, 0, 0, 0), (equal, 0, 3, number),
                 (load, 0, 0, 16), (equal, 0, 1, AF_VSOCK), (ret, 0, 0, refuse), (ret, 0, 0, allow)]
    code.append((ret, 0, 0, allow))
    body = ctypes.create_string_buffer(b"".join(struct.pack("=HBBI", *c) for c in code))
    program = ctypes.create_string_buffer(struct.pack("@HP", len(code), ctypes.addressof(body)))
    if libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, program, 0, 0):
        raise OSError(ctypes.get_errno(), "could not install the vsock filter")
