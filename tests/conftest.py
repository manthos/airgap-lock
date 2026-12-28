"""Real runs only: every test here starts airgap-lock as a separate process.

AIRGAP_TEST_ISOLATION=userns|sudo picks how namespaces are made (default auto).
"""
import os
import pathlib
import socket
import subprocess
import sys
from typing import NamedTuple

import pytest

PACKAGE = pathlib.Path(__file__).parent.parent / "src" / "airgap_lock"
ISOLATION = os.environ.get("AIRGAP_TEST_ISOLATION", "auto")


class Outcome(NamedTuple):
    code: int
    out: str
    err: str
    lock: list | None  # entries, without comments


def has_ipv6():
    try:
        with socket.socket(socket.AF_INET6) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False


needs_ipv6 = pytest.mark.skipif(not has_ipv6(), reason="IPv6 is off on this machine")


class Tool:
    def __init__(self, directory):
        self.dir, self.path = directory, directory / "airgap-lock.lock"

    def args(self, action, *cmd, options=()):
        return [sys.executable, str(PACKAGE), action, "--isolation", ISOLATION, *options, "--", *cmd]

    def __call__(self, action, *cmd, options=(), env=None):
        p = subprocess.run(self.args(action, *cmd, options=options), cwd=self.dir, capture_output=True, text=True,
                           timeout=60, stdin=subprocess.DEVNULL, env={**os.environ, **(env or {})})
        return Outcome(p.returncode, p.stdout, p.stderr, self.entries())

    def python(self, action, code, **kw):
        return self(action, sys.executable, "-c", code, **kw)

    def entries(self):
        if not self.path.exists():
            return None
        return [l for l in self.path.read_text().splitlines() if not l.startswith("#")]

    def lock(self, *entries):
        self.path.write_text("".join(e + "\n" for e in entries))


@pytest.fixture
def tool(tmp_path):
    return Tool(tmp_path)
