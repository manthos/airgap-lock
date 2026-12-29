import subprocess
import sys

import pytest

from conftest import PACKAGE

FETCH = ("sh", "-c", "curl -s http://api.example.com; true")


def test_init_run_update(tool):
    assert tool("init", *FETCH).lock == ["api.example.com:80"]
    before = tool.path.read_bytes(), tool.path.stat().st_mtime_ns
    assert tool("run", *FETCH).code == 0
    r = tool("run", "sh", "-c", "curl -s http://api.example.com http://new.example.com; true")
    assert r.code == 1 and "new destination: new.example.com:80  (by curl)" in r.err
    assert (tool.path.read_bytes(), tool.path.stat().st_mtime_ns) == before, "run must not write"
    assert tool("update", "curl", "-s", "http://new.example.com").lock == ["new.example.com:80"]


def test_exit_codes(tool):
    tool.lock("api.example.com:80")
    assert tool("run", *FETCH).code == 0
    assert tool("run", "sh", "-c", "curl -s http://x.example.com; exit 5").code == 1  # new destination wins
    assert tool("run", "sh", "-c", "exit 5").code == 3
    assert tool("run", "sh", "-c", "kill -TERM $$").code == 3


@pytest.mark.parametrize("args", [("run", "true"), ("init", "/no/such/command")])
def test_tool_errors(tool, args):
    assert tool(*args).code == 2


def test_other_tool_errors(tool):
    tool.lock("not an entry")
    assert tool("run", "touch", "ran").code == 2
    assert tool("init", "touch", "ran").code == 2  # never overwrites
    assert tool("init", options=["--timeout", "0"], *()).code == 2
    assert not (tool.dir / "ran").exists()
    assert tool.entries() == ["not an entry"]


def test_wildcard(tool):
    tool.lock("*.example.com:80")
    assert tool("run", *FETCH).code == 0
    assert tool("run", "curl", "-s", "http://example.com").code == 1


def test_warn_mode(tool):
    tool.lock()
    r = tool("run", *FETCH, options=["--mode", "warn"], env={"GITHUB_ACTIONS": "true"})
    assert r.code == 0
    assert "::warning title=airgap-lock::new destination: api.example.com:80" in r.out
    assert tool("run", "sh", "-c", "exit 5", options=["--mode", "warn"]).code == 3


def test_command_output_and_arguments_pass_through(tool):
    r = tool("init", "sh", "-c", 'printf "%s|" "$@"; echo err >&2', "sh", "a b", "--", "$x")
    assert r.out == "a b|--|$x|" and "err\n" in r.err


def test_only_the_first_double_dash_is_ours(tool):
    assert tool("init", "printf", "%s|", "a", "--", "b").out == "a|--|b|"
    p = subprocess.run([sys.executable, str(PACKAGE), "run", "touch", "ran", "--", "x"], cwd=tool.dir,
                       capture_output=True, text=True)
    assert p.returncode == 2 and "touch" in p.stderr
    assert not (tool.dir / "ran").exists()


def test_proxy_is_mentioned_without_its_value(tool):
    tool.lock()
    r = tool("run", "sh", "-c", "curl -s https://hidden.example.com; true",
             env={"https_proxy": "http://user:secret@127.0.0.1:9", "no_proxy": ""})
    assert r.code == 0 and "https_proxy" in r.err and "behind the proxy" in r.err
    assert "secret" not in r.err and "no_proxy" not in r.err
