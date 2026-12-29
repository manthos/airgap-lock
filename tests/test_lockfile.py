import pytest

from airgap_lock.lockfile import Destination as D, LockfileError, new, parse, render, updated


def test_round_trip_is_sorted_and_readable():
    text = "b.example.com:443\na.example.com  lookup only\n[2001:db8::1]:443\n*.a.example.com:80\n10.0.0.1:53/udp\n"
    body = [l for l in render(parse(text)).splitlines() if not l.startswith("#")]
    assert body == ["10.0.0.1:53/udp", "[2001:db8::1]:443", "*.a.example.com:80",
                    "a.example.com  lookup only", "b.example.com:443"]
    assert parse(render(parse(text))) == parse(text)


def test_comments_and_blank_lines():
    assert parse("# x\n\na.example.com:443  # why\n") == {D("a.example.com", 443)}


@pytest.mark.parametrize("line", ["a.example.com", "a:0", "a:70000", "a:443/tcp", "a.*.com:443", "*:443",
                                  "[nope]:443", "two words:443", "a lookup"])
def test_bad_lines_are_rejected_with_their_number(line):
    with pytest.raises(LockfileError, match="lock:2"):
        parse("ok.example.com:1\n" + line, "lock")


def test_wildcards():
    entries = parse("*.example.com:443")
    for host, allowed in [("a.example.com", True), ("a.b.example.com", True), ("example.com", False),
                          ("badexample.com", False)]:

        assert (new(entries, [D(host, 443)]) == []) is allowed, host
    assert new(entries, [D("a.example.com", 80)]) and new(entries, [D("a.example.com", 443, "udp")])


def test_lookup_only_is_weaker_than_a_connection():
    assert new(parse("a.example.com:443"), [D("a.example.com")]) == []
    assert new(parse("a.example.com  lookup only"), [D("a.example.com", 443)]) == [D("a.example.com", 443)]


def test_update_keeps_wildcards_that_still_match():
    entries = parse("*.example.com:443\n*.gone.com:443\nold.org:80")
    assert updated(entries, [D("a.example.com", 443), D("n.org", 80)]) == {D("*.example.com", 443), D("n.org", 80)}


def test_update_keeps_a_wildcard_that_only_matched_a_lookup():
    entries = parse("*.example.com:443\na.org:443")
    assert updated(entries, [D("a.example.com"), D("a.org")]) == {D("*.example.com", 443), D("a.org")}
