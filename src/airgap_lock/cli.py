import argparse
import os
import sys

from airgap_lock import lockfile, runner

CLEAN, NEW_DESTINATION, ERROR, COMMAND_FAILED = 0, 1, 2, 3


def say(msg):
    print(f"airgap-lock: {msg}", file=sys.stderr, flush=True)


def annotate(msg):
    msg = msg.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print(f"::warning title=airgap-lock::{msg}", flush=True)


def seconds(text):
    value = float(text)
    if not 0 < value < float("inf"):
        raise argparse.ArgumentTypeError("must be more than 0")
    return value


def parse_args(argv):
    ap = argparse.ArgumentParser(
        prog="airgap-lock", description="An offline test with a lockfile.",
        epilog="exit codes: 0 clean, 1 new destination, 2 airgap-lock error, "
               "3 the command failed or timed out with no new destination")
    sub = ap.add_subparsers(dest="action", required=True)
    for name, text in (("init", "run the command offline and create the lockfile"),
                       ("run", "fail if a destination is not in the lockfile"),
                       ("update", "accept the current destinations")):
        p = sub.add_parser(name, help=text, usage=f"airgap-lock {name} [options] -- CMD...")
        p.add_argument("--lockfile", default="airgap-lock.lock", metavar="PATH")
        p.add_argument("--timeout", type=seconds, metavar="SECONDS", help="kill the command after this long")
        p.add_argument("--isolation", choices=["auto", "userns", "sudo"], default="auto",
                       help="how to create the namespaces (default: userns, then sudo)")
        p.add_argument("--allow-socket", action="append", default=[], metavar="PATH",
                       help="let the command use this Unix socket of the host; can be repeated")
        if name == "run":
            p.add_argument("--mode", choices=["fail", "warn"], default="fail",
                           help="warn: report new destinations but don't fail (default: fail)")
    # Split here: argparse would drop a -- that belongs to the command.
    options = list(argv)
    cut = options.index("--") if "--" in options else len(options)
    options, cmd = options[:cut], options[cut + 1:]
    if not cmd and not {"-h", "--help"} & set(options):
        ap.error("put -- before the command")
    args = ap.parse_args(options)
    args.cmd = cmd
    return args


def proxies():
    """Names of the proxy variables that are set. Their values may hold passwords."""
    return sorted(k for k, v in os.environ.items()
                  if v and k.lower() in ("http_proxy", "https_proxy", "ftp_proxy", "all_proxy"))


def describe(dest, programs):
    return str(dest) + (f"  (by {', '.join(sorted(programs))})" if programs else "")


def read_lock(path, action):
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except FileNotFoundError:
        if action == "run":
            raise lockfile.LockfileError(f"{path} not found; create it with `airgap-lock init -- CMD`") from None
        return set()
    if action == "init":
        raise lockfile.LockfileError(f"{path} already exists; use `airgap-lock update -- CMD`")
    return lockfile.parse(text, path)


def report_command(result, timeout):
    """Say how the command ended. True if it failed."""
    for path, programs in sorted(result.blocked.items()):
        if path != "/run/nscd/socket":  # every glibc program tries this one
            say(f"blocked host socket: {path}  (by {', '.join(sorted(programs))})")
    if names := proxies():
        say(f"{', '.join(names)} set: destinations behind the proxy are not seen")
    if result.leftovers:
        what = "killed" if result.timed_out else "killed processes the command left running"
        say(f"{what}: {', '.join(result.leftovers)}")
    if result.timed_out:
        say(f"command timed out after {timeout:g} s")
    elif result.code:
        say(f"command failed: {'signal' if result.code < 0 else 'exit code'} {abs(result.code)}")
    return result.timed_out or result.code != 0


def record(args, entries, result):
    failed = report_command(result, args.timeout)
    if result.timed_out:
        say(f"{args.lockfile} not written: the recording is cut short")
        return COMMAND_FAILED
    after = lockfile.updated(entries, result.seen)
    with open(args.lockfile, "w", encoding="utf-8") as f:
        f.write(lockfile.render(after))
    for d in sorted(after - entries, key=lockfile.sort_key):
        say(f"+ {describe(d, result.seen.get(d))}")
    for d in sorted(entries - after, key=lockfile.sort_key):
        say(f"- {d}")
    say(f"wrote {args.lockfile}: {len(after)} destination(s)")
    return COMMAND_FAILED if failed else CLEAN


def compare(args, entries, result):
    failed = report_command(result, args.timeout)
    found = lockfile.new(entries, result.seen)
    for d in found:
        text = f"new destination: {describe(d, result.seen[d])}"
        say(text)
        if args.mode == "warn" and os.environ.get("GITHUB_ACTIONS") == "true":
            annotate(text)
    if found:
        say("if this is expected, run `airgap-lock update` and commit the lockfile")
    stale = lockfile.unused(entries, result.seen)
    if stale and not failed:
        say(f"in the lockfile but not seen: {', '.join(' '.join(str(d).split()) for d in stale)}")
    if found and args.mode == "fail":
        return NEW_DESTINATION
    if failed:
        return COMMAND_FAILED
    say(f"{len(result.seen)} destination(s), {len(found)} new" if result.seen else "no destinations")
    return CLEAN


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if sys.platform != "linux":
        say("error: only Linux is supported")
        return ERROR
    try:
        entries = read_lock(args.lockfile, args.action)
        result = runner.run(args.cmd, args.timeout, args.isolation, args.allow_socket, warn=say)
        return (compare if args.action == "run" else record)(args, entries, result)
    except runner.IsolationError as e:
        say(f"error: {e}")
    except (runner.Interrupted, KeyboardInterrupt) as e:
        say(f"error: interrupted {e}".rstrip())
    except (lockfile.LockfileError, OSError, UnicodeDecodeError) as e:
        say(f"error: {e}")
    return ERROR
