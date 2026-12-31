# airgap-lock

**Your tests can pass while your code still tries to phone home.**

airgap-lock runs a command, such as your test suite, with no network. It
records what the command tries to reach and fails when a destination isn't in
a lockfile you commit.

Any language. Your laptop or GitHub Actions. No account.

- A snapshot test for network calls: a new destination fails the check.
- Watches traced child processes in any language, including hardcoded IPs.
- Runs your command where it already is: no container or image to build.

```console
$ airgap-lock run -- pytest -q
.                                                                        [100%]
1 passed in 0.09s
airgap-lock: new destination: telemetry.example.net:443  (by pytest)
airgap-lock: if this is expected, run `airgap-lock update` and commit the lockfile
$ echo $?
1
```

The test passed because the app ignores telemetry errors. airgap-lock still saw
the attempt.

See it on a real repository: [main passes](https://github.com/manthos/airgap-lock-demo/actions?query=branch%3Amain),
and [this pull request fails](https://github.com/manthos/airgap-lock-demo/pull/1) because it adds a new
network destination, even though its tests pass.

It found default-on telemetry in a popular ML library during a 620-test run that
passed: see [What it found](#what-it-found).

## Quick start

Linux only, with Python 3.11+ and `strace`. See [Install](#install) for the rest.

```bash
pipx install git+https://github.com/manthos/airgap-lock@v0.1.1

airgap-lock init -- pytest      # record destinations in airgap-lock.lock
airgap-lock run -- pytest       # fail if a new destination appears
airgap-lock update -- pytest    # accept the current destinations
```

Commit `airgap-lock.lock`, then check it in GitHub Actions on `ubuntu-24.04`,
after the steps that install your project:

```yaml
- uses: manthos/airgap-lock@v0.1.1
  with:
    run: pytest
    mode: fail   # or warn, to annotate without failing
```

**Main limits** ([all of them](#limits)):

- **Only first contacts are seen.** Every outside connection fails, so what would
  follow a successful reply never appears.
- **Only code that runs is seen**, and a call that a library makes some seconds
  after it is imported is missed if the command ends sooner.
- **It catches accidental calls.** It is not a sandbox or proof of an air gap, and
  code that wants to get around it can.

> **Status: early.** Tested on Ubuntu 22.04, in an Ubuntu 24.04 VM and on GitHub's
> `ubuntu-24.04` runner.

## What it is for

It answers one question: *does this command still run offline, and if not, what
did it reach for first?* It is a test, like a snapshot test.

**Scope:** airgap-lock catches *accidental* network calls. It is not a security
sandbox or a security monitor. Code that wants to get around it can, and the
known gaps are listed under [Limits](#limits).

**Best fit:** commands that should make no network contacts, such as unit tests,
offline tools and local AI apps. A model server already running on the host can't
be reached, so the command has to start its own. **Poor fit:** code that needs
live responses.

## What it found

The first real project was a Python voice agent with 620 tests. They all passed
offline, but `airgap-lock init` recorded one destination:

```
mobile.events.data.microsoft.com:443
```

It came from `onnxruntime` 1.32.0, whose
[privacy notice](https://github.com/microsoft/onnxruntime/blob/v1.32.0/docs/Privacy.md)
says that official builds
send telemetry to Microsoft by default. Importing the package was enough to
trigger the attempt, several seconds later. With `ORT_DISABLE_TELEMETRY=1` set
before `onnxruntime` is imported, all 620 tests passed with no destinations.

airgap-lock saw the connection attempt, not what would have been sent.

Found something interesting with this tool or surprising?
[Open an issue](https://github.com/manthos/airgap-lock/issues).

## Install

Linux only. Needs Python 3.11+, `strace`, `unshare` and `ip`. On Ubuntu 24.04,
including GitHub's runners, it also needs passwordless `sudo` to create the
namespaces.

Ubuntu 22.04's default `python3` is 3.10, so name a newer one:

```bash
pipx install --python python3.12 git+https://github.com/manthos/airgap-lock@v0.1.1
```

or use a virtual environment:

```bash
python3.12 -m venv .venv
. .venv/bin/activate
pip install git+https://github.com/manthos/airgap-lock@v0.1.1
```

It is not on PyPI.

## Try it

In an empty folder:

```bash
airgap-lock init -- curl -sS https://example.com   # records example.com:443
airgap-lock run -- curl -sS https://example.org    # new destination
echo $?                                            # 1
```

curl itself fails both times, because there is no network. `init` therefore
exits with 3, and still writes the lockfile.

## Usage

airgap-lock checks a command, not a repository. `airgap-lock.lock` is written in
the current folder, so run it from the project being checked and commit the file
there. Your command still runs as you, with your groups, environment and limits.

The lockfile is meant to be read and reviewed:

```
api.example.com:443
*.cdn.example.com:443
metrics.example.org:8125/udp
telemetry.example.net  lookup only
```

`host:port` is TCP. `lookup only` means the name was looked up but never
contacted; if the command later connects to it, that counts as new. You can
write wildcards by hand, and `update` keeps those that still match something,
even if that was only a lookup.
A wildcard covers subdomains at any depth, but not the domain itself.

| Option | |
|---|---|
| `--timeout SECONDS` | Kill the command after this long. `init` and `update` then write nothing. |
| `--mode warn` | `run` only: report new destinations without failing. Adds annotations on GitHub. |
| `--lockfile PATH` | Default: `airgap-lock.lock` |
| `--allow-socket PATH` | Let the command use this Unix socket of the host, such as a local database. Can be repeated. |
| `--isolation userns\|sudo` | How to create the namespaces. Default: `userns`, then `sudo`. |

| Exit code | |
|---|---|
| 0 | No new destination |
| 1 | New destination |
| 2 | airgap-lock error or interrupted. The command was not run, or its trace can't be trusted. |
| 3 | The command failed or timed out, with no new destination |

`init` and `update` still write the lockfile when the command fails, because
failing is normal the first time something runs offline.

### GitHub Action

The [quick start](#quick-start) shows the step. The lockfile must already be
committed. The action installs `strace` if it is missing, and uses the job's
`python3`, which must be 3.11 or newer.

## How it works

1. New network, mount and PID namespaces are created with only loopback up.
2. A fake DNS server inside gives each hostname its own address from
   198.18.0.0/15, which has no route. `resolv.conf`, `hosts` and
   `nsswitch.conf` are replaced inside the namespace only. From `hosts`, only the
   names of this machine and of loopback addresses are kept.
3. `strace` records connects and UDP sends, with the process name.
4. Addresses are mapped back to hostnames. Hardcoded IPs are shown as they are.
5. Unix sockets that exist on the host are blocked, and vsock is refused.
6. When the command exits, anything it left running is killed.

The whole chain is first rehearsed on `true`. If that fails, airgap-lock prints a
warning with the details and rehearses once more. If it fails again, it exits with
2 and your command is not run. Your command itself is never retried.

## Limits

- **Only first contacts are seen.** Every outside connection fails, so anything
  the command would contact only after a successful reply never appears: a
  redirect target, a download host named in an API response, the second step of
  a login. What the command tries after a failure, such as a fallback mirror, is
  seen. A lockfile is not a full list of what the command uses online, so
  don't use it as a firewall allowlist.
- **Only code that runs is seen.** A clean result covers the paths that ran, and
  not the gaps under [Local sockets](#local-sockets).
- **A proxy hides what is behind it.** With `HTTPS_PROXY` or similar set, only the
  proxy itself is recorded, and a proxy on localhost isn't recorded at all.
  airgap-lock says when such a variable is set, but not when a proxy comes from a
  configuration file. Unset it for the run.
- **Programs that check for a network first may never try.** If a program looks for
  a default route and finds none, it can skip a call it would make online.
- **Loopback is never reported**, even when nothing listens there. That includes a
  name your `/etc/hosts` points to `127.0.0.1`, as some ad blocking lists do.
- **Some pings are missed.** `ping` itself is reported, as `host:1025/udp`, because
  it first makes a UDP connect to that port. A library that only sends ICMP is not.
- **A UDP connect counts as a contact**, although it sends nothing. Programs often
  connect to an address such as `8.8.8.8:80` just to learn their own IP.
- **Delayed calls can be missed.** Some libraries send telemetry from a background
  thread several seconds after they are imported. A command that ends sooner never
  makes the call, so a short run can be clean while the full test suite isn't. Use
  the longest command you normally run for `init`.
- **Every name resolves**, except under `.invalid`. A test that expects a lookup of
  another nonexistent name to fail will break. So will one that needs multicast.
- **`sudo` and other setuid programs don't gain privileges** inside the command.
  Programs installed as snaps don't start for the same reason.
- **Without `sudo`, other users' files seem to belong to `nobody`**, root's
  included. A program that checks this may stop early: `ssh` does if
  `~/.ssh/config` belongs to root, and then its destination is not seen. Use
  `--isolation sudo` in that case.
- **Background processes end with the command.** What they would have contacted
  later is not seen.
- **Services on the host are unavailable** inside, including Docker, D-Bus and
  databases. See the next section.
- **`io_uring` is unavailable** inside, since it can connect without being traced.
- **Tracing needs `ptrace`.** A debugger or another `strace` won't work inside,
  and some containers forbid it. LeakSanitizer, which AddressSanitizer turns on by
  default, fails too: set `ASAN_OPTIONS=detect_leaks=0`.
- **A heavily stalled machine can end in exit 2.** `strace` allows itself 3 seconds to
  attach, so a longer pause at that moment kills the command before it starts. The
  rehearsal is tried once more, but your command isn't: run airgap-lock again.
- **Many small network sends get slower**, local ones too: 100,000 took 7 s instead
  of 0.4 s on one machine.
- **Open file descriptors are not passed on**, apart from standard input, output and
  error. Under `make -j`, a nested `make` therefore runs one job at a time.
- **It is not proof of an air gap**, and it is not a sandbox for hostile code.

### Local sockets

A network namespace doesn't cover Unix sockets, so a program on the host could
use the network for the command without being seen. airgap-lock blocks every
socket that exists when the run starts: systemd-resolved, nscd, Avahi, D-Bus,
systemd, Docker, containerd, Podman, snapd, SSH and GPG agents, shared SSH
connections (`ControlMaster`), databases and so on. When a command tries one,
airgap-lock says so, except for nscd, which almost every program tries. This is
only a note and doesn't change the exit code. The command can't delete or replace
a blocked socket file. Files left by a service that is gone are not blocked.

These stay reachable:

- **Displays, logs and user lookups:** X11 and Wayland, the systemd journal and
  syslog, and the systemd and SSSD user databases. SSSD may ask its server for a
  user name. A program that controls a display can type into other windows.
- **Anything you pass to `--allow-socket`.** Allowing Docker's socket, for
  example, gives the command the network through containers, unseen.
- **Sockets created during the run**, such as when a host service restarts.
- **Unusual paths:** a socket that its service opened by a relative path outside
  `/run` and `/tmp`, one that is also visible through a second mount, or one
  outside `/run` and `/tmp` that belongs to another network namespace, such as a
  container's.

Not sockets, but also ways out: **network file systems** (NFS, SSHFS, GVFS), where
the host does the transfer, and **files that a host program acts on**, such as
cron jobs.

## Compared with other tools

| | airgap-lock | [Harden-Runner](https://github.com/step-security/harden-runner) | [airgap-check](https://github.com/humanethq/airgap-check) |
|---|---|---|---|
| Purpose | Offline test of one command | Security monitoring of CI jobs | Find what an AI app fetches at runtime, before an offline deployment |
| Fails on a new destination | Yes, against the lockfile (`--mode warn` only reports) | Not documented; `block` mode stops disallowed calls, `audit` logs them | No baseline; exits 0 whatever it finds |
| Hardcoded IPs | Reported by address, from any traced process | Records the IP addresses contacted | `--run` records them from Python and Node only; other calls to them just fail |
| Container needed | No | No; a job that runs wholly in a container isn't supported on GitHub-hosted runners | Docker for `--run`; none for the default scan |
| Network during the run | None | On: audited, or limited to allowed domains | None with `--run`; the default scan doesn't run the app |
| What it sees | First contacts by any traced process | Real traffic, including what follows a successful reply; also file and process events | Static findings; with `--run`, DNS, TLS and HTTP attempts plus Python and Node hooks |
| What it compares against | A lockfile in your repository | A baseline built from past runs, or an allowlist | Built-in and custom rules |
| Needs | Linux and `strace`. Ubuntu 24.04 also needs passwordless `sudo`, which GitHub's runners already have | A GitHub Actions runner (Linux, Windows or macOS) | A single Go binary; Docker for `--run` |

**Choose Harden-Runner** to watch or restrict real CI traffic. It sees the calls
that follow a successful connection, which airgap-lock never does, but it
doesn't test whether your code works offline.

**Choose airgap-check** to prepare an AI app for an offline deployment. It can
find problems without running the code and suggests fixes such as cache
pre-warming and telemetry settings. airgap-lock does neither.

**Choose airgap-lock** when you have a command, in any language, that should
work offline, and you want a reviewable diff when that changes.

For Python tests alone, [pytest-socket](https://github.com/miketheman/pytest-socket)
is simpler: it blocks Python's `socket` inside the test process and needs no
privileges, but doesn't cover other programs the tests start.

Comparison based on each project's documentation and, for airgap-check, its source
at v0.2.3, December 2026.

## License

[MIT](LICENSE)
