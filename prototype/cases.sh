#!/bin/bash
# Runs real clients through airgap-lock, in parallel. usage: cases.sh METHOD
# /dev/null is an empty lockfile, so every destination is reported as new.
cd "$(dirname "$0")"; PY=${PY:-python3}; out=$(mktemp -d)
P="$PY ../src/airgap_lock run --lockfile /dev/null --isolation $1 --"
run(){ n=$1; shift; { echo "== $n"; timeout 40 "$@"; echo "exit=$?"; } >"$out/$n" 2>&1 & }
before=$(sha256sum /etc/resolv.conf /etc/nsswitch.conf; readlink /etc/resolv.conf)
run 01-curl $P curl -sS -m 5 https://api.example.com/x
run 02-node $P node -e 'fetch("https://registry.npmjs.org/x").catch(e=>console.log("node:",e.cause?.code))'
run 03-ipv4 $P $PY -c 'import socket,os;print(os.strerror(socket.socket().connect_ex(("93.184.216.34",443))))'
run 04-ipv6 $P $PY -c 'import socket,os;print(os.strerror(socket.socket(socket.AF_INET6).connect_ex(("2606:4700::1111",443))))'
run 05-udp $P $PY -c 'import socket;s=socket.socket(2,2)
try: s.sendto(b"secret",("8.8.8.8",53))
except OSError as e: print(e)
s.sendto(b"x",("metrics.example.org",8125))'
run 06-child $P sh -c "$PY -c 'import subprocess;subprocess.run([\"curl\",\"-sS\",\"http://child.example.net:8080\"])'"
run 07-localhost-only $P $PY -c 'import socket
s=socket.create_server(("127.0.0.1",0));c=socket.create_connection(("localhost",s.getsockname()[1]));print("local ok")'
run 08-identity env "ODD=a b" LD_LIBRARY_PATH=/opt/x $P sh -c 'id; pwd; umask; echo "ODD=$ODD LD=$LD_LIBRARY_PATH"; cat /etc/resolv.conf; grep -E "CapEff|NoNewPrivs" /proc/self/status; ip -br link 2>&1'
run 09-missing-command $P /no/such/cmd
# Exact environment comparison, names only on mismatch (values may be secret).
{ echo "== 10-environment"
  show='import sys;print("\n".join(sorted(e for e in open("/proc/self/environ").read().split("\0") if e and not e.startswith("_="))))'
  $PY -c "$show" >"$out/env.want"; $P $PY -c "$show" >"$out/env.got" 2>/dev/null
  cmp -s "$out/env.want" "$out/env.got" && echo "identical, $(wc -l <"$out/env.want") lines" || { echo DIFFERENT; diff "$out/env.want" "$out/env.got" | cut -d= -f1; }
} >"$out/10-environment" 2>&1 &
# Reachability: a listener outside the namespace on this machine's own address.
ip=$(ip -4 route get 192.0.2.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
ip6=$(ip -6 -o addr show 2>/dev/null | awk '$4 !~ /^(::1|fe80)/ {split($4,a,"/"); print a[1]; exit}')
{ echo "== 11-outside-listener"; $PY - "$P" $ip $ip6 <<'PYEOF'
import socket, subprocess, sys
p = sys.argv[1].split()
def hits(c):
    subprocess.run(c, stderr=subprocess.DEVNULL)
    try: s.accept(); return "REACHED"
    except TimeoutError: return "not reached"
for ip in sys.argv[2:]:
    s = socket.create_server((ip, 0), family=socket.AF_INET6 if ":" in ip else socket.AF_INET)
    s.settimeout(1); port = s.getsockname()[1]
    cmd = [sys.executable, "-c", f"import socket;socket.create_connection(('{ip}',{port}),2)"]
    fam = "IPv6" if ":" in ip else "IPv4"
    print(f"{fam} control, no isolation: {hits(cmd)}; isolated: {hits(p + cmd)}")
PYEOF
} >"$out/11-outside-listener" 2>&1 &
# Same user, groups, umask and directory; and a file only an extra group can read.
{ echo "== 12-user-and-groups"
  q='id -u; id -g; id -G | tr " " "\n" | sort -n | xargs; umask; pwd'
  sh -c "$q" >"$out/id.want"; $P sh -c "$q" >"$out/id.got" 2>/dev/null
  echo "outside: $(xargs <"$out/id.want")"; echo "inside:  $(xargs <"$out/id.got")"
  cmp -s "$out/id.want" "$out/id.got" && echo identical || echo DIFFERENT
  if getent group airgapextra >/dev/null && sudo -n true 2>/dev/null; then
    echo "readable through extra group" | sudo tee "$out/grpfile" >/dev/null
    sudo chown root:airgapextra "$out/grpfile"; sudo chmod 040 "$out/grpfile"
    $P cat "$out/grpfile" 2>&1 | grep -v airgap-lock:
  fi
} >"$out/12-user-and-groups" 2>&1 &
run 13-ipv6-localhost $P $PY -c 'import socket
s=socket.create_server(("::1",0),family=socket.AF_INET6);c=socket.create_connection(("::1",s.getsockname()[1]));print("local ipv6 ok")'
run 14-auto-method $PY ../src/airgap_lock run --lockfile /dev/null -- curl -sS -m 5 https://auto.example.com
run 15-wildcard-server $P $PY -c 'import socket
s=socket.create_server(("0.0.0.0",8080));s.settimeout(.5);socket.create_connection(("127.0.0.1",8080));s.accept();print("control: server works")
try: socket.create_connection(("somehost.example.com",8080),2)
except OSError as e: print(e)
try: s.accept();print("SERVER REACHED")
except TimeoutError: print("server not reached")'
run 16-leftover-process $P sh -c 'setsid sleep 987 & sleep .2; exit 0'
run 17-timeout $PY ../src/airgap_lock run --lockfile /dev/null --isolation $1 --timeout 1 -- sh -c 'sleep 987 & exec sleep 987'
wait 2>/dev/null; cat "$out"/[01]*
after=$(sha256sum /etc/resolv.conf /etc/nsswitch.conf; readlink /etc/resolv.conf)
[ "$before" = "$after" ] && echo "host resolv.conf and nsswitch.conf: unchanged" || echo "HOST FILES CHANGED"
pgrep -af "^sleep 987" && echo "PROCESSES SURVIVED" || echo "no processes survived"
rm -rf "$out"
