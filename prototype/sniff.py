"""Root, host namespace: watch every packet leaving a non-loopback interface
while cases.sh runs, and look for the destinations the cases tried to reach.
usage: sudo sniff.py USER METHOD"""
import ipaddress, os, socket, subprocess, sys, threading, time
IPS = ["93.184.216.34", "8.8.8.8", "2606:4700::1111"]
NAMES = ["api.example.com", "registry.npmjs.org", "metrics.example.org", "child.example.net", "auto.example.com", "somehost.example.com"]
CONTROL = f"control-{os.urandom(4).hex()}.example.com"  # fresh, so no DNS cache answers it
wire = lambda n: b"".join(bytes([len(p)]) + p.encode() for p in n.split("."))
needles = {**{i: ipaddress.ip_address(i).packed for i in IPS}, **{n: wire(n) for n in NAMES + [CONTROL]}}
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)); s.settimeout(0.5)
hits, total, stop = {k: 0 for k in needles}, 0, False
def loop():
    global total
    while not stop:
        try: data, meta = s.recvfrom(65535)
        except TimeoutError: continue
        if meta[0] == "lo" or meta[2] != 4: continue   # 4 = PACKET_OUTGOING
        total += 1
        for k, b in needles.items():
            # addresses only in the IP header; names anywhere
            hits[k] += b in (data[14:54] if k in IPS else data.lower())
t = threading.Thread(target=loop); t.start()
subprocess.run(["sudo", "-u", sys.argv[1], "-i", "bash", "/home/%s/prototype/cases.sh" % sys.argv[1], sys.argv[2]])
time.sleep(0.5); before = dict(hits)
subprocess.run(["getent", "ahostsv4", CONTROL], capture_output=True); time.sleep(1); stop = True; t.join()
print("== sniffer outside the namespace\npackets seen leaving:", total)
for k in IPS + NAMES: print(f"  {k}: {before[k]}")
print(f"  control lookup without isolation ({CONTROL}): {hits[CONTROL]}")
