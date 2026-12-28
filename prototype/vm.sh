#!/bin/bash
# Throwaway Ubuntu 24.04 VM that resembles a GitHub runner: user namespaces
# restricted by AppArmor, user "runner" (UID 1001) with passwordless sudo.
# Needs qemu with KVM and genisoimage. No root on the host.
#   vm.sh up      download (245 MB, once, checksum verified) and boot
#   vm.sh test    copy the project in, run every case under the sniffer, then pytest
#   vm.sh ssh CMD
#   vm.sh down    stop the VM (the image stays cached)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
dir=${AIRGAP_VM_DIR:-$HOME/.cache/airgap-lock-vm}; port=${AIRGAP_VM_PORT:-2222}
url=https://cloud-images.ubuntu.com/minimal/releases/noble/release
img=ubuntu-24.04-minimal-cloudimg-amd64.img
mkdir -p "$dir"; cd "$dir"
vssh(){ ssh -q -i key -p "$port" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=3 runner@127.0.0.1 "$@"; }
running(){ [ -f qemu.pid ] && kill -0 "$(cat qemu.pid)" 2>/dev/null; }
case ${1:-} in
up)
  running && { echo "already running"; exit; }
  if [ ! -f "$img" ]; then
    curl -sS --fail -o SHA256SUMS "$url/SHA256SUMS"; curl --fail -o "$img.part" "$url/$img"
    echo "$(awk -v i="*$img" '$2==i{print $1}' SHA256SUMS)  $img.part" | sha256sum -c -
    mv "$img.part" "$img"
  fi
  [ -f key ] || ssh-keygen -q -t ed25519 -N '' -f key -C airgap-vm
  mkdir -p seed; printf 'instance-id: airgap\nlocal-hostname: runnervm\n' > seed/meta-data
  cat > seed/user-data <<YAML
#cloud-config
groups: [docker, airgapextra]
users:
  - name: runner
    uid: 1001
    shell: /bin/bash
    groups: [adm, users, docker, systemd-journal, airgapextra]
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    ssh_authorized_keys: ["$(cat key.pub)"]
package_update: true
packages: [strace, curl, nodejs, iproute2, python3, python3-pytest, docker.io, nscd]
YAML
  genisoimage -quiet -o seed.iso -V cidata -J -r seed/user-data seed/meta-data
  qemu-img create -q -f qcow2 -b "$img" -F qcow2 disk.qcow2 12G
  # ipv4=on is needed: ipv6=on alone turns IPv4 off and boot hangs.
  qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 3072 -display none -daemonize \
    -pidfile qemu.pid -serial file:serial.log \
    -drive file=disk.qcow2,if=virtio,cache=unsafe -drive file=seed.iso,if=virtio,format=raw,readonly=on \
    -netdev "user,id=n0,ipv4=on,ipv6=on,hostfwd=tcp:127.0.0.1:$port-:22" -device virtio-net-pci,netdev=n0
  for _ in $(seq 60); do vssh true 2>/dev/null && break; sleep 1; done
  vssh 'timeout 100 cloud-init status --wait >/dev/null; strace --version | head -1; node --version; sysctl kernel.apparmor_restrict_unprivileged_userns' ;;
test)
  tar c -C "$here/.." --exclude=__pycache__ prototype src tests pyproject.toml | vssh 'rm -rf prototype src tests; tar x'
  vssh 'sudo python3 prototype/sniff.py runner sudo'
  vssh 'AIRGAP_TEST_ISOLATION=sudo tests/run_parallel.sh python3' ;;
ssh) shift; vssh "$@" ;;
down) running && kill "$(cat qemu.pid)" && echo stopped || echo "not running" ;;
*) sed -n '2,9p' "$here/vm.sh"; exit 2 ;;
esac
