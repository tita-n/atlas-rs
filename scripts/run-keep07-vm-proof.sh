#!/usr/bin/env bash
# KEEP-07 disposable virtual-machine proof.
#
# Boots a fresh Fedora 45 cloud VM with a virtual TPM (swtpm), installs Keep
# on the real layout (atlas-keep user, systemd service, TPM-sealed credential),
# runs the KEEP-07 marker attacks and a filesystem sweep, reboots the VM, checks
# the TPM credential and recovery passphrase, then proves recovery without the
# TPM credential. It only uses qemu, swtpm and ssh; it never changes the host.
set -euo pipefail

if [[ "$(id -u)" -eq 0 ]]; then
    echo "refusing to run as root; run as the normal project user" >&2
    exit 1
fi

REPO="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"
WORK="${KEEP07_VM_WORK:-$REPO/target/keep07-vm}"
CACHE="$WORK/cache"
IMAGE="${KEEP07_VM_IMAGE:-$CACHE/Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2}"
IMAGE_URL="https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2"
IMAGE_SHA256="50bdc5e70f6a24f540932d15411c1c6ae9fcfa40fb990d876d83c5cc823b2ad0"
OVMF_CODE=/usr/share/edk2/ovmf/OVMF_CODE.fd
OVMF_VARS=/usr/share/edk2/ovmf/OVMF_VARS.fd

for tool in qemu-system-x86_64 qemu-img swtpm genisoimage ssh ssh-keygen curl python3; do
    command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 1; }
done
[[ -r /dev/kvm && -w /dev/kvm ]] || { echo "/dev/kvm is not available to this user" >&2; exit 1; }
[[ -f "$OVMF_CODE" && -f "$OVMF_VARS" ]] || { echo "OVMF firmware is missing" >&2; exit 1; }
if [[ "$(uname -m)" != "x86_64" ]]; then
    echo "this proof needs an x86_64 host" >&2
    exit 1
fi

mkdir -p "$WORK" "$CACHE"
RUN_DIR="$(mktemp -d "$WORK/run.XXXXXX")"
chmod 0700 "$RUN_DIR"
KEY="$RUN_DIR/id_ed25519"
PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
SSH_OPTS=(-q -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
    -o ConnectTimeout=4 -o LogLevel=ERROR -i "$KEY" -p "$PORT")

remote() {
    ssh "${SSH_OPTS[@]}" titan@127.0.0.1 "$@"
}

cleanup() {
    local status=$?
    trap - EXIT
    if [[ -f "$RUN_DIR/qemu.pid" ]]; then
        local qemu_pid
        qemu_pid="$(cat "$RUN_DIR/qemu.pid" 2>/dev/null || true)"
        if [[ -n "$qemu_pid" ]]; then
            kill "$qemu_pid" 2>/dev/null || true
            sleep 3
            kill -9 "$qemu_pid" 2>/dev/null || true
        fi
    fi
    if [[ -f "$RUN_DIR/tpm/swtpm.pid" ]]; then
        local swtpm_pid
        swtpm_pid="$(cat "$RUN_DIR/tpm/swtpm.pid" 2>/dev/null || true)"
        if [[ -n "$swtpm_pid" ]]; then
            kill "$swtpm_pid" 2>/dev/null || true
        fi
    fi
    if [[ "$status" -eq 0 && "${KEEP07_VM_KEEP:-0}" != "1" ]]; then
        rm -rf "$RUN_DIR"
    else
        echo "keep07-vm: kept VM state at $RUN_DIR" >&2
    fi
    exit "$status"
}
trap cleanup EXIT

wait_ssh() {
    local attempts="${1:-150}"
    for _ in $(seq 1 "$attempts"); do
        if remote 'test -f /tmp/cloud-init-ready' >/dev/null 2>&1; then
            return 0
        fi
        sleep 2
    done
    return 1
}

echo "building atlas-keepd and the KEEP-07 adversarial test"
cargo build --release -p atlas-keep --bin atlas-keepd
cargo build -p atlas-keep --bin atlas-keepd
TEST_BIN="$(cargo test -p atlas-keep --test adversarial --no-run --message-format=json 2>/dev/null \
    | python3 -c '
import json, sys
path = None
for line in sys.stdin:
    try:
        msg = json.loads(line)
    except json.JSONDecodeError:
        continue
    if msg.get("reason") == "compiler-artifact":
        target = msg.get("target") or {}
        if target.get("name") == "adversarial" and msg.get("executable"):
            path = msg["executable"]
if not path:
    sys.exit("adversarial test binary not found in cargo output")
print(path)
')"
[[ -x "$TEST_BIN" ]] || { echo "adversarial test binary is missing" >&2; exit 1; }

if [[ ! -f "$IMAGE" ]]; then
    echo "downloading Fedora 45 cloud image"
    curl -fL --retry 3 -o "$IMAGE" "$IMAGE_URL"
fi
echo "$IMAGE_SHA256  $IMAGE" | sha256sum -c -

echo "preparing disposable VM state in $RUN_DIR"
mkdir -p "$RUN_DIR/seed" "$RUN_DIR/tpm"
chmod 0700 "$RUN_DIR/tpm"
cp "$OVMF_VARS" "$RUN_DIR/vars.fd"
qemu-img create -f qcow2 -b "$IMAGE" -F qcow2 "$RUN_DIR/disk.qcow2" 20G >/dev/null
ssh-keygen -q -t ed25519 -N '' -f "$KEY"
cat > "$RUN_DIR/seed/user-data" <<EOF
#cloud-config
users:
  - name: titan
    uid: 1000
    groups: wheel
    shell: /bin/bash
    lock_passwd: true
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys:
      - $(cat "$KEY.pub")
ssh_pwauth: false
disable_root: true
write_files:
  - path: /etc/keep07-vm-sentinel
    permissions: '0644'
    content: |
      keep07 disposable VM proof
growpart:
  mode: auto
  devices: ['/']
runcmd:
  - [ sh, -c, "echo cloud-init-ready > /tmp/cloud-init-ready" ]
EOF
cat > "$RUN_DIR/seed/meta-data" <<EOF
instance-id: keep07-vm-$(date +%s)-$$
local-hostname: keep07-vm
EOF
(cd "$RUN_DIR/seed" && genisoimage -quiet -output ../seed.iso -volid cidata -joliet -rock user-data meta-data)

PASSPHRASE="keep07-vm-recovery-$(python3 -c 'import secrets; print(secrets.token_hex(12))')"
FORGED_MARKER="KEEP07-VM-FORGED-$$-$(date +%s%N)"

swtpm socket --tpm2 --tpmstate dir="$RUN_DIR/tpm" \
    --ctrl type=unixio,path="$RUN_DIR/tpm/swtpm.sock" \
    --flags not-need-init,startup-clear \
    --log level=5,file="$RUN_DIR/tpm/swtpm.log" \
    --daemon --pid file="$RUN_DIR/tpm/swtpm.pid"
qemu-system-x86_64 \
    -enable-kvm -machine q35 -cpu host -smp 4 -m 4096 \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE" \
    -drive if=pflash,format=raw,file="$RUN_DIR/vars.fd" \
    -drive file="$RUN_DIR/disk.qcow2",if=virtio,format=qcow2,cache=directsync \
    -drive file="$RUN_DIR/seed.iso",media=cdrom,readonly=on \
    -chardev socket,id=chrtpm,path="$RUN_DIR/tpm/swtpm.sock" \
    -tpmdev emulator,id=tpm0,chardev=chrtpm \
    -device tpm-crb,tpmdev=tpm0 \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:"$PORT"-:22 \
    -device virtio-net-pci,netdev=net0 \
    -display none -serial file:"$RUN_DIR/serial.log" \
    -pidfile "$RUN_DIR/qemu.pid" -daemonize

echo "booting disposable VM on port $PORT with vTPM"
if ! wait_ssh 150; then
    echo "keep07-vm: SSH did not become ready" >&2
    tail -50 "$RUN_DIR/serial.log" >&2 || true
    exit 1
fi
echo "keep07-vm: SSH ready"

remote 'mkdir -p /home/titan/atlas-rust/target/release /home/titan/atlas-rust/target/debug \
    /home/titan/atlas-rust/target/keep07-vm /home/titan/atlas-rust/scripts \
    /home/titan/atlas-rust/packaging/systemd /home/titan/atlas-rust/crates/atlas-keep/tests'
tar -C "$REPO" -cf - \
    scripts/install-keep-system.sh scripts/keep07_vm_probe.py scripts/keep07_vm_failover.py \
    scripts/keep07_vm_sweep.py scripts/keep07-vm-guest.sh \
    packaging/systemd/atlas-keep.service crates/atlas-keep/tests/pty_prompt.py \
    target/release/atlas-keepd target/debug/atlas-keepd \
    | remote 'tar -C /home/titan/atlas-rust -xf -'
cat "$TEST_BIN" | remote 'cat > /home/titan/atlas-rust/target/keep07-vm/adversarial-test'
printf '%s\n' "$PASSPHRASE" | remote 'umask 077; cat > /home/titan/recovery-pass'
remote 'chmod 0755 /home/titan/atlas-rust/scripts/install-keep-system.sh \
    /home/titan/atlas-rust/scripts/keep07_vm_probe.py \
    /home/titan/atlas-rust/scripts/keep07_vm_failover.py \
    /home/titan/atlas-rust/scripts/keep07_vm_sweep.py \
    /home/titan/atlas-rust/scripts/keep07-vm-guest.sh \
    /home/titan/atlas-rust/crates/atlas-keep/tests/pty_prompt.py \
    /home/titan/atlas-rust/target/keep07-vm/adversarial-test \
    /home/titan/atlas-rust/target/debug/atlas-keepd'

echo "== prepare VM =="
remote 'bash /home/titan/atlas-rust/scripts/keep07-vm-guest.sh prepare'
echo "== install Keep on real layout with vTPM-sealed credential =="
remote "bash /home/titan/atlas-rust/scripts/keep07-vm-guest.sh install /home/titan/recovery-pass '$FORGED_MARKER'"

echo "== run KEEP-07 adversarial proof inside the VM =="
remote 'bash /home/titan/atlas-rust/scripts/keep07-vm-guest.sh attack' 2>&1 | tee "$RUN_DIR/attack.log"
mapfile -t MARKERS < <(sed -n 's/.*keep07-marker: [^=]*=//p' "$RUN_DIR/attack.log")
CVV="$(sed -n 's/.*keep07-marker: cvv=//p' "$RUN_DIR/attack.log")"
LONG_MARKERS=()
for marker in "${MARKERS[@]}"; do
    if [[ "$marker" =~ ^[0-9]{4}$ ]]; then
        continue
    fi
    LONG_MARKERS+=("$marker")
done
[[ "${#MARKERS[@]}" -eq 9 ]] || { echo "expected 9 markers, got ${#MARKERS[@]}" >&2; exit 1; }
[[ "${#LONG_MARKERS[@]}" -eq 8 ]] || { echo "expected 8 long markers, got ${#LONG_MARKERS[@]}" >&2; exit 1; }
[[ -n "$CVV" ]] || { echo "CVV marker missing" >&2; exit 1; }
grep -q '^keep07: attacks=16 markers=9 surfaces=.* marker_hits=0$' "$RUN_DIR/attack.log"
grep -q '^keep07-attack: ' "$RUN_DIR/attack.log"
[[ "$(grep -c '^keep07-attack: ' "$RUN_DIR/attack.log")" -eq 16 ]]
grep -q '^test result: ok\. 1 passed' "$RUN_DIR/attack.log"

sweep_vm() {
    local label="$1"
    local out
    # Send markers on stdin so sudo never records them in audit/journal.
    out="$({ printf 'cvv=%s\n' "$CVV"; printf '%s\n' "${LONG_MARKERS[@]}" "$FORGED_MARKER"; } \
        | ssh "${SSH_OPTS[@]}" titan@127.0.0.1 \
            'sudo python3 /home/titan/atlas-rust/scripts/keep07_vm_sweep.py')"
    printf '%s\n' "$out"
    grep -q 'marker_hits=0$' <<<"$out"
}
echo "== sweep VM filesystem for markers =="
sweep_vm after_attack

echo "== reboot the VM =="
BOOT_OLD="$(remote 'cat /proc/sys/kernel/random/boot_id')"
remote 'sudo systemctl reboot' >/dev/null 2>&1 || true
BOOT_NEW=""
for _ in $(seq 1 150); do
    candidate="$(remote 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null || true)"
    if [[ -n "$candidate" && "$candidate" != "$BOOT_OLD" ]]; then
        BOOT_NEW="$candidate"
        break
    fi
    sleep 2
done
[[ -n "$BOOT_NEW" ]] || { echo "VM did not reboot to a new boot id" >&2; exit 1; }
echo "keep07-vm-reboot: boot_id changed $BOOT_OLD -> $BOOT_NEW"
echo "== verify TPM credential and recovery after reboot =="
remote "bash /home/titan/atlas-rust/scripts/keep07-vm-guest.sh post_reboot /home/titan/recovery-pass '$FORGED_MARKER'"
sweep_vm after_reboot

echo "== prove recovery passphrase failover without the TPM credential =="
remote 'bash /home/titan/atlas-rust/scripts/keep07-vm-guest.sh failover /home/titan/recovery-pass'
sweep_vm after_failover

remote 'sudo poweroff' >/dev/null 2>&1 || true
for _ in $(seq 1 60); do
    if [[ -f "$RUN_DIR/qemu.pid" ]] && ! kill -0 "$(cat "$RUN_DIR/qemu.pid")" 2>/dev/null; then
        break
    fi
    sleep 1
done

echo "keep07-vm-proof: installed layout, vTPM credential, attacks, reboot, recovery, failover and sweeps passed"
echo "KEEP07_VM_PROOF_PASS"
