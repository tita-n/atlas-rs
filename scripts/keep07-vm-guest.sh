#!/usr/bin/env bash
# Runs only inside the disposable KEEP-07 VM. The sentinel file is created by
# cloud-init in the VM; this script refuses to run anywhere else.
set -euo pipefail

SENTINEL=/etc/keep07-vm-sentinel
if [[ ! -f "$SENTINEL" ]]; then
    echo "keep07-vm-guest: refusing to run outside the disposable KEEP-07 VM" >&2
    exit 1
fi

REPO=/home/titan/atlas-rust
KEEPD=/usr/local/libexec/atlas-keepd
PTY="$REPO/crates/atlas-keep/tests/pty_prompt.py"
PROBE="$REPO/scripts/keep07_vm_probe.py"
FAILOVER="$REPO/scripts/keep07_vm_failover.py"
STATE=/var/lib/atlas-keep
SOCKET=/run/atlas-keep/agent.sock

wait_service() {
    for _ in $(seq 1 100); do
        if systemctl is-active --quiet atlas-keep.service && [[ -S "$SOCKET" ]]; then
            return 0
        fi
        sleep 0.1
    done
    echo "keep07-vm-guest: atlas-keep.service did not become ready" >&2
    systemctl --no-pager --full status atlas-keep.service >&2 || true
    return 1
}

check_installed_layout() {
    systemctl is-active --quiet atlas-keep.service
    [[ -S "$SOCKET" ]]
    [[ "$(sudo stat -c '%U:%G %a' /etc/atlas-keep)" == "root:root 700" ]]
    [[ "$(sudo stat -c '%U:%G %a' /etc/atlas-keep/master-key.cred)" == "root:root 600" ]]
    [[ "$(sudo stat -c '%U:%G %a' /etc/atlas-keep/service.env)" == "root:root 600" ]]
    [[ "$(sudo stat -c '%U:%G %a' /etc/systemd/system/atlas-keep.service)" == "root:root 644" ]]
    [[ "$(sudo stat -c '%U:%G %a' /usr/local/libexec/atlas-keepd)" == "root:root 755" ]]
    local bad
    bad=$(sudo find "$STATE" -type d \( ! -user atlas-keep -o ! -group atlas-keep -o ! -perm 0700 \) -print -quit)
    [[ -z "$bad" ]]
    bad=$(sudo find "$STATE" -type f \( ! -user atlas-keep -o ! -group atlas-keep -o ! -perm 0600 \) -print -quit)
    [[ -z "$bad" ]]
    local pid
    pid=$(systemctl show -p MainPID --value atlas-keep.service)
    [[ -n "$pid" ]]
    [[ "$(ps -o user= -p "$pid" | tr -d '[:space:]')" == "atlas-keep" ]]
    [[ "$(awk '/^CapEff:/{print $2}' "/proc/$pid/status")" == "0000000000000000" ]]
    sudo test -f /run/credentials/atlas-keep.service/atlas-keep-master-key
    [[ "$(sudo systemd-creds decrypt --name=atlas-keep-master-key /etc/atlas-keep/master-key.cred - | wc -c)" -eq 32 ]]
    echo "keep07-vm-layout: user=atlas-keep state=0700 files=0600 tpm_credential=32B caps=empty"
}

case "${1:-}" in
prepare)
    command -v python3 >/dev/null || sudo dnf -y install python3
    curl -fL --retry 3 -o /tmp/google-chrome.rpm \
        https://dl.google.com/linux/direct/google-chrome-stable_current_x86_64.rpm
    sudo dnf -y --nogpgcheck --setopt=install_weak_deps=False install /tmp/google-chrome.rpm
    rm -f /tmp/google-chrome.rpm
    test -x /usr/bin/google-chrome
    /usr/bin/google-chrome --version
    systemd-analyze has-tpm2 | head -1 | grep -qx yes
    echo "keep07-vm-prepare: chrome and vTPM ready"
    ;;
install)
    passfile="${2:?passphrase file required}"
    forged="${3:?forged marker required}"
    id atlas-keep >/dev/null 2>&1 || \
        sudo useradd --system --user-group --home-dir /var/lib/atlas-keep \
            --shell /usr/sbin/nologin atlas-keep
    cd "$REPO"
    sudo ./scripts/install-keep-system.sh titan
    wait_service
    check_installed_layout
    python3 "$PROBE" status "$SOCKET"
    sudo install -m 0755 "$PROBE" /usr/local/libexec/keep07_vm_probe.py
    sudo -u nobody python3 /usr/local/libexec/keep07_vm_probe.py wronguid "$SOCKET"
    python3 "$PROBE" forged "$SOCKET" "$forged"

    setup_pass=$(mktemp /home/titan/recovery-pass-setup.XXXXXX)
    chmod 0600 "$setup_pass"
    { cat "$passfile"; cat "$passfile"; } > "$setup_pass"
    setup_out=$(sudo python3 "$PTY" "$setup_pass" "$KEEPD" recovery setup \
        --owner titan --credential-dir /run/credentials/atlas-keep.service --drop-to atlas-keep)
    rm -f "$setup_pass"
    printf '%s\n' "$setup_out"
    grep -Fq "Keep recovery passphrase installed and verified for owner titan." <<<"$setup_out"
    [[ "$(sudo stat -c '%U:%G %a' "$STATE/vault/data/recovery.akr")" == "atlas-keep:atlas-keep 600" ]]

    verify_out=$(sudo python3 "$PTY" "$passfile" "$KEEPD" recovery verify \
        --owner titan --drop-to atlas-keep)
    printf '%s\n' "$verify_out"
    grep -Fq "Keep recovery passphrase verified for owner titan." <<<"$verify_out"
    echo "keep07-vm-install: INSTALLED_LAYOUT_RECOVERY_OK"
    ;;
attack)
    test -x "$REPO/target/keep07-vm/adversarial-test"
    test -x "$REPO/target/debug/atlas-keepd"
    mkdir -p /home/titan/keep07-tmp /home/titan/keep07-runtime
    chmod 0700 /home/titan/keep07-tmp /home/titan/keep07-runtime
    sudo prlimit --memlock=unlimited -- runuser -u titan -- \
        env -i PATH=/usr/bin:/bin HOME=/home/titan \
            TMPDIR=/home/titan/keep07-tmp XDG_RUNTIME_DIR=/home/titan/keep07-runtime \
            LANG=C.UTF-8 "$REPO/target/keep07-vm/adversarial-test" \
            --nocapture --test-threads=1
    ;;
post_reboot)
    passfile="${2:?passphrase file required}"
    forged="${3:?forged marker required}"
    wait_service
    systemctl is-active --quiet atlas-keep.service
    check_installed_layout
    python3 "$PROBE" status "$SOCKET"
    python3 "$PROBE" forged "$SOCKET" "$forged"
    verify_out=$(sudo python3 "$PTY" "$passfile" "$KEEPD" recovery verify \
        --owner titan --drop-to atlas-keep)
    printf '%s\n' "$verify_out"
    grep -Fq "Keep recovery passphrase verified for owner titan." <<<"$verify_out"
    echo "keep07-vm-reboot: POST_REBOOT_TPM_AND_RECOVERY_OK"
    ;;
failover)
    passfile="${2:?passphrase file required}"
    sudo systemctl stop atlas-keep.service
    for _ in $(seq 1 100); do
        if ! systemctl is-active --quiet atlas-keep.service && [[ ! -S "$SOCKET" ]]; then
            break
        fi
        sleep 0.1
    done
    ! systemctl is-active --quiet atlas-keep.service
    [[ ! -S "$SOCKET" ]]
    sudo install -d -m 0711 -o atlas-keep -g atlas-keep /run/atlas-keep
    runuser_bin=$(command -v runuser)
    failover_out=$(sudo bash -c '
        set -euo pipefail
        ulimit -l unlimited
        exec python3 "$1" "$2" "$3" 1000 1000 40 \
            "$4" -u atlas-keep -- "$5" serve \
            --state-dir /var/lib/atlas-keep --runtime-dir /run/atlas-keep \
            --owner titan --allowed-agent-uid 1000 --idle-lock-secs 600 \
            --credential-dir /nonexistent-keep-credential
    ' _ "$FAILOVER" "$passfile" "$SOCKET" "$runuser_bin" "$KEEPD")
    printf '%s\n' "$failover_out"
    grep -Fq "keep07-vm-failover: FAILOVER_STATUS_OK" <<<"$failover_out"
    grep -Fq "keep07-vm-failover: daemon stopped" <<<"$failover_out"
    sudo rm -rf /run/atlas-keep
    sudo systemctl start atlas-keep.service
    wait_service
    python3 "$PROBE" status "$SOCKET"
    echo "keep07-vm-failover: RECOVERY_WITHOUT_TPM_CREDENTIAL_OK"
    ;;
*)
    echo "usage: keep07-vm-guest.sh prepare|install|attack|post_reboot|failover ..." >&2
    exit 2
    ;;
esac
