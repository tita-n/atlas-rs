#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: install-keep-system.sh [AGENT_USER]

Install the isolated Atlas Keep daemon and its systemd unit. Must be run as
root in a live install; use ATLAS_KEEP_INSTALL_ROOT to stage files under a
private disposable directory without changing the host.

The script never edits TPM udev rules, device ownership/permissions, disk
encryption, or boot settings. It provisions the master key directly from
/dev/urandom into systemd-creds --with-key=tpm2 without writing a plaintext
key file. The service receives only the decrypted 32-byte credential file via
LoadCredentialEncrypted=; it needs no TPM device access.
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    exit 0
fi

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
binary="$repo_root/target/release/atlas-keepd"
unit="$repo_root/packaging/systemd/atlas-keep.service"

if [[ ! -x "$binary" ]]; then
    echo "install-keep-system.sh: release binary missing; run: cargo build --release -p atlas-keep" >&2
    exit 1
fi

if [[ -n "${ATLAS_KEEP_INSTALL_ROOT:-}" ]]; then
    root="$ATLAS_KEEP_INSTALL_ROOT"
    install -d -m 0700 "$root/etc/atlas-keep"
    install -d -m 0755 "$root/etc/systemd/system"
    install -d -m 0755 "$root/usr/local/libexec"
    install -m 0755 "$binary" "$root/usr/local/libexec/atlas-keepd"
    install -m 0644 "$unit" "$root/etc/systemd/system/atlas-keep.service"
    printf 'ATLAS_KEEP_OWNER=atlas-owner\nATLAS_KEEP_AGENT_UID=%s\n' "$(id -u)" \
        >"$root/etc/atlas-keep/service.env"
    chmod 0600 "$root/etc/atlas-keep/service.env"
    echo "Staged atlas-keepd, unit, and owner/agent configuration under $root"
    exit 0
fi

if [[ "$(id -u)" -ne 0 ]]; then
    echo "install-keep-system.sh: live installation must run as root (or set ATLAS_KEEP_INSTALL_ROOT)" >&2
    exit 1
fi

agent_user="${1:-${SUDO_USER:-}}"
if [[ -z "$agent_user" ]]; then
    echo "install-keep-system.sh: AGENT_USER is required (the human account allowed to call Keep)" >&2
    exit 1
fi
agent_uid="$(id -u "$agent_user")"
owner_name="$(getent passwd "$agent_uid" | cut -d: -f1)"
if [[ -z "$owner_name" ]]; then
    echo "install-keep-system.sh: could not resolve owner for $agent_user" >&2
    exit 1
fi
if ! getent passwd atlas-keep >/dev/null; then
    echo "install-keep-system.sh: dedicated atlas-keep user is missing; create it first" >&2
    exit 1
fi

install -d -m 0700 -o root -g root /etc/atlas-keep
install -d -m 0755 -o root -g root /usr/local/libexec
install -m 0755 -o root -g root "$binary" /usr/local/libexec/atlas-keepd

service_env_tmp="$(mktemp /etc/atlas-keep/.service.env.XXXXXXXX)"
{
    printf 'ATLAS_KEEP_OWNER=%s\n' "$owner_name"
    printf 'ATLAS_KEEP_AGENT_UID=%s\n' "$agent_uid"
} >"$service_env_tmp"
chmod 0600 "$service_env_tmp"
mv -f "$service_env_tmp" /etc/atlas-keep/service.env

credential=/etc/atlas-keep/master-key.cred
if [[ ! -e "$credential" ]]; then
    credential_dir_tmp="$(mktemp -d /etc/atlas-keep/.cred.XXXXXXXX)"
    trap 'rm -rf -- "${credential_dir_tmp:-}"' EXIT
    credential_tmp="$credential_dir_tmp/master-key.cred"
    head -c 32 /dev/urandom |
        /usr/bin/systemd-creds encrypt --with-key=tpm2 --name=atlas-keep-master-key - "$credential_tmp"
    chmod 0600 "$credential_tmp"
    mv -f "$credential_tmp" "$credential"
    rm -rf -- "$credential_dir_tmp"
    trap - EXIT
fi
chmod 0600 "$credential"

install -m 0644 -o root -g root "$unit" /etc/systemd/system/atlas-keep.service
systemctl daemon-reload
systemctl enable atlas-keep.service
systemctl restart atlas-keep.service
for _ in $(seq 1 50); do
    if systemctl is-active --quiet atlas-keep.service && [[ -S /run/atlas-keep/agent.sock ]]; then
        echo "Atlas Keep installed and active; socket /run/atlas-keep/agent.sock is ready. Vault remains owned by atlas-keep under /var/lib/atlas-keep."
        exit 0
    fi
    sleep 0.1
done
echo "install-keep-system.sh: atlas-keep.service did not become ready" >&2
systemctl --no-pager --full status atlas-keep.service >&2 || true
exit 1
