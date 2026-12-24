#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: install-systemd-user.sh

Copy the current tracked source into a private staging directory, format-check,
test, and build release binaries there. In a live install, show the checks and
require the user to type INSTALL before replacing binaries. If service restart
or readiness fails, restore the previous binaries/unit and restart the prior
daemon.

Environment:
  ATLAS_INSTALL_ROOT  Stage the install under this directory and skip systemd
                      commands and the interactive install approval. Intended
                      for disposable tests only.
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    exit 0
elif [[ "$#" -gt 0 ]]; then
    echo "install-systemd-user.sh: unexpected argument: $1" >&2
    usage >&2
    exit 2
fi

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
stage_root="$(mktemp -d "${TMPDIR:-/tmp}/atlas-update.XXXXXXXX")"
chmod 0700 "$stage_root"
cleanup() {
    rm -rf -- "$stage_root"
}
trap cleanup EXIT

source_copy="$stage_root/source"
mkdir -m 0700 "$source_copy"
(
    cd "$repo_root"
    git ls-files -z --cached | tar --null -T - -cf - | tar -C "$source_copy" -xf -
)

echo "Atlas update preparation (isolated source copy)"
echo "Source: tracked working-tree files copied to a private temporary directory."
(
    cd "$source_copy"
    cargo fmt --check
    cargo test --locked --workspace
    cargo build --release --locked --bins
)
echo "Checks passed: formatting, complete workspace test suite, and release build."

staged_install="${ATLAS_INSTALL_ROOT:-}"
if [[ -n "$staged_install" ]]; then
    bin_dir="$staged_install/bin"
    unit_dir="$staged_install/systemd/user"
else
    bin_dir="$HOME/.local/bin"
    unit_dir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
    echo "This will replace the installed Atlas binaries and restart atlas-daemon.service."
    echo "The prior binaries and unit will be restored if the new daemon fails health checks."
    printf 'Type INSTALL to approve this change: ' >/dev/tty
    IFS= read -r approval </dev/tty
    if [[ "$approval" != "INSTALL" ]]; then
        echo "Install cancelled; the installed Atlas files were not changed."
        exit 1
    fi
fi

build_dir="$source_copy/target/release"
for binary in atlas atlas-daemon atlas-sandbox-helper atlas-sandbox-probe; do
    if [[ ! -x "$build_dir/$binary" ]]; then
        echo "install-systemd-user.sh: release binary missing: $binary" >&2
        exit 1
    fi
done

unit_source="$source_copy/packaging/systemd/atlas-daemon.service"
unit_destination="$unit_dir/atlas-daemon.service"
install -d -m 0700 "$bin_dir"
install -d "$unit_dir"

if [[ -n "$staged_install" ]]; then
    for binary in atlas atlas-daemon atlas-sandbox-helper atlas-sandbox-probe; do
        install -m 0755 "$build_dir/$binary" "$bin_dir/$binary"
    done
    sed "s|%h/.local/bin|$bin_dir|g" "$unit_source" >"$unit_destination"
    chmod 0644 "$unit_destination"
    echo "Staged verified Atlas binaries in $bin_dir"
    echo "Staged systemd user unit in $unit_destination"
    exit 0
fi

backup_root="$stage_root/backup"
mkdir -m 0700 "$backup_root"
had_binary=()
binary_names=(atlas atlas-daemon atlas-sandbox-helper atlas-sandbox-probe)
for index in "${!binary_names[@]}"; do
    name="${binary_names[$index]}"
    if [[ -e "$bin_dir/$name" ]]; then
        cp -p -- "$bin_dir/$name" "$backup_root/$name"
        had_binary[$index]=1
    else
        had_binary[$index]=0
    fi
done
had_unit=0
if [[ -e "$unit_destination" ]]; then
    cp -p -- "$unit_destination" "$backup_root/atlas-daemon.service"
    had_unit=1
fi
was_enabled=0
if systemctl --user is-enabled --quiet atlas-daemon.service; then
    was_enabled=1
fi

rollback() {
    local index name
    echo "Atlas update failed; restoring the prior installation." >&2
    for index in "${!binary_names[@]}"; do
        name="${binary_names[$index]}"
        if [[ "${had_binary[$index]}" == "1" ]]; then
            install -m 0755 "$backup_root/$name" "$bin_dir/$name" || true
        else
            rm -f -- "$bin_dir/$name"
        fi
    done
    if [[ "$had_unit" == "1" ]]; then
        install -m 0644 "$backup_root/atlas-daemon.service" "$unit_destination" || true
    else
        rm -f -- "$unit_destination"
    fi
    systemctl --user daemon-reload || true
    if [[ "$was_enabled" == "0" ]]; then
        systemctl --user disable atlas-daemon.service || true
    fi
    systemctl --user restart atlas-daemon.service || true
}

deploy_update() {
    local binary runtime_dir ready
    for binary in "${binary_names[@]}"; do
        install -m 0755 "$build_dir/$binary" "$bin_dir/$binary" || return 1
    done
    install -m 0644 "$unit_source" "$unit_destination" || return 1
    systemctl --user daemon-reload || return 1
    systemctl --user enable atlas-daemon.service || return 1
    systemctl --user restart atlas-daemon.service || return 1

    runtime_dir="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
    ready=0
    for _ in {1..50}; do
        if XDG_RUNTIME_DIR="$runtime_dir" "$bin_dir/atlas" ping >/dev/null 2>&1; then
            ready=1
            break
        fi
        sleep 0.1
    done
    if [[ "$ready" != "1" ]]; then
        systemctl --user --no-pager --full status atlas-daemon.service >&2 || true
        journalctl --user -u atlas-daemon.service -n 20 --no-pager >&2 || true
        return 1
    fi
}

if ! deploy_update; then
    rollback
    echo "Atlas update did not pass its install or health check; previous installation restored." >&2
    exit 1
fi

echo "Atlas update installed and atlas-daemon.service passed its ping health check."
systemctl --user --no-pager --full status atlas-daemon.service
