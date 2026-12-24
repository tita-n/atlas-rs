#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: install-systemd-user.sh [--no-build]

Build the Atlas binaries, install them under ~/.local/bin, install the
systemd user unit, reload systemd, and restart atlas-daemon.service.

Options:
  --no-build     Use existing target/release binaries instead of building.
  -h, --help     Show this help.

Environment:
  ATLAS_INSTALL_ROOT  Stage the install under this directory and skip systemd
                      commands. Intended for tests.
EOF
}

build=1
for arg in "$@"; do
    case "$arg" in
        --no-build)
            build=0
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "install-systemd-user.sh: unknown argument: $arg" >&2
            usage >&2
            exit 2
            ;;
    esac
done

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
staging_root="${ATLAS_INSTALL_ROOT:-}"

if [[ -n "$staging_root" ]]; then
    bin_dir="$staging_root/bin"
    unit_dir="$staging_root/systemd/user"
else
    bin_dir="$HOME/.local/bin"
    unit_dir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
fi

if [[ "$build" -eq 1 ]]; then
    (cd "$repo_root" && cargo build --release --locked --bins)
fi

for binary in atlas atlas-daemon atlas-sandbox-helper atlas-sandbox-probe; do
    if [[ ! -x "$repo_root/target/release/$binary" ]]; then
        echo "install-systemd-user.sh: missing binary $repo_root/target/release/$binary (run without --no-build)" >&2
        exit 1
    fi
done

install -d -m 0700 "$bin_dir"
install -d "$unit_dir"
install -m 0755 "$repo_root/target/release/atlas" "$bin_dir/atlas"
install -m 0755 "$repo_root/target/release/atlas-daemon" "$bin_dir/atlas-daemon"
install -m 0755 "$repo_root/target/release/atlas-sandbox-helper" "$bin_dir/atlas-sandbox-helper"
install -m 0755 "$repo_root/target/release/atlas-sandbox-probe" "$bin_dir/atlas-sandbox-probe"

unit_source="$repo_root/packaging/systemd/atlas-daemon.service"
unit_destination="$unit_dir/atlas-daemon.service"
if [[ -n "$staging_root" ]]; then
    sed "s|%h/.local/bin|$bin_dir|g" "$unit_source" > "$unit_destination"
    chmod 0644 "$unit_destination"
    echo "staged atlas binaries in $bin_dir"
    echo "staged systemd user unit in $unit_destination"
    exit 0
fi

install -m 0644 "$unit_source" "$unit_destination"
systemctl --user daemon-reload
systemctl --user enable atlas-daemon.service
systemctl --user restart atlas-daemon.service

runtime_dir="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
ready=0
for _ in {1..50}; do
    if XDG_RUNTIME_DIR="$runtime_dir" "$bin_dir/atlas" ping >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 0.1
done
if [[ "$ready" -ne 1 ]]; then
    echo "install-systemd-user.sh: atlas-daemon did not become ready" >&2
    systemctl --user --no-pager --full status atlas-daemon.service >&2 || true
    journalctl --user -u atlas-daemon.service -n 20 --no-pager >&2 || true
    exit 1
fi

systemctl --user --no-pager --full status atlas-daemon.service
