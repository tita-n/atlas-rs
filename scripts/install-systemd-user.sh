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
fi

build_dir="$source_copy/target/release"
for binary in atlas atlas-daemon atlas-broker atlas-sandbox-helper atlas-sandbox-probe; do
    if [[ ! -x "$build_dir/$binary" ]]; then
        echo "install-systemd-user.sh: release binary missing: $binary" >&2
        exit 1
    fi
done

unit_source="$source_copy/packaging/systemd/atlas-daemon.service"
unit_destination="$unit_dir/atlas-daemon.service"

if [[ -n "$staged_install" ]]; then
    install -d -m 0700 "$bin_dir"
    install -d "$unit_dir"
    for binary in atlas atlas-daemon atlas-broker atlas-sandbox-helper atlas-sandbox-probe; do
        install -m 0755 "$build_dir/$binary" "$bin_dir/$binary"
    done
    sed "s|%h/.local/bin|$bin_dir|g" "$unit_source" >"$unit_destination"
    chmod 0644 "$unit_destination"
    sed "s|%h/.local/bin|$bin_dir|g" "$source_copy/packaging/systemd/atlas-broker.service" \
        >"$staged_install/systemd/user/atlas-broker.service"
    chmod 0644 "$staged_install/systemd/user/atlas-broker.service"
    echo "Staged verified Atlas binaries in $bin_dir"
    echo "Staged systemd user unit in $unit_destination"
    exit 0
fi

broker_bin="$HOME/.local/bin/atlas-broker"
runtime_dir="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
broker_socket="$runtime_dir/atlas/broker.sock"
if [[ ! -x "$broker_bin" ]]; then
    echo "install-systemd-user.sh: installed broker is unavailable; refusing direct host installation." >&2
    exit 1
fi
echo "Checks passed: formatting, complete workspace test suite, and release build."
echo "The separate broker will show the exact update plan and require confirmation."
"$broker_bin" apply-update "$broker_socket" "$source_copy"
