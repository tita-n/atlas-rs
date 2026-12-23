#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
daemon="$repo_root/target/release/atlas-daemon"
cli="$repo_root/target/release/atlas"

for binary in "$daemon" "$cli" "$(command -v unshare)" "$(command -v setpriv)"; do
    if [[ ! -x "$binary" ]]; then
        echo "verify-peer-uid.sh: missing executable: $binary" >&2
        exit 1
    fi
done

user_name="$(id -un)"
subuid_entry="$(awk -F: -v user="$user_name" '$1 == user { print $2 ":" $3; exit }' /etc/subuid)"
subgid_entry="$(awk -F: -v user="$user_name" '$1 == user { print $2 ":" $3; exit }' /etc/subgid)"
if [[ -z "$subuid_entry" || -z "$subgid_entry" ]]; then
    echo "verify-peer-uid.sh: need /etc/subuid and /etc/subgid entries for $user_name" >&2
    exit 1
fi
subuid_start="${subuid_entry%%:*}"
subgid_start="${subgid_entry%%:*}"
uid="$(id -u)"
gid="$(id -g)"

tmp_root="$(mktemp -d /tmp/opencode/atlas-peer-uid.XXXXXX)"
daemon_pid=""
cleanup() {
    if [[ -n "$daemon_pid" ]] && kill -0 "$daemon_pid" 2>/dev/null; then
        kill -TERM "$daemon_pid" 2>/dev/null || true
        wait "$daemon_pid" 2>/dev/null || true
    fi
    rm -rf "$tmp_root"
}
trap cleanup EXIT

chmod 0755 "$tmp_root"
mkdir -p "$tmp_root/client-home" "$tmp_root/client-config"
chmod 0755 "$tmp_root/client-home" "$tmp_root/client-config"
install -m 0755 "$cli" "$tmp_root/atlas-client"

server_env=(
    "HOME=$tmp_root/home"
    "XDG_CONFIG_HOME=$tmp_root/config"
    "XDG_DATA_HOME=$tmp_root/data"
    "XDG_STATE_HOME=$tmp_root/state"
    "XDG_RUNTIME_DIR=$tmp_root/runtime"
)
client_env=(
    "HOME=$tmp_root/client-home"
    "XDG_CONFIG_HOME=$tmp_root/client-config"
    "XDG_DATA_HOME=$tmp_root/client-data"
    "XDG_STATE_HOME=$tmp_root/client-state"
    "XDG_RUNTIME_DIR=$tmp_root/runtime"
)

env "${server_env[@]}" "$daemon" >"$tmp_root/daemon.log" 2>&1 &
daemon_pid=$!

socket="$tmp_root/runtime/atlas/daemon.sock"
ready=0
for _ in {1..100}; do
    if env "${client_env[@]}" "$tmp_root/atlas-client" ping >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 0.05
done
if [[ "$ready" -ne 1 ]]; then
    echo "verify-peer-uid.sh: daemon did not become ready" >&2
    cat "$tmp_root/daemon.log" >&2
    exit 1
fi

# Make the temporary socket reachable by the subordinate UID. This changes
# only the throwaway test root, never the real Atlas runtime directory.
chmod 0755 "$tmp_root/runtime" "$tmp_root/runtime/atlas"
chmod 0666 "$socket"
stat -c 'socket mode %a %F' "$socket"

set +e
cross_output="$(
    env "${client_env[@]}" \
        unshare --user \
        --map-users="0:$uid:1" --map-users="1:$subuid_start:1" \
        --map-groups="0:$gid:1" --map-groups="1:$subgid_start:1" \
        setpriv --reuid=1 --regid=1 --clear-groups \
        "$tmp_root/atlas-client" ping 2>&1
)"
cross_status=$?
set -e
echo "cross-uid client exit: $cross_status"
echo "cross-uid client output: $cross_output"
if [[ "$cross_status" -eq 0 ]]; then
    echo "verify-peer-uid.sh: other-UID peer was unexpectedly accepted" >&2
    exit 1
fi

sleep 0.1
if ! grep -q 'rejected socket peer from another user' "$tmp_root/daemon.log"; then
    echo "verify-peer-uid.sh: daemon did not log peer rejection" >&2
    cat "$tmp_root/daemon.log" >&2
    exit 1
fi
grep 'rejected socket peer from another user' "$tmp_root/daemon.log"

env "${client_env[@]}" "$tmp_root/atlas-client" ping
env "${client_env[@]}" "$tmp_root/atlas-client" daemon stop
wait "$daemon_pid"
daemon_pid=""
if [[ -e "$socket" ]]; then
    echo "verify-peer-uid.sh: socket was not removed" >&2
    exit 1
fi
echo "same-uid client accepted; other-uid client rejected; socket cleaned up"
