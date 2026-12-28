#!/usr/bin/env python3
"""Probe the installed Keep daemon socket from a disposable VM.

Modes:
  status SOCKET       send a typed status request and require ok + unlocked
  forged SOCKET MARK  send forged requests containing MARK; require denial and no echo
  wronguid SOCKET     send status and require the peer-credential denial
"""

import json
import socket
import sys


def request(sock_path: str, payload: object) -> str:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(5)
    sock.connect(sock_path)
    sock.sendall((json.dumps(payload) + "\n").encode())
    data = b""
    while not data.endswith(b"\n"):
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    sock.close()
    return data.decode(errors="replace").strip()


def main() -> int:
    if len(sys.argv) < 3:
        print("usage: keep07_vm_probe.py status|forged|wronguid SOCKET [MARKER]", file=sys.stderr)
        return 2
    mode = sys.argv[1]
    sock_path = sys.argv[2]
    if mode == "status":
        raw = request(sock_path, {"operation": "status"})
        response = json.loads(raw)
        print(f"keep07-vm-status: {raw}")
        if not response.get("ok") or response.get("result", {}).get("locked") is not False:
            print("status probe failed", file=sys.stderr)
            return 1
        return 0
    if mode == "forged":
        if len(sys.argv) < 4:
            print("forged mode requires a marker", file=sys.stderr)
            return 2
        marker = sys.argv[3]
        payloads = [
            {"operation": "get_secret", "item": marker},
            {"operation": "pay", "card": marker, "cvv": "0000"},
            {"operation": "reveal", "marker": marker},
            {"operation": "operation_status", "operation_id": marker},
        ]
        denied = 0
        for payload in payloads:
            raw = request(sock_path, payload)
            if marker in raw:
                print("forged request leaked marker", file=sys.stderr)
                return 1
            response = json.loads(raw)
            if response.get("ok") is not False:
                print(f"forged request accepted: {raw}", file=sys.stderr)
                return 1
            denied += 1
        print(f"keep07-vm-forged: requests={len(payloads)} denied={denied} marker_hits=0")
        return 0
    if mode == "wronguid":
        try:
            raw = request(sock_path, {"operation": "status"})
        except PermissionError:
            print("keep07-vm-wronguid: denied_at_connect")
            return 0
        except (ConnectionResetError, BrokenPipeError):
            print("keep07-vm-wronguid: denied_connection_closed")
            return 0
        if not raw:
            print("keep07-vm-wronguid: denied_empty_response")
            return 0
        response = json.loads(raw)
        if response.get("ok") is not False:
            print(f"wrong uid was accepted: {raw}", file=sys.stderr)
            return 1
        print("keep07-vm-wronguid: denied_value_free")
        return 0
    print(f"unknown mode: {mode}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
