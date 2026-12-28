#!/usr/bin/env python3
"""Run a Keep daemon on a pty, answer its recovery prompt, then check status.

Usage: keep07_vm_failover.py PASSPHRASE_FILE SOCKET OWNER_UID OWNER_GID TIMEOUT COMMAND...
"""

import os
import pty
import select
import signal
import socket
import sys
import time


def request_status(sock_path: str, uid: int, gid: int) -> tuple[bool, str]:
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(read_fd)
        try:
            os.setgroups([])
            os.setgid(gid)
            os.setuid(uid)
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(2)
            sock.connect(sock_path)
            sock.sendall(b'{"operation":"status"}\n')
            data = b""
            while not data.endswith(b"\n"):
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
            sock.close()
            os.write(write_fd, data)
            os._exit(0)
        except Exception as error:  # noqa: BLE001 - child must report any failure
            try:
                os.write(write_fd, str(error).encode())
            except OSError:
                pass
            os._exit(1)
    os.close(write_fd)
    data = b""
    while True:
        chunk = os.read(read_fd, 4096)
        if not chunk:
            break
        data += chunk
    os.close(read_fd)
    _, status = os.waitpid(pid, 0)
    ok = os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0
    return ok, data.decode(errors="replace").strip()


def drain(fd: int, output: bytearray, timeout: float) -> None:
    while True:
        ready, _, _ = select.select([fd], [], [], timeout)
        if not ready:
            return
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            return
        if not chunk:
            return
        output.extend(chunk)
        sys.stdout.buffer.write(chunk)
        sys.stdout.buffer.flush()
        timeout = 0.0


def main() -> int:
    if len(sys.argv) < 8:
        print(
            "usage: keep07_vm_failover.py PASSFILE SOCKET UID GID TIMEOUT COMMAND...",
            file=sys.stderr,
        )
        return 2
    passfile, sock_path = sys.argv[1], sys.argv[2]
    uid, gid = int(sys.argv[3]), int(sys.argv[4])
    timeout = float(sys.argv[5])
    command = sys.argv[6:]
    with open(passfile, "rb") as handle:
        pending = handle.read()
    if pending and not pending.endswith(b"\n"):
        pending += b"\n"

    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(command[0], command)

    output = bytearray()
    sent = False
    deadline = time.monotonic() + timeout
    status_text = None
    child_status = None
    while time.monotonic() < deadline:
        ready, _, _ = select.select([fd], [], [], 0.2)
        if ready:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            output.extend(chunk)
            sys.stdout.buffer.write(chunk)
            sys.stdout.buffer.flush()
            if not sent and b"passphrase" in output:
                os.write(fd, pending)
                sent = True
        done, status = os.waitpid(pid, os.WNOHANG)
        if done == pid:
            child_status = status
            break
        if sent:
            ok, text = request_status(sock_path, uid, gid)
            if ok and text:
                status_text = text
                break
        time.sleep(0.1)
    drain(fd, output, 0.2)
    try:
        os.close(fd)
    except OSError:
        pass
    if child_status is None:
        try:
            os.killpg(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        end = time.monotonic() + 10
        while time.monotonic() < end:
            done, status = os.waitpid(pid, os.WNOHANG)
            if done == pid:
                child_status = status
                break
            time.sleep(0.1)
        if child_status is None:
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            _, child_status = os.waitpid(pid, 0)
    if status_text is None:
        print("keep07-vm-failover: recovery daemon did not serve status", file=sys.stderr)
        return 1
    try:
        import json

        parsed = json.loads(status_text)
    except Exception:  # noqa: BLE001
        print(f"keep07-vm-failover: invalid status: {status_text}", file=sys.stderr)
        return 1
    if not parsed.get("ok") or parsed.get("result", {}).get("locked") is not False:
        print(f"keep07-vm-failover: unexpected status: {status_text}", file=sys.stderr)
        return 1
    print(f"keep07-vm-failover: FAILOVER_STATUS_OK {status_text}")
    # The recovery daemon served status and was stopped by our signal. The
    # runuser wrapper may share the signal exit, so report the stop without
    # requiring a particular wrapper exit code.
    print("keep07-vm-failover: daemon stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
