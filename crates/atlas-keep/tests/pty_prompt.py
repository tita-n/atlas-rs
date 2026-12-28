#!/usr/bin/env python3
"""Run a command with a controlling pseudo-terminal and feed prompt input.

The command is started with a fresh pseudo-terminal. Input from INPUT_FILE is
written once the program prints a prompt containing "passphrase". Output is
relayed unchanged to stdout. The exit status matches the command's status.
"""

import os
import pty
import select
import sys


def relay(fd: int, output: bytearray, chunk: bytes) -> None:
    output.extend(chunk)
    sys.stdout.buffer.write(chunk)
    sys.stdout.buffer.flush()


def main() -> int:
    if len(sys.argv) < 3:
        print("usage: pty_prompt.py INPUT_FILE COMMAND [ARGS...]", file=sys.stderr)
        return 2
    with open(sys.argv[1], "rb") as handle:
        pending = handle.read().splitlines()
    command = sys.argv[2:]
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(command[0], command)

    output = bytearray()
    sent = 0
    while True:
        ready, _, _ = select.select([fd], [], [], 0.2)
        if ready:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            relay(fd, output, chunk)
            prompts = output.count(b"passphrase")
            if prompts > sent and sent < len(pending):
                os.write(fd, pending[sent] + b"\n")
                sent += 1
        done, status = os.waitpid(pid, os.WNOHANG)
        if done == pid:
            while True:
                ready, _, _ = select.select([fd], [], [], 0.0)
                if not ready:
                    break
                try:
                    chunk = os.read(fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                relay(fd, output, chunk)
            os.close(fd)
            return exit_code(status)

    _, status = os.waitpid(pid, 0)
    os.close(fd)
    return exit_code(status)


def exit_code(status: int) -> int:
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    if os.WIFSIGNALED(status):
        return 128 + os.WTERMSIG(status)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
