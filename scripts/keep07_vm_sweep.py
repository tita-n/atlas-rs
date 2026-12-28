#!/usr/bin/env python3
"""Sweep the disposable VM for KEEP-07 marker files.

Long markers are searched as plain, base64 and hex forms in every regular file.
The four-digit CVV is searched only as a standalone token in valid UTF-8 files,
and only in UTF-8 files, to avoid false hits in binary data.
"""

import base64
import binascii
import os
import re
import sys


ROOTS = [
    "/home",
    "/tmp",
    "/var/tmp",
    "/var/log",
    "/var/lib/atlas-keep",
    "/etc",
    "/root",
    "/opt",
    "/run",
    "/srv",
    "/dev/shm",
    "/usr/local",
]


def marker_forms(marker: str) -> list[bytes]:
    raw = marker.encode()
    forms = [
        raw,
        base64.b64encode(raw),
        base64.b64encode(raw).rstrip(b"="),
        base64.urlsafe_b64encode(raw),
        base64.urlsafe_b64encode(raw).rstrip(b"="),
        binascii.hexlify(raw),
    ]
    return list(dict.fromkeys(forms))


def main() -> int:
    # Markers come on stdin, never in argv: sudo logs command-line arguments
    # into audit/journal, which would make the sweep find its own arguments.
    lines = [line.strip() for line in sys.stdin if line.strip()]
    cvv = None
    if lines and lines[0].startswith("cvv="):
        cvv = lines[0][4:]
        lines = lines[1:]
    markers = lines
    if not markers and cvv is None:
        print("usage: provide markers on stdin, optional first line cvv=<CVV>", file=sys.stderr)
        return 2
    forms = {marker: marker_forms(marker) for marker in markers}
    cvv_pattern = re.compile(r"(?<![0-9])" + re.escape(cvv) + r"(?![0-9])") if cvv else None

    files = 0
    hits = 0
    for root in ROOTS:
        if not os.path.exists(root):
            continue
        for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
            dirnames[:] = [name for name in dirnames if not os.path.islink(os.path.join(dirpath, name))]
            for name in filenames:
                path = os.path.join(dirpath, name)
                try:
                    if not os.path.isfile(path) or os.path.islink(path):
                        continue
                    with open(path, "rb") as handle:
                        data = handle.read()
                except OSError:
                    continue
                files += 1
                hit = False
                for marker, marker_forms_ in forms.items():
                    if any(form in data for form in marker_forms_):
                        print(f"keep07-vm-sweep HIT: {path} contains marker {marker}", file=sys.stderr)
                        hit = True
                        break
                if not hit and cvv_pattern is not None:
                    try:
                        text = data.decode("utf-8")
                    except UnicodeDecodeError:
                        text = None
                    if text is not None and cvv_pattern.search(text):
                        print(f"keep07-vm-sweep HIT: {path} contains CVV token", file=sys.stderr)
                        hit = True
                if hit:
                    hits += 1
    total_markers = len(markers) + (1 if cvv is not None else 0)
    print(f"keep07-vm-sweep: markers={total_markers} files={files} marker_hits={hits}")
    return 1 if hits else 0


if __name__ == "__main__":
    raise SystemExit(main())
