#!/usr/bin/python3
"""Opt-in user-mode kernel acceptance for the offline pilot, using synthetic data."""
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from vpn_app_isolation.offline import open_storage, run


def main() -> None:
    identity = "d" * 24
    if os.geteuid() == 0:
        raise SystemExit("Run as an ordinary desktop user")
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        marker = home / "synthetic-private-document"
        marker.write_text("fixture")
        if run(home, identity, ["/usr/bin/true"]):
            raise SystemExit("BLOCKED: offline setup or positive control failed")
        probe = """
import errno, os, socket, sys
for path in (sys.argv[1], '/run/user', '/proc/1', '/dev/video0', '/dev/snd', '/sys', '/etc/machine-id'):
    if os.path.exists(path):
        raise RuntimeError('unexpected resource')
for family in (socket.AF_UNIX, socket.AF_INET, socket.AF_INET6):
    try:
        socket.socket(family)
    except PermissionError as exc:
        assert exc.errno == errno.EPERM
    else:
        raise RuntimeError('socket permitted')
with open('/downloads/result', 'x') as output:
    output.write('done')
"""
        if run(home, identity, ["/usr/bin/python3", "-I", "-c", probe, str(marker)]):
            raise SystemExit("FAIL: offline probe")
        with open_storage(home, identity) as storage:
            with os.fdopen(os.open("result", os.O_RDONLY | os.O_NOFOLLOW,
                                   dir_fd=storage["downloads"]), "r") as result:
                if result.read() != "done":
                    raise SystemExit("FAIL: positive storage control")
        print("PASS: synthetic host path, device paths, socket policy and private downloads")


if __name__ == "__main__":
    main()
