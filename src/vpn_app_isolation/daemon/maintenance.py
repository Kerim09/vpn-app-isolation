"""Local root package maintenance; deliberately absent from D-Bus API."""
from __future__ import annotations

import json
import os
from pathlib import Path
import pwd
import sys

from ..common import NFT_TABLE, NS, STATE, TABLE, VETH, IsolationError, run
from ..firewall.rules import ufw_permission
from ..networking.engine import Engine


def restore_launchers() -> None:
    registry_path = STATE/'applications.json'
    registry = json.loads(registry_path.read_text()) if registry_path.exists() else {}
    if registry.get('uid'):
        name = pwd.getpwuid(registry['uid']).pw_name
        run(['/usr/sbin/runuser','-u',name,'--','/usr/bin/vai-restore'],timeout=30)


def remove() -> None:
    if os.geteuid() != 0:
        raise IsolationError("Root package maintenance only")
    engine = Engine()
    # Engine owns retryable, identity-checked network teardown. Restore user
    # launchers first; failed restore aborts removal while the guard is closed.
    if engine.marker.exists():
        try:
            engine.block()
        except IsolationError:
            pass  # cleanup severs an owned veth if the owned guard is damaged.
    restore_launchers()
    engine.remove()


def main() -> None:
    if sys.argv[1:] != ['remove']:
        raise SystemExit('Usage: vai-maintenance remove (package manager only)')
    try:
        remove()
    except (IsolationError, OSError, ValueError) as exc:
        raise SystemExit(str(exc)) from exc
