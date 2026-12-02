"""Best-effort process-tree restart as desktop user, never a root kill API."""
from __future__ import annotations

import os
from pathlib import Path
import signal
import time
from typing import Any

from ..common import NS, IsolationError


def select_tree(status: dict[str, Any], identifier: str) -> list[dict[str, Any]]:
    roots = status.get('app_processes',{}).get(identifier,[])
    if not roots or any(p.get("owned") is not True or p.get("protected") is not True for p in roots):
        raise IsolationError("Stop requires a live managed session for every component; close other instances manually")
    selected = {int(p["pid"]): p for p in roots}
    # Descendants before ancestors; no unrelated same-namespace app is selected.
    def depth(process: dict[str, Any]) -> int:
        value = 0
        parent = process['ppid']
        visited = set()
        while parent in selected and parent not in visited:
            visited.add(parent)
            value += 1
            parent = selected[parent]['ppid']
        return value
    return sorted(selected.values(),key=depth,reverse=True)


def terminate_for_restart(status: dict[str, Any], identifier: str) -> None:
    if os.getuid() == 0:
        raise IsolationError('Restart must run as desktop user')
    values = select_tree(status,identifier)
    namespace = Path(f'/run/netns/{NS}').stat().st_ino
    handles: list[tuple[int,int]] = []
    try:
        for process in values:
            pid = int(process['pid'])
            try:
                fd = os.pidfd_open(pid)
            except ProcessLookupError:
                continue
            handles.append((pid,fd))
            path = Path('/proc')/str(pid)
            try:
                fields = path.joinpath('stat').read_bytes().rsplit(b')', 1)[1].split()
                if (path.stat().st_uid != os.getuid() or path.joinpath('ns/net').stat().st_ino != namespace
                    or fields[19].decode() != process['start'] or int(fields[3]) != process['session']):
                    raise IsolationError('Process identity changed; restart refused')
            except FileNotFoundError:
                # An unreadable or vanished ns file does not authorize signalling a still-live task.
                handles.pop()
                os.close(fd)
                continue
        for _, fd in handles:
            try:
                signal.pidfd_send_signal(fd, signal.SIGTERM)
            except ProcessLookupError:
                continue
        deadline = time.monotonic()+3
        import select
        while time.monotonic() < deadline:
            remaining = [fd for _,fd in handles if not select.select([fd],[],[],0)[0]]
            if not remaining:
                return
            time.sleep(.05)
        raise IsolationError('Processes have not exited; close them manually. No forced kill or fallback launch performed.')
    finally:
        for _,fd in handles:
            os.close(fd)
