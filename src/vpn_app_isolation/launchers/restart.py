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
    if not roots or any(not p.get('protected') for p in roots):
        raise IsolationError('Restart requires identified protected main processes; close outside instances manually')
    selected = {int(p['pid']):p for p in roots}
    all_processes = status.get('processes',[])
    changed = True
    while changed:
        changed = False
        for process in all_processes:
            pid = int(process['pid'])
            if process.get('protected') and process['ppid'] in selected and pid not in selected:
                selected[pid] = process
                changed = True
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
                started = path.joinpath('stat').read_text().rsplit(')',1)[1].split()[19]
                if (path.stat().st_uid != os.getuid() or path.joinpath('ns/net').stat().st_ino != namespace
                    or started != process['start']):
                    raise IsolationError('Process identity changed; restart refused')
            except FileNotFoundError:
                continue
            signal.pidfd_send_signal(fd,signal.SIGTERM)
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
