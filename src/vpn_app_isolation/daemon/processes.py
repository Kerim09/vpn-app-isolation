"""Read-only process attribution. Never read cmdline, environment or thread directories."""
from __future__ import annotations

import os
from pathlib import Path
import re
from typing import Any

from ..common import NS

Row = dict[str, Any]


def inode(path: Path) -> int | None:
    try:
        return path.stat().st_ino
    except OSError:
        return None


def snapshot(uid: int, proc: Path = Path("/proc")) -> list[Row]:
    managed = inode(Path("/run/netns") / NS)
    host = inode(proc / "self/ns/net")
    rows = []
    for path in proc.iterdir():
        if not path.name.isdecimal():
            continue
        try:
            if path.stat().st_uid != uid:
                continue
            def stat_fields() -> list[str]:
                return (path / "stat").read_bytes().rsplit(b")", 1)[1].decode("ascii").split()
            before = stat_fields()
            if before[0] == "Z":
                continue
            try:
                exe = os.readlink(path / "exe").removesuffix(" (deleted)")
            except OSError:
                exe = ""
            try:
                group = next((s[3:] for s in (path / "cgroup").read_text(errors="replace").splitlines()
                              if s.startswith("0::")), "")
            except OSError:
                group = ""
            net, mnt, pidns = (inode(path / "ns" / key) for key in ("net", "mnt", "pid"))
            after = stat_fields()
            if (before[19] != after[19] or before[1:4] != after[1:4]
                    or path.stat().st_uid != uid or after[0] == "Z"):
                continue
            location = ("UNKNOWN" if net is None else "MANAGED" if net == managed else
                        "HOST" if net == host else "OTHER")
            rows.append(dict(pid=int(path.name), ppid=int(after[1]), session=int(after[3]),
                             start=after[19], threads=int(after[17]), executable=exe,
                             net=net, mnt=mnt, pid_namespace=pidns, cgroup=group,
                             location=location, protected=location == "MANAGED"))
        except (OSError, ValueError, IndexError):
            continue
    return rows


def components(rows: list[Row], executable: str, desktop_id: str = "", *,
               remembered: set[tuple[int, str]] | None = None,
               sessions: set[int] | None = None) -> list[Row]:
    # Only an app-specific systemd unit is additional observation evidence.
    # Shared app.slice, launcher and daemon service cgroups identify no app.
    desktop = re.escape(desktop_id.removesuffix(".desktop"))
    unit = re.compile(r"app-(?:org\.kde\.)?" + desktop + r"(?:@[^/]+\.service|-[^/]+\.scope)")
    roles: dict[int, str] = {}
    children: dict[int, list[Row]] = {}
    for row in rows:
        pid = row["pid"]
        children.setdefault(row["ppid"], []).append(row)
        if row["executable"] == executable:
            roles[pid] = "main"
        elif sessions and row["session"] in sessions:
            roles[pid] = "session"
        elif remembered and (pid, row["start"]) in remembered:
            roles[pid] = "observed"
        elif desktop and any(unit.fullmatch(part) for part in row["cgroup"].split("/")):
            roles[pid] = "unit"
    pending = list(roles)
    starts = {p["pid"]: int(p["start"]) for p in rows}
    while pending:
        parent = pending.pop()
        for child in children.get(parent, ()):
            pid = child["pid"]
            if pid not in roles and starts[parent] <= starts[pid]:
                roles[pid] = "child"
                pending.append(pid)
    return [dict(row, role=roles[row["pid"]], owned=bool(sessions and row["session"] in sessions))
            for row in rows if row["pid"] in roles]


def processes(uid: int, executable: str | None = None) -> list[Row]:
    rows = snapshot(uid)
    if executable:
        return components(rows, executable)
    return [row for row in rows if row["protected"]]
