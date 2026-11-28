"""Real /proc namespace membership, never infer protection from config."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from ..common import NS


def processes(uid: int, executable: str | None = None) -> list[dict[str, Any]]:
    result = []
    try:
        namespace = os.stat(f"/run/netns/{NS}").st_ino
    except OSError:
        namespace = -1
    for path in Path("/proc").iterdir():
        if not path.name.isdigit():
            continue
        try:
            if path.stat().st_uid != uid:
                continue
            exe = os.readlink(path/"exe").removesuffix(" (deleted)")
            if executable and exe != executable:
                continue
            inode = (path/"ns/net").stat().st_ino
            stat = (path/"stat").read_text().rsplit(")", 1)[1].split()
            if not executable and inode != namespace:
                continue
            result.append({"pid": int(path.name), "ppid": int(stat[1]), "start": stat[19],
                           "executable": exe, "protected": inode == namespace})
        except (OSError, ValueError, IndexError):
            continue
    return result
