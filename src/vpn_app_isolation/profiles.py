"""Portable policy templates. Enrolled application state belongs to the daemon."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import stat
from typing import Any


@dataclass(frozen=True)
class Profile:
    network: str
    system: str

    def __post_init__(self) -> None:
        if self.network not in ("host", "direct", "offline"):
            raise ValueError("Unknown network policy")
        if self.system not in ("off", "restricted", "messenger"):
            raise ValueError("Unknown system policy")
        if self.system == "messenger" and self.network != "direct":
            raise ValueError("The strict messenger policy requires direct networking")

    def export(self) -> str:
        return json.dumps({"schema": 1, **asdict(self)}, sort_keys=True) + "\n"


PRESETS = {
    "standard": Profile("host", "off"),
    "network": Profile("direct", "off"),
    "restricted": Profile("offline", "restricted"),
    "messenger": Profile("direct", "messenger"),
    "max": Profile("direct", "messenger"),
    "custom": Profile("offline", "restricted"),
}


def unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate profile field")
    return fields


def parse_profile(raw: str) -> Profile:
    if len(raw) > 1024:
        raise ValueError("Profile exceeds size limit")
    try:
        fields = json.loads(raw, object_pairs_hook=unique_fields)
    except RecursionError as exc:
        raise ValueError("Excessive JSON nesting") from exc
    if not isinstance(fields, dict) or set(fields) != {"schema", "network", "system"}:
        raise ValueError("Unexpected profile fields")
    if type(fields["schema"]) is not int or fields["schema"] != 1:
        raise ValueError("Unsupported profile schema")
    return Profile(fields["network"], fields["system"])


def read_profile(path: Path) -> Profile:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("Expected an ordinary profile file")
        return parse_profile(stream.read(1025).decode("ascii"))


def write_profile(path: Path, profile: Profile) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as stream:
        stream.write(profile.export())
