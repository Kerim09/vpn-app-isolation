"""XDG discovery and reversible user overrides; never write from the root daemon."""
from __future__ import annotations

import configparser
from dataclasses import asdict, dataclass
import hashlib
import os
from pathlib import Path
import re
import shlex
import shutil
from typing import Any

from ..common import IsolationError, app_id, atomic_json


@dataclass
class Application:
    id: str
    name: str
    executable: str
    arguments: list[str]
    environment: dict[str, str]
    desktop: str
    desktop_id: str
    icon: str
    method: str
    supported: bool
    reason: str

    def json(self) -> dict[str, Any]:
        return asdict(self)


def parser_for(path: Path) -> configparser.ConfigParser:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.optionxform = str
    parser.read_string(path.read_text())
    return parser


def parse_exec(text: str) -> tuple[str, list[str], dict[str, str]]:
    if any(c in text for c in "\n\r\x00"):
        raise IsolationError("Invalid desktop command")
    # Single-quoted shell commands are outside the Desktop Entry grammar.
    if "'" in text:
        raise IsolationError("Shell quoting is unsupported; select executable manually")
    try:
        parts = shlex.split(text, posix=True)
    except ValueError as exc:
        raise IsolationError("Invalid desktop quoting") from exc
    env: dict[str, str] = {}
    if parts and Path(parts[0]).name == "env":
        parts.pop(0)
        while parts and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", parts[0]):
            key, value = parts.pop(0).split("=", 1)
            if key != "QTWEBENGINE_CHROMIUM_FLAGS" or value != "--disable-gpu":
                raise IsolationError("Desktop env wrapper unsupported; manual reviewed registration required")
            env[key] = value
    if not parts:
        raise IsolationError("Empty executable")
    executable = shutil.which(parts[0]) if not parts[0].startswith("/") else parts[0]
    if not executable:
        raise IsolationError("Executable not installed")
    if Path(executable).name in {"sh", "bash", "dash", "env", "sudo", "pkexec", "flatpak", "snap"}:
        raise IsolationError("Wrapper or sandbox packaging requires a dedicated backend")
    if any("--no-sandbox" in part or "--disable-setuid-sandbox" in part for part in parts):
        raise IsolationError("Disabling the application sandbox is forbidden")
    for arg in parts[1:]:
        if "%" in arg and arg not in {"%f", "%F", "%u", "%U", "%i", "%c", "%k"} and "%" in arg.replace("%%", ""):
            raise IsolationError("Embedded or unknown desktop field code")
    return str(Path(executable).resolve()), parts[1:], env


def expand(arguments: list[str], files: list[str], *, name: str, icon: str, desktop: str) -> list[str]:
    result: list[str] = []
    for arg in arguments:
        if arg in {"%F", "%U"}:
            result.extend(files)
        elif arg in {"%f", "%u"}:
            result.extend(files[:1])
        elif arg == "%i":
            if icon:
                result.extend(["--icon", icon])
        elif arg == "%c":
            result.append(name)
        elif arg == "%k":
            result.append(desktop)
        else:
            result.append(arg.replace("%%", "%"))
    return result


def read_application(path: Path, desktop_id: str) -> Application:
    entry = parser_for(path)["Desktop Entry"]
    if entry.get("Hidden") == "true" or entry.get("Type") != "Application":
        raise IsolationError("Hidden or non-application entry")
    reason = ""
    method = "DEB/native"
    if "X-Flatpak" in entry or "flatpak" in entry.get("Exec", ""):
        method, reason = "Flatpak", "Flatpak isolation backend not implemented"
    elif "X-SnapInstanceName" in entry or "/snap/" in str(path) or "snap run" in entry.get("Exec", ""):
        method, reason = "Snap", "Snap isolation backend not implemented"
    elif re.search(r"(?:^|/|\s)wine(?:64)?(?:\s|$)", entry.get("Exec", "")):
        method, reason = "Wine", "Wine isolation backend not verified"
    elif ".appimage" in entry.get("Exec", "").lower():
        method, reason = "AppImage", "FUSE/AppImage backend not verified"
    if entry.get("TryExec") and not shutil.which(entry["TryExec"]):
        reason = "Required TryExec is unavailable"
    if entry.get("Terminal", "false") == "true":
        reason = "Terminal-mediated launch is unsupported"
    if entry.get("Path"):
        reason = "Custom working directory requires manual reviewed registration"
    try:
        exe, args, env = parse_exec(entry.get("Exec", ""))
    except IsolationError as exc:
        exe, args, env = "", [], {}
        reason = reason or str(exc)
    return Application(hashlib.sha256(desktop_id.encode()).hexdigest()[:24],
        entry.get("Name", desktop_id), exe, args, env, str(path), desktop_id,
        entry.get("Icon", "application-x-executable"), method, not reason, reason)


def discover(roots: list[Path] | None = None) -> list[Application]:
    if roots is None:
        data = Path(os.environ.get("XDG_DATA_HOME", str(Path.home()/".local/share")))
        roots = [data/"applications"] + [Path(x)/"applications" for x in os.environ.get("XDG_DATA_DIRS", "/usr/local/share:/usr/share:/var/lib/flatpak/exports/share:/var/lib/snapd/desktop").split(":")]
    seen: set[str] = set()
    result = []
    for root in roots:
        for path in sorted(root.rglob("*.desktop")) if root.exists() else []:
            desktop_id = str(path.relative_to(root)).replace("/", "-")
            if desktop_id in seen:
                continue
            seen.add(desktop_id)
            try:
                result.append(read_application(path, desktop_id))
            except (OSError, configparser.Error, KeyError, UnicodeError, IsolationError):
                continue
    return sorted(result, key=lambda app: (app.name.casefold(), app.desktop_id))


def require_verified_process(status: dict[str, Any], identifier: str) -> None:
    app_id(identifier)
    values = status.get("app_processes", {}).get(identifier, [])
    if status.get("state") != "ACTIVE" or not values or not all(p.get("protected") is True for p in values):
        raise IsolationError("Launch and inspect a protected process first; existing desktop launcher is preserved")
    if not status.get("apps", {}).get(identifier, {}).get("desktop"):
        raise IsolationError("Manual executables have no desktop entry to override")


class Overrides:
    def __init__(self, data: Path | None = None, state: Path | None = None):
        self.data = data or Path(os.environ.get("XDG_DATA_HOME", str(Path.home()/".local/share"))) / "applications"
        self.state = state or Path.home()/".local/state/vpn-app-isolation/overrides"

    def enable(self, app: Application) -> None:
        app_id(app.id)
        if not app.supported or Path(app.desktop_id).name != app.desktop_id or not app.desktop_id.endswith(".desktop"):
            raise IsolationError("Unsupported desktop entry")
        target = self.data/app.desktop_id
        backup = self.state/app.id
        backup.mkdir(parents=True, exist_ok=True, mode=0o700)
        manifest = backup/"manifest.json"
        if target.is_symlink():
            raise IsolationError("Symlink desktop override requires manual review")
        if manifest.exists():
            import json
            saved = json.loads(manifest.read_text())
            if not target.exists() or hashlib.sha256(target.read_bytes()).hexdigest() != saved["sha256"]:
                raise IsolationError("Existing override is missing or changed; restore before retry")
            return
        self.data.mkdir(parents=True, exist_ok=True)
        original = target.read_bytes() if target.exists() else None
        if original is not None:
            (backup/"original.desktop").write_bytes(original)
            (backup/"original.desktop").chmod(0o600)
        parser = parser_for(Path(app.desktop))
        entry = parser["Desktop Entry"]
        # Keep MIME/URL metadata. All desktop action Exec keys are rewritten too.
        # Forward files to the user launcher; it expands the saved original field codes.
        field = next((x for x in app.arguments if x in {"%f", "%F", "%u", "%U"}), "")
        command = f"/usr/bin/vai-launch {app.id}" + (f" {field}" if field else "")
        entry["Exec"] = command
        entry["DBusActivatable"] = "false"
        entry["X-VpnAppIsolation"] = app.id
        entry.pop("Actions", None)
        for section in list(parser.sections()):
            if section.startswith("Desktop Action "):
                parser.remove_section(section)
        from io import StringIO
        buffer = StringIO()
        parser.write(buffer, space_around_delimiters=False)
        content = buffer.getvalue()
        atomic_json(manifest, {"desktop_id": app.desktop_id, "had_override": original is not None,
                               "sha256": hashlib.sha256(content.encode()).hexdigest(),
                               "original_sha256": hashlib.sha256(original).hexdigest() if original is not None else None,
                               "original_mode": target.stat().st_mode & 0o777 if target.exists() else None})
        target.write_text(content)
        target.chmod(0o644)

    def disable(self, identifier: str) -> None:
        import json
        app_id(identifier)
        backup = self.state/identifier
        manifest = backup/"manifest.json"
        if not manifest.exists():
            return
        record = json.loads(manifest.read_text())
        name = record["desktop_id"]
        if Path(name).name != name:
            raise IsolationError("Invalid saved desktop identifier")
        target = self.data/name
        if target.is_symlink():
            raise IsolationError("Symlink desktop override requires manual review")
        if target.exists() and hashlib.sha256(target.read_bytes()).hexdigest() != record["sha256"]:
            raise IsolationError("Desktop override changed externally; restore manually from local backup")
        if record["had_override"]:
            original = (backup/"original.desktop").read_bytes()
            if record.get("original_sha256") and hashlib.sha256(original).hexdigest() != record["original_sha256"]:
                raise IsolationError("Original desktop backup changed; refusing restoration")
            target.write_bytes(original)
            target.chmod(record.get("original_mode") or 0o644)
        else:
            target.unlink(missing_ok=True)
        shutil.rmtree(backup)
