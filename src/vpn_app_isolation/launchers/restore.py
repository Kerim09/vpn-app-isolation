"""Restore only our recorded XDG overrides, with user's own credentials."""
import os

from .desktop import Overrides


def main() -> None:
    if os.getuid() == 0:
        raise SystemExit('Run restoration as the enrolled desktop user, never root')
    overrides = Overrides()
    if overrides.state.exists():
        for path in overrides.state.iterdir():
            if path.is_dir():
                overrides.disable(path.name)
    print('Recorded launchers restored.')
