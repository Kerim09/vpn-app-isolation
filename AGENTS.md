# VPN App Isolation — persistent development rules

Read PROJECT_SPEC.md, PROJECT_STATUS.md, ROADMAP.md, DECISIONS.md and TEST_REPORT.md first.
Target Ubuntu 26.04 / 24.04, amd64, Plasma 6 Wayland plus X11. Versions 0.1.x are experimental until the mandatory system matrix passes.

- Never disable the Codex sandbox, escalate around its restrictions, alter working network configuration during development, or change Click&Paste, Keenetic, existing MAX isolation, VPNs, Docker/LXC or unrelated projects.
- Read-only audit precedes host changes. Raw audit/logs, routes, addresses, captures, backups and user settings belong under ignored `.local/`, mode 0700/0600. Never commit credentials or host evidence.
- Fail closed. A missing route must terminate in unreachable, never main-table fallback. Allow physical Ethernet/Wi-Fi positively using sysfs + NetworkManager; never infer safe interfaces from a VPN denylist.
- UFW owns forward permissions. The narrowly scoped nftables drop guard persists across daemon shutdown and UFW reload. Never flush foreign tables or reset UFW. Guard before connectivity; revoke guard before topology changes.
- GUI/desktop management always runs as user. Root daemon has typed narrow D-Bus methods, Polkit checks against unique bus sender, no shell execution or arbitrary root commands. User executable executes only after permanent credential/capability drop. Never disable Chromium/Electron sandbox.
- Do not claim arbitrary hostile local apps are confined: filesystem IPC, compositor and manual launches are documented limitations. Flatpak/Snap/AppImage are unsupported until separately verified; report honestly.
- Preserve desktop arguments, MIME keys, backups, existing overrides. Never start outside isolation on error. Never silently kill preexisting app processes.
- Root deployment: only root-owned, non-group/world-writable installed code; absolute tool paths and sanitized environment. Validate all parameters. Refuse conflicting owned resource identifiers.
- Use Python type hints, modular functions, meaningful negative/security tests and no fake PASS results. No network/root mutation in ordinary tests.
- Commands: `PYTHONPATH=src python3 -m unittest discover -s tests -v`; `python3 scripts/check.py`; `python3 scripts/build.py`; `./install.sh --check`; `./install.sh --dry-run`.
- Privileged acceptance is opt-in in a disposable VM: docs/TESTING.md. Do not run it on the user's working network.
- After significant stages update ROADMAP, STATUS, TEST_REPORT, DECISIONS and CHANGELOG; commit checked changes. Before push inspect staged files and run scripts/check.py. No force push. GitHub owner must be Kerim09. Publish only prerelease while mandatory checks are BLOCKED/NOT RUN.
- Keep documentation in Russian and English, explicit support/limitations, concrete next commands and last verified commit. Do not list unfinished features as implemented.
