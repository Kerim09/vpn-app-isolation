# VPN App Isolation

The **v0.2.3 candidate** adds universal application selection, child-process inspection and UFW preparation. Strict online isolation remains blocked. [Changes and limits](docs/RELEASE_NOTES_0.2.3.md)

**0.2.2 adds an experimental offline graphical sandbox.** `vai-wayland` runs native clients through a nested Weston compositor. Synthetic tests exercise playback, expiring microphone consent and text notifications. The strict online MAX profile is blocked. [Permissions and evidence](docs/PERMISSIONS.md) · [MAX audit](docs/MAX_LINUX_SECURITY_AUDIT.md)

A Qt 6 application manager for Ubuntu. Enrolled applications launch inside a network namespace with direct-only access through positively verified Ethernet/Wi-Fi interfaces. Other applications retain their existing routing, including VPN use.

**0.2.2 is an experimental prerelease. Mandatory system acceptance is NOT RUN/BLOCKED. Do not replace existing MAX isolation on a working computer before disposable-VM validation.** [Evidence](TEST_REPORT.md) · [Security boundaries](SECURITY.md) · [Русский](README.md).

The source implements a namespace/veth engine, dedicated policy table with terminal unreachable fallback protection, scoped UFW route grants, a persistent nft drop guard/NAT, blocked isolated IPv6, explicit DNS/NSS configuration, sender-bound system D-Bus/Polkit service, unprivileged GUI/tray, XDG Autostart, app discovery and reversible desktop overrides. Unit tests and offscreen GUI checks run without root. Actual kernel isolation and MAX operation have not been certified.

0.1.1 fixes first-use routing-table creation and DNS/NSS permissions after UID drop. Any failed environment observation refuses launch. The service verifies boot ID, namespace inode and veth ifindex; the child checks the pinned inode again after entering the namespace.

0.1.2 adds ownership-checked automatic rollback/retry of interrupted creation and idempotent teardown. Modern journals, namespaces, staged/tagged veths and guard tables are tied together; foreign replacements refuse adoption. Damaged journals/guards quarantine owned veths. Unidentifiable legacy partial state still requires review.

156 actual kernel/UFW cases passed, including 46 SIGKILL boundaries, conditional uplink changes, newly created VPN egress, DNS, HTTP/SOCKS and actual D-Bus activation. Hardware/NM classification for virtual uplinks is a fixture. A custom filesystem Unix network relay remains a documented bypass for intentionally malicious same-UID apps. This is not real MAX or physical-device acceptance.

The GUI offers Overview, Applications, Settings and Diagnostics. Installed MAX desktop entries are discovered and offered for enrollment. Native/DEB is the first backend. Flatpak/Snap/AppImage are explicitly unsupported. Restart of the observed process tree uses user-owned pidfds; per-app namespaces, multiple enrolled users and mandatory control of manually launched binaries are not implemented.

## Install

Target Ubuntu 26.04 and 24.04 amd64, NetworkManager/systemd/UFW, Plasma Wayland or X11. Packaging was exercised on 26.04; 24.04 runtime acceptance is pending. Binary packages bundle hash-pinned Qt 6.10.2 wheels, avoiding unavailable 24.04 distro PySide6 packages. See [third-party terms](THIRD_PARTY_NOTICES.md).

Download the `.run` and `SHA256SUMS` from [Releases](https://github.com/Kerim09/vpn-app-isolation/releases):

```bash
sha256sum --ignore-missing -c SHA256SUMS
chmod +x VPN-App-Isolation-0.2.2-Linux-x86_64-installer.run
./VPN-App-Isolation-0.2.2-Linux-x86_64-installer.run --dry-run
./VPN-App-Isolation-0.2.2-Linux-x86_64-installer.run --check
# In a prepared test VM only:
sudo ./VPN-App-Isolation-0.2.2-Linux-x86_64-installer.run
vpn-app-isolation
```

`--check` exits nonzero for missing prerequisites; `--dry-run` does not change system configuration. Never run the GUI as root. UFW activation, global IPv4 forwarding and MAX migration are not performed silently. Connectivity remains blocked until prerequisites are explicitly reviewed. [Install/update/rollback/removal](docs/INSTALL.md).

## Develop

```bash
python3 -m venv --system-site-packages .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python scripts/fetch-wheels.py
PYTHONPATH=src python3 -m unittest discover -s tests -v
python3 scripts/check.py
python3 scripts/build.py
```

Source GUI: `PYTHONPATH=src .venv/bin/python -m vpn_app_isolation.gui.main`. The read-only audit command is `python3 scripts/audit.py --output .local/audit/manual.json`; raw output is private and must never be uploaded. GUI export allowlists check statuses only, omitting routes, addresses, paths, PIDs, connections and journals.

[Architecture](docs/ARCHITECTURE.md) · [Testing](docs/TESTING.md) · [Roadmap](ROADMAP.md) · [Current status](PROJECT_STATUS.md). Source license: MIT. Physical egress does not rule out router-side VPN. Network namespaces do not contain arbitrary malicious same-user software with IPC access; manual binary launches bypass the manager.

Read-only diagnostics: `python3 scripts/diagnose.py` saves a private 0600 report without network probes or service restarts. Only `--sanitized` output is suitable for publication. See [installation, acceptance and complete rollback commands](docs/ACCEPTANCE_UBUNTU.md) and [staged MAX handover/backup](docs/MIGRATION_MAX.md). Migration tooling never stops or edits legacy networking.

61 unit/package tests,46 actual installed-system cases and5 native GUI cases each on KDE Wayland and XWayland passed. [Exact CI evidence](docs/ci-evidence-0.1.2.json), [GUI evidence](docs/gui-evidence-0.1.2.json). Explicit migration prepare uses Polkit to enroll the native entry hidden by an old user override; the old launcher stays intact until a verified ACTIVE process permits handover.

See [GUI stability](docs/GUI_STABILITY.md), [diagnostics](docs/DIAGNOSTICS.md) and [UFW readiness](docs/UFW_SETUP.md) for the 0.2.1 stabilization work.
