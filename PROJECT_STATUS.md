# Project status — 2026-11-28

Version: **0.1.0 experimental prerelease; not stable**.
Stage: implementation 0–7 and all available local/hosted checks complete; mandatory real desktop/hardware/MAX matrix BLOCKED/NOT RUN. Stage 9: public source, passing Actions and v0.1.0 prerelease published; uploaded asset hashes verified against local builds.

## Completed components

Typed Python package under src/vpn_app_isolation: namespace/veth engine, table 42760 and terminal unreachable routing, positive NM/sysfs uplink selection, scoped UFW route grants, retained nft guard/NAT, isolated IPv6 blocking, DNS/NSS, NM Dispatcher, systemd, sender-bound D-Bus/Polkit, permanent user/capability drop, known broker masks, XDG/MAX discovery, field-code launcher, guarded reversible overrides, desktop-user pidfd restart, Qt GUI/tray/settings/autostart, real runtime/process diagnostics and safe status-only export. Packaging: install/update/remove/rollback scripts, .run/DEB/SHA256, exact Qt wheel lock and third-party notices. Persistent docs and CI are present.

Enrollment preserves the old desktop launcher. Menu activation requires observed protected processes and ACTIVE runtime checks. No existing MAX installation, launcher, isolation, VPN, Click&Paste or working host network configuration was changed during development.

## Verification

- **24 local tests PASS**, 30 Python files plus shell/XML/desktop/credential checks PASS.
- Real four-page offscreen GUI PASS; bundled Qt from staged DEB imports and renders all four pages on Ubuntu 26.04. Missing service is shown as ERROR.
- `.run`/DEB build, root ownership/0644–0755/no-setuid archive checks, checksum verification and read-only installer modes PASS.
- **CI commit e85fb18f8b068119c92722955a75924471c6a2d7 verified PASS**, both jobs: https://github.com/Kerim09/vpn-app-isolation/actions/runs/46121184071.
- **19 real synthetic kernel/UFW/helper checks PASS** on independent Ubuntu 24.04 hosted VM: TCP/UDP, wrong egress/revocation/no-fallback, actual UFW grant/add/delete/idempotence/reload/disable, runtime JSON inspector, permanent credentials/capabilities and private broker mask. Exact sanitized evidence: docs/ci-evidence.json.
- Root execution/netlink inspection on owner's working host remains BLOCKED and was not bypassed. Real MAX/physical links/native Plasma/real VPN transitions/packet capture/reboot/suspend/install rollback acceptance remain BLOCKED/NOT RUN. See TEST_REPORT.md.

## Known limitations / unfinished product work

One enrolled UID/shared policy namespace. No per-app namespace/multiple users, mandatory manual-binary enforcement, dedicated Flatpak/Snap/AppImage backend or automatic interrupted-creation repair. Process restart covers the observed tree, uses SIGTERM only and refuses identity changes; detached helpers may require manual close. Custom IPC/compositor/router-VPN boundaries remain. Removal retains private recovery state/preferences, and customized user XDG paths may need manual restoration. Real host UFW/VPN kill-switch/rp_filter compatibility requires the VM matrix.

## Artifacts and GitHub

Local ignored dist/: VPN-App-Isolation-0.1.0-Linux-x86_64-installer.run, vpn-app-isolation_0.1.0_amd64.deb, SHA256SUMS. Published as v0.1.0 assets; SHA256 checked locally and against GitHub asset digests. Provenance: docs/release-evidence.json. No root installation/update/removal was performed on the working host.

Repository: https://github.com/Kerim09/vpn-app-isolation (PUBLIC, MIT, main, existing Kerim09 CLI authorization). Meaningful commits pushed without force/history rewrite. Raw diagnostics, logs, wheels, build and private settings remain ignored. Release/tag and last CI-verified commit: **cd29d1ad2629cac6721e441bfcc2a295551c9f23**, both jobs PASS in run 46121411992. Subsequent main commit records publication evidence only; no release code changed.

## Next concrete step / continuation

Published release: https://github.com/Kerim09/vpn-app-isolation/releases/tag/v0.1.0 (draft=false, prerelease=true, all three assets uploaded and checksummed). Next provision a disposable Ubuntu 26.04/24.04 Plasma VM and run docs/TESTING.md mandatory matrix before migrating MAX or marking stable.

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
python3 scripts/check.py
.venv/bin/python scripts/fetch-wheels.py
python3 scripts/build.py
# Disposable VM only:
sudo ./scripts/vm-kernel-test.sh --disposable-vm
```
