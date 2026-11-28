# Project status — 2026-11-28

Version: **0.1.1 experimental patch**, not stable. Current stage: **8 — security hardening / mandatory system acceptance**, IN PROGRESS. Stage 9 publication is allowed only as prerelease. Published v0.1.1 is a prerelease at source/tag 5246abdc102d457deaf26cda8936ef7e2361cf1c; v0.1.0 tag/assets remain unchanged.

## Restored baseline and completed work

Read the required context/specification, source and relevant stage documentation. Initial main was clean at 8e8cf0bf41a5bff607a12543dfa4ba899b728e3b, matching origin. GitHub CLI owner verified as Kerim09. Continued stages 0–7 without replacing their architecture. No working network, existing MAX isolation, Click&Paste or other projects changed.

- Fixed false ACTIVE after partial/failed route observations; verify the complete check set and actual gateway.
- Verify ready phase, boot ID, namespace inode and veth ifindex/type. Pin the trusted inode after namespace entry before user execution; refuse/revoke failed launch verification.
- Refuse unverified namespace diagnostics; fixed tools use pinned permanent UID/capability drop.
- Fixed fresh reconcile on an absent FIB table: materialize unreachable before flush while guard remains empty.
- Fixed first-use DNS/NSS permissions under service umask 0077. Public sources use 0644 while preserving their inode; private state remains private.
- Centralized version metadata, normalized installer ownership/modes and checked exact payload/source correspondence.
- Expanded real private-kernel tests for IPv6, established TCP/UDP, UFW transitions, controlled VPN capture, libc DNS/broker controls, namespace rebind, and actual fresh Engine lifecycle.

Changed components: networking/{engine,identity}, daemon/{diagnostics,service,launch,enter}, GUI/runtime version, builder/installer/CI, kernel/transition/resolver/Engine labs, negative/API/packaging tests and documentation. Earlier continuation commits and corrected failures are retained in Git and TEST_REPORT.md.

## Actual verification

Last fully CI-verified code commit: **5246abdc102d457deaf26cda8936ef7e2361cf1c** (release source). [Run 46126537671](https://github.com/Kerim09/vpn-app-isolation/actions/runs/46126537671): both jobs PASS, **41 post-build tests and 62 actual private-kernel cases**, DEB/.run/checksums and offscreen Qt PASS. Local 41 tests, 36 Python source checks plus shell/XML/desktop/credential checks, build, checksums and install --check/--dry-run PASS. Python wheel metadata version 0.1.1 built earlier unprivileged. Evidence: docs/ci-evidence-0.1.1.json. Root test effects in ordinary unit/API tests are mocked; actual privileged effects occur only in the separate temporary VM lab.

Fresh-start integration exposed a real missing-table error at 062b679 (46124795657); guard remained closed. Fixed at b889f24 and retested successfully. Early Python 3.12 test nesting failure was fixed with ExitStack. No failed run is counted as successful acceptance.

## Remaining tasks / blockers

- BLOCKED: target hardware, actual Wi-Fi/Ethernet switching/DHCP, real VPN clients and MAX connections/children/menu/update/IPv6/DNS, full timing/capture matrix.
- NOT RUN/BLOCKED: installed systemd/NetworkManager/live Polkit, native Plasma Wayland/X11/tray/login, reboot/suspend, full install/reinstall/update/rollback/uninstall and existing UFW/Docker coexistence. Safe VM procedure: docs/TESTING.md; no root/sandbox bypass attempted on working host.
- P0 incomplete: automated interrupted same-boot creation recovery; currently explicit ownership review/manual repair required, protection stays closed.
- P1 incomplete: customized XDG restoration, detached/reparented process completeness, desktop update migration; P2: verified Flatpak/Snap/AppImage, multi-user/per-app isolation and mandatory manual-launch control.
- Security model still excludes arbitrary hostile same-UID IPC/compositor/manual execution and router-hosted VPN guarantees. See SECURITY.md. Existing MAX isolation must remain until acceptance.

## Git/GitHub and next concrete step

Public repository: https://github.com/Kerim09/vpn-app-isolation, main, normal commits/pushes only. Owner Kerim09. No raw owner diagnostics/settings/credentials are tracked. v0.1.0 remains prerelease, source cd29d1a; its immutable historical evidence is separate.

[v0.1.1 prerelease](https://github.com/Kerim09/vpn-app-isolation/releases/tag/v0.1.1) is published, draft=false/prerelease=true. All three assets match local size/SHA256; docs/release-evidence-0.1.1.json records public hashes, URLs and exact release source/CI. The following documentation-only commit records publication; it does not change release code or immutable tag/assets.

Next: execute the mandatory real Plasma/MAX/physical/VPN matrix in a prepared target VM. Do not call the product stable or replace working MAX isolation.

```bash
python3 scripts/check.py
python3 scripts/build.py
PYTHONPATH=src python3 -m unittest discover -s tests -v
(cd dist && sha256sum -c SHA256SUMS)
gh run list --limit 5
gh release view v0.1.1
# Only inside a reviewed disposable VM:
sudo ./scripts/vm-kernel-test.sh --disposable-vm
```
