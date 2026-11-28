# Roadmap 0.1.2 experimental continuation

Code implementation and system acceptance are separate. P0 safety, P1 usable release, P2 expansion.

| Stage | Acceptance / dependencies | Current evidence |
|---|---|---|
| 0 P0 | Read-only audit, Click&Paste, requirements, GitHub identity | PASS; private evidence ignored; privileged host audit BLOCKED |
| 1 P0 | netns/veth, direct table, terminal no-fallback; depends 0 | Code/unit/synthetic real kernel PASS; physical acceptance BLOCKED |
| 2 P0 | UFW/guard/NAT/DNS/NM; depends 1 | Actual synthetic UFW grant/delete/idempotence/reload/disable PASS; real NM/VPN/DNS/established-flow timing BLOCKED |
| 3 P0 | restricted system bus/Polkit/root child; depends 2 | API simulation PASS; actual synthetic credential/capability/broker mask PASS; live desktop authorization NOT RUN |
| 4 P1 | discovery/native MAX/launcher/overrides; depends 3 | Unit PASS; existing launchers preserved until verified process; actual MAX/menu/update BLOCKED |
| 5 P1 | GUI/tray/singleton/themes/RU-EN/settings; depends 4 | Real source/bundled offscreen four-page GUI PASS; native Plasma/login NOT RUN |
| 6 P0 | runtime/process/route/guard diagnostics/export; depends 3–5 | Real synthetic kernel inspector + export unit PASS; packet-capture monitoring/real transitions BLOCKED |
| 7 P1 | install/update/remove/rollback/run/DEB/SHA; depends 6 | Build/protected payload/integrity/dry-run PASS; live lifecycle/rollback NOT RUN |
| 8 P0 | tests/security/mandatory VM matrix; depends 1–7 | 0.1.2:57 unit/package,154 kernel,46 installed and10 native-source GUI PASS; target MAX/physical/VPN matrix BLOCKED.  IN PROGRESS: 0.1.1 ownership/probe/DNS/first-FIB fixes PASS; 41 tests and 62 hosted kernel cases PASS including resolver/IPv6/streams/capture/fresh Engine/pinned diagnostics; final packaging/publication PASS. Prior 0.1.0 19 kernel cases are historical; actual-system matrix BLOCKED/NOT RUN |
| 9 P1 | public main/Actions/release; depends 8 readiness disclosure | PASS for experimental scope: public main, both CI jobs, published v0.1.0 / v0.1.1 prereleases and verified assets |

## Remaining work before stable

- P0: complete docs/TESTING.md on both Ubuntu versions, actual Wi-Fi/Ethernet, relevant VPNs, MAX and packet capture including established flows and transition windows.
- P0: actual session Polkit denial/other UID, portals/broker masks/NSS, native Chromium sandbox and cgroup lifecycle checks.
- PASS for modern schema-2 recovery/removal: 154 real kernel cases including 46 actual SIGKILL boundaries at 75148c9; live target matrix still required. Legacy unidentifiable partial state remains review-only.
- P1: real Plasma service-autostart and pidfd restart validation; detached descendants, pinned launcher migration/desktop update detection and customized XDG restoration.
- P1: full install/update/rollback/remove acceptance and reviewed cleanup of retained user preferences/recovery state.
- P2: verified Flatpak/Snap/AppImage, per-app namespaces, multiple users, stronger IPC/AppArmor enforcement.

Next: execute mandatory VM matrix on actual Plasma/MAX/physical uplinks. Stable release remains blocked.

## 0.1.1 milestone

- PASS locally: close incomplete probe results; verify live ready ownership; pin child namespace after entry; refuse/revoke failed launch verification.
- PASS locally: single version source, current-package source/version checks, corrected diagnostic and API regressions.
- PASS: hosted namespace-rebind/failure regression cases, run 46123399679 (22 kernel cases, 37 post-build tests).
- PASS: IPv6 drop counters, persistent streams and controlled synthetic-VPN capture (run 46123706051, 41 cases).
- PASS: real libc resolver/NSS/broker-mask extension, positive peer and unmasked desktop-UID controls (49 cases, run 46124248188).
- PASS: fresh actual Engine lifecycle in a second nested private namespace (run 46125028127, 60 cases).
- PASS: pinned unprivileged diagnostics, DNS/NSS reads under daemon umask and normalized installer payload (run 46126298213; 41 tests / 62 kernel cases).
- PASS: v0.1.1 prerelease published at 5246abd; final CI 46126537671 PASS and all three asset digests verified.
- Next: actual hardware/MAX/installed-service acceptance in a separate target VM.

## 0.1.2 current milestone

- PASS: automatic modern partial rollback/retry, idempotent teardown, corrupt guard/journal quarantine, foreign alias/namespace/policy refusal; 46 actual SIGKILL checkpoints.
- PASS: actual virtual Ethernet/Wi-Fi metric/preference/gateway/loss/recovery, new unknown VPN DROP counter, proxy TCP deny, broker masks and real D-Bus activation negatives. Hardware membership/NM type classification is explicitly injected.
- PASS: local diagnostic read-only run, migration plan inventory, legacy backup read-only inventory, unit backup/apply/rollback against temporary fixtures.
- PASS:57 post-build tests,154 actual kernel and46 installed-system cases (run46157258492), fresh schema2, real TUN, prepared native registration rollback and purge/foreign-resource preservation.
- PASS:5 actual native Wayland +5 XWayland GUI/tray checks; independent X11 login/autostart/reboot still NOT RUN.
- IN PROGRESS: final exact-source packaging/publication of0.1.2 prerelease.
- BLOCKED/NOT RUN: actual MAX, physical radio/cable, real VPN clients, native Plasma Wayland/X11/tray/login, reboot/resume and existing desktop/UFW/Docker coexistence.
