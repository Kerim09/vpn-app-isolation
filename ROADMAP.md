## 0.2.3

Implemented in source: generic enrollment and backend routing, component observation, safe desktop actions, UFW preparation, manual graphical microphone consent and private X11 pilot. Release gates include installed-package stress, privileged CI and exact artifact verification. Outstanding: per-app online network namespaces, WebEngine renderer evidence, offline instance supervision across daemon restart, camera frames/revoke, real KDE notifications and physical coexistence.

# 0.2.2 · следующий этап строгого MAX

| Этап | Результат и следующий критерий |
|---|---|
| Графический offline backend | Вложенный Weston и отдельный namespace проверены на синтетическом клиенте. Проверить Plasma и поведение после сна |
| MAX Linux | 26.42.0, только XCB QPA в комплекте. Отдельная VM для частного XWayland и штатной песочницы Qt WebEngine |
| Медиа и desktop | Отдельный PCM playback, ограниченная запись и текстовые уведомления в пилоте. Проверить согласие, потоки и реальные вызовы MAX на устройствах. Camera portal и ограниченный PipeWire remote остаются открыты |
| Direct-only | Перенести графический клиент в проверенный по inode netns после сброса прав, доказать запрет LAN, VPN, host relays и fallback. Текущий графический режим всегда offline |
| Доставка и приёмка | См. TEST_REPORT.md. После synthetic CI — аппаратная матрица, новый вход, reboot, suspend/resume и UFW coexistence со snapshot rollback |

The v0.2.0 stage contract in docs/V0.2_REQUIREMENTS.md remains binding.

# Roadmap 0.1.2 experimental continuation

Code implementation and system acceptance are separate. P0 safety, P1 usable release, P2 expansion.

| Stage | Acceptance / dependencies | Current evidence |
|---|---|---|
| 0 P0 | Read-only audit, Click&Paste, requirements, GitHub identity | PASS; private evidence ignored; privileged host audit BLOCKED |
| 1 P0 | netns/veth, direct table, terminal no-fallback; depends 0 | Code/unit/synthetic real kernel PASS; physical acceptance BLOCKED |
| 2 P0 | UFW/guard/NAT/DNS/NM; depends 1 | Actual private-kernel DNS/IPv6/streams/UFW and installed NM restart PASS; real target VPN/hardware timing BLOCKED |
| 3 P0 | restricted system bus/Polkit/root child; depends 2 | Unit + actual installed inactive denial/fixture authorization/other UID/credential drop PASS; native admin-agent session NOT RUN |
| 4 P1 | discovery/native MAX/launcher/overrides; depends 3 | Unit PASS; existing launchers preserved until verified process; actual MAX/menu/update BLOCKED |
| 5 P1 | GUI/tray/singleton/themes/RU-EN/settings; depends 4 | Installed offscreen singleton and actual source Wayland/XWayland tray PASS; fresh login/full visual matrix NOT RUN |
| 6 P0 | runtime/process/route/guard diagnostics/export; depends 3–5 | Real synthetic kernel inspector + export unit PASS; packet-capture monitoring/real transitions BLOCKED |
| 7 P1 | install/update/remove/rollback/run/DEB/SHA; depends 6 | Actual booted Ubuntu24 install/upgrade/reinstall/rollback/purge and foreign-rule preservation PASS; full target desktop matrix NOT RUN |
| 8 P0 | tests/security/mandatory VM matrix; depends 1–7 | IN PROGRESS:61 unit/package,156 kernel,46 installed and10 native-source GUI PASS; target MAX/physical/VPN matrix BLOCKED |
| 9 P1 | public main/Actions/release; depends 8 readiness disclosure | Public main and all three CI jobs PASS; v0.1.0/v0.1.1 preserved; v0.1.2 prerelease published at9e9f849, assets/tag verified |

## Remaining work before stable

- P0: complete docs/TESTING.md on both Ubuntu versions, actual Wi-Fi/Ethernet, relevant VPNs, MAX and packet capture including established flows and transition windows.
- P0: actual session Polkit denial/other UID, portals/broker masks/NSS, native Chromium sandbox and cgroup lifecycle checks.
- PASS for modern schema-2 recovery/removal: 156 real kernel cases including 46 actual SIGKILL boundaries at 9e9f849; live target matrix still required. Legacy unidentifiable partial state remains review-only.
- P1: real Plasma service-autostart and pidfd restart validation; detached descendants, pinned launcher migration/desktop update detection and customized XDG restoration.
- P1: complete target desktop install/update/rollback/remove coexistence; actual private booted-container lifecycle already PASS. Recovery state/preferences remain intentionally retained for review.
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
- PASS:61 post-build tests,156 actual kernel and46 installed-system cases (run46160484208), fresh schema2, real TUN, prepared native registration rollback and purge/foreign-resource preservation.
- PASS:5 actual native Wayland +5 XWayland GUI/tray checks; independent X11 login/autostart/reboot still NOT RUN.
- PASS: v0.1.2 prerelease published at9e9f849 after all three exact-source CI jobs; all asset sizes/SHA256 verified. Prior release assets unchanged.
- BLOCKED/NOT RUN: actual MAX, physical radio/cable, real VPN clients, fresh Plasma login/full visual review/independent X11 session, reboot/resume and existing desktop/UFW/Docker coexistence.

## 0.2.0 development

See [stages 0–16 and acceptance criteria](docs/V0.2_REQUIREMENTS.md). The offline native-command pilot and policy editor precede integration with the installed privileged launch path. Next gate is real offline kernel acceptance followed by a pinned direct-network launch with LAN denial.

## 0.2.1 stabilization

Verify ownership and preservation through lifecycle CI, reproduce long-running GUI behavior with the installed vendor bundle, and proceed to the physical matrix only after checking the [UFW readiness plan](docs/UFW_SETUP.md). Real MAX media, system mediators, strict policy and telemetry remain on the 0.2 contract.
