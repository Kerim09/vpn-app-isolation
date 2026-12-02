# 0.2.3 · проверка кандидата

Исходная точка main — 3f4610d; последний подтверждённый prerelease при начале разработки — v0.2.2. Обновлены наблюдение процессов, пользовательские launcher, Qt-интерфейс, диагностика UFW и графические offline-посредники. Доступность XWayland и реального renderer проверяется отдельно. Строгий онлайн и аппаратная совместимость остаются BLOCKED. Следующий шаг — проверить точный DEB на обоих выпусках Ubuntu и сверить отчёт VM загрузчика MAX. Команды: `python3 scripts/check.py`, `python3 scripts/build.py`, `PYTHONPATH=src python3 -m unittest discover -s tests -v`. [Release notes](docs/RELEASE_NOTES_0.2.3.md)

# 0.2.2 · graphical offline pilot
Published experimental v0.2.2 at 5c83b8f. All eight release CI jobs and downloaded asset checks passed. Real MAX startup remains BLOCKED in the offline VM at dynamic loading. [Release evidence](docs/release-evidence-0.2.2.json).

v0.2.1 is the stabilization checkpoint at 1710c40. Remote documentation main was 621abf3 at the start. In development CI, 5ce8b6f passed nested Wayland frames, real private D-Bus notifications, null-sink playback and a synthetic microphone with live revocation. Private XDG storage and file transfer are reused. The online MAX profile stays blocked. Next gates are isolated XCB compatibility, the intact Qt WebEngine renderer sandbox, verified direct namespace with LAN denial, a restricted camera remote and the physical matrix. Commands and release evidence are in TEST_REPORT.md and docs/TESTING.md. Предыдущие записи ниже относятся к указанным версиям.

# 0.2.1 stabilization

Baseline is published v0.2.0 at 37f9545. The locally installed 0.2.0 GUI matched the baseline. Linux 7.0.0-44, Ubuntu 26.04.1, Python 3.14.4 and pinned Qt/PySide6/Shiboken6 6.10.2. The original crash causes remain UNCONFIRMED. Changes cover worker delivery, shutdown, tray, UFW observation, diagnostic CLI, regression harness and dual-distro upgrade CI. No host firewall or app enrollment changes. Published prerelease v0.2.1 targets 1710c40. All seven hosted jobs passed on the release commit. All three published assets were downloaded and verified against CI. Next gate is the UFW coexistence plan and physical acceptance, after the completed 30-minute GUI run. Installed exact-artifact and native-session results are tracked separately in TEST_REPORT.md. [CI](https://github.com/Kerim09/vpn-app-isolation/actions/runs/46182716825) · [Release](https://github.com/Kerim09/vpn-app-isolation/releases/tag/v0.2.1). See docs/GUI_STABILITY.md and TEST_REPORT.md.

# Project status — 0.2.0 development · 2026-11-28

Local development snapshot based on main b3e09b3, matching remote main at the start. Published baseline v0.1.2 points to 9e9f849. GitHub account Kerim09 and successful baseline run 46161086437 verified. The active sandbox mounts .git read-only. No new commit, hosted run or release for these changes.

Stages 0–2 have an inventory, static audit and initial threat model. Stages 3–5 have a separate experimental offline backend. Stages 8, 10, 12 and 13 have partial file transfer, GUI templates, packaging and synthetic tests. Local check/build, 71 tests with no skips, Ubuntu 26.04 installer checks and offscreen GUI startup passed. An earlier Qt test harness segfault is recorded in TEST_REPORT.md. New backend files are offline.py, file_exchange.py, profiles.py and gui/profiles.py. The installed strict graphical MAX path, live policy assignment, LAN filtering, mediation, media and telemetry enforcement are pending. Current network-only enrollment remains compatible. Registry rejects conflicting IDs; root format inspection pins a regular inode before opening it for reading.

Следующий шаг — выполнить scripts/offline-session-test.py на отдельной Ubuntu с поддерживаемым Bubblewrap, проверить дочерний процесс и дескрипторы, затем соединить системный launcher с проверенным direct netns и отдельным запретом LAN. Команды локального воспроизведения приведены в AGENTS.md. Новый сценарий CI выполняется без изменения системной политики userns. Для строгого MAX и новой версии системы аппаратная приёмка NOT RUN. См. TEST_REPORT.md, docs/V0.2_REQUIREMENTS.md и docs/MAX_LINUX_SECURITY_AUDIT.md.

## Historical network baseline

# Project status — 0.1.2 prerelease, 2026-11-28

Current stage: **8, system acceptance / IN PROGRESS**. Not stable. v0.1.1 and v0.1.0 published prerelease tags/assets are immutable. v0.1.2 is published as prerelease at9e9f849; source tag and all three release asset sizes/SHA256 verified.

## Baseline and authorization

Continued clean main 2870e2e, matched origin; restored AGENTS/spec/status/roadmap/security/test plan/source. GitHub CLI account Kerim09 verified. No local root escalation, host networking/MAX/AmneziaWG/UFW/NM/Docker/LXC/Click&Paste/Keenetic changes. Tests use independent ephemeral CI VMs/private namespaces and booted rootfs; native source GUI uses normal user/private settings.

## Completed implementation

- Durable schema-2 write-ahead creation intent, random staging namespace, saved inode before publication, random staged veth followed by explicit owner alias/rename, atomic tagged nft table. Real kernel proved alias-on-create was not retained; replaced that assumption.
- Automatic ownership-checked rollback/retry for interrupted modern creation, retryable removal and a shared creation/reconcile/remove lock. Validate boot/tags/inodes/process absence/exact rules/route scope/DNS tree. Quarantine a positively owned veth on bad guard/journal; never adopt/delete foreign replacements. Exact legacy ready reuse retained; legacy unidentifiable partial state refuses adoption.
- Teardown preflight precedes restoring ordinary launchers. Public DNS/NSS writer refuses symlink/hardlink/unprotected paths before truncation. State replacement fsyncs parent. Strict launcher file-list/boolean schema. Polkit proxy follows authority restart.
- Kernel-only stop revocation runs before the Python helper, including a broken-helper failure path. --purge removes owned conffiles; TryExec and absent-daemon guard make standard remove remnants inert. Rollback validates root paths/modes and tracks restored previous.deb.
- Canonical Qt shared-library dependency manifest fixes GUI startup on a clean rootfs. Installer checks actual DEB metadata, rejects corrupt/missing controls and surplus options. Protected package/source/payload correspondence tests.
- Read-only diagnose.py, root legacy/UFW backup+verify, staged user MAX plan/backup/prepare/apply/rollback. Prepare discovers native system entries hidden by old overrides and tracks only new enrollment; legacy network/services never stopped/edited. Actual working MAX migration has not been performed.

## Verified evidence

Last fully CI-verified production commit: **9e9f84944c942df23351fde379873dd4f88e7f4f**, [run 46160484208](https://github.com/Kerim09/vpn-app-isolation/actions/runs/46160484208), all three jobs PASS: **61 post-build tests, 156 actual private-kernel cases (46 SIGKILL boundaries), 46 actual installed-system cases**. Exact sanitized evidence: docs/ci-evidence-0.1.2.json. Installed cases include install0.1.1/upgrade/reinstall/rollback/purge, live Polkit denial/fixture authorization/other-UID refusal, child drop, real ExecStopPost with restart disabled, broken helper, actual UFW/NM/daemon restart, GUI singleton, reports/backups and foreign-rule preservation. Positive authorization uses explicit private VM-only rule, not a certified native admin-agent session.

Native source GUI: **5 Wayland +5 xcb-on-XWayland PASS**, actual KDE watcher registration, icon, close-to-tray, four pages. docs/gui-evidence-0.1.2.json includes GUI source hash; no screenshots/host private data. Test harness PID mapping corrected to use credentials as seen by one bus. This is not fresh login/autostart, independent X11 login or visual certification.

Local final build PASS: **61 tests without skips**; **47 Python/source checks** plus shell/XML/desktop/credential checks PASS. Actual real TUN outside-frame positive/isolated DROP control, fresh installed schema-2/DNS/NSS/preflight/recovery/purge and native shadowed-entry preparation/blocked apply/idempotent rollback all PASS in the final CI baseline. Preparation/rollback preserve the legacy launcher; an offline environment cannot enable the managed override. Diagnostics now query NM/resolved/manager with --auto-start=no and read resolver files; the final CI includes that read-only refinement.


## Failures retained / remaining limits

Earlier runs failed at veth ownership (alias-on-create), missing synthetic link-return routes, rootfs root permissions, and missing clean GUI dependencies. Corrected; c77d877 passes all available baseline jobs. Source check of corrupt DEB metadata reproduced false success from failed process substitution; fixed and regression passes. No failed run is counted as completed acceptance.

Actual custom filesystem Unix network relay remains reachable across namespaces: demonstrated model limitation for malicious same-UID apps. Known broker masks/proxy deny are tested, not absolute IPC confinement. Manual binary launches, copied/pinned launchers/independent activation, detached helpers/custom XDG restoration, multi-user/per-app isolation and unsupported Flatpak/Snap/AppImage remain scoped limits.

BLOCKED/NOT RUN: actual MAX traffic/children/menu/update, physical Wi-Fi/Ethernet/DHCP/radio/cable, actual VPN clients, complete target UFW/Docker/LXC coexistence, suspend/reboot, real login/autostart/active-session admin agent and complete Ubuntu24/26 desktop matrix. Local qemu/virsh/KVM absent and capabilities zero; actual hosted VM + private booted-systemd alternative used. Existing MAX isolation is preserved.

## Git/GitHub and next step

Public Kerim09/vpn-app-isolation, main, normal reviewed commits/pushes. No secrets/raw owner diagnostics/settings/pcaps/backup files tracked. Published [v0.1.2 prerelease](https://github.com/Kerim09/vpn-app-isolation/releases/tag/v0.1.2) with the exact successful CI artifacts (.run/DEB/SHA256SUMS). docs/release-evidence-0.1.2.json records provenance/digests. Prior releases unchanged. Next: remaining real MAX/hardware acceptance in the prepared target environment. Version remains experimental.

```bash
python3 scripts/check.py
python3 scripts/build.py
PYTHONPATH=src python3 -m unittest discover -s tests -v
python3 scripts/diagnose.py
(cd dist && sha256sum -c SHA256SUMS)
gh run list --limit 5
# Only inside a disposable reviewed VM:
sudo ./scripts/vm-kernel-test.sh --disposable-vm
```

Exact safe real-Ubuntu install/acceptance/rollback commands: docs/ACCEPTANCE_UBUNTU.md. Migration/backup and explicit prepare authorization: docs/MIGRATION_MAX.md. Never replace working MAX isolation before the target matrix.

Final audit fixes verified: nonblocking/no-follow descriptor inspection rejects executable-to-FIFO replacement; explicit remote private aggregate allocation refuses before network mutation; block/stop proves firewall ownership before mutation and preserves an unconfigured foreign reserved-name table. Modern nonce or exact legacy identity/fingerprint controls revocation; broken-helper fallback severs only the exact owned link. Multiarch dependency checks require installed amd64/all; actual local --check returns0 and five unit variants reject i386-only/config-files. All 61 local post-build tests PASS/no skips;47 source checks PASS. Published immutable release source9e9f849 passed all three CI jobs; its CI artifacts passed an additional local61-test run, source/checksum and installer --check/--dry-run checks. Main may contain a later documentation-only publication record; production code is identical to the verified release. Local qemu/virsh/device probes remain unavailable. No host changes or actual MAX migration were performed.
