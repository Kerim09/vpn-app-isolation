# Project status — 0.1.2 candidate, 2026-11-28

Current stage: **8, system acceptance / IN PROGRESS**. Not stable. v0.1.1 and v0.1.0 published prerelease tags/assets are immutable. v0.1.2 is prepared for publication after final available checks.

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

Last fully CI-verified production baseline: **75148c987807096161f497cf2f93008bddff3914**, [run 46157258492](https://github.com/Kerim09/vpn-app-isolation/actions/runs/46157258492), all three jobs PASS: **57 post-build tests, 154 actual private-kernel cases (46 SIGKILL boundaries), 46 actual installed-system cases**. Exact sanitized evidence: docs/ci-evidence-0.1.2.json. Installed cases include install0.1.1/upgrade/reinstall/rollback/purge, live Polkit denial/fixture authorization/other-UID refusal, child drop, real ExecStopPost with restart disabled, broken helper, actual UFW/NM/daemon restart, GUI singleton, reports/backups and foreign-rule preservation. Positive authorization uses explicit private VM-only rule, not a certified native admin-agent session.

Native source GUI: **5 Wayland +5 xcb-on-XWayland PASS**, actual KDE watcher registration, icon, close-to-tray, four pages. docs/gui-evidence-0.1.2.json includes GUI source hash; no screenshots/host private data. Test harness PID mapping corrected to use credentials as seen by one bus. This is not fresh login/autostart, independent X11 login or visual certification.

Local final build PASS: **57 tests without skips**; **47 Python/source checks** plus shell/XML/desktop/credential checks PASS. Actual real TUN outside-frame positive/isolated DROP control, fresh installed schema-2/DNS/NSS/preflight/recovery/purge and native shadowed-entry preparation/blocked apply/idempotent rollback all PASS in the final CI baseline. Preparation/rollback preserve the legacy launcher; an offline environment cannot enable the managed override. Diagnostics now query NM/resolved/manager with --auto-start=no and read resolver files; final source/CI recheck includes that read-only refinement.


## Failures retained / remaining limits

Earlier runs failed at veth ownership (alias-on-create), missing synthetic link-return routes, rootfs root permissions, and missing clean GUI dependencies. Corrected; c77d877 passes all available baseline jobs. Source check of corrupt DEB metadata reproduced false success from failed process substitution; fixed and regression passes. No failed run is counted as completed acceptance.

Actual custom filesystem Unix network relay remains reachable across namespaces: demonstrated model limitation for malicious same-UID apps. Known broker masks/proxy deny are tested, not absolute IPC confinement. Manual binary launches, copied/pinned launchers/independent activation, detached helpers/custom XDG restoration, multi-user/per-app isolation and unsupported Flatpak/Snap/AppImage remain scoped limits.

BLOCKED/NOT RUN: actual MAX traffic/children/menu/update, physical Wi-Fi/Ethernet/DHCP/radio/cable, actual VPN clients, complete target UFW/Docker/LXC coexistence, suspend/reboot, real login/autostart/active-session admin agent and complete Ubuntu24/26 desktop matrix. Local qemu/virsh/KVM absent and capabilities zero; actual hosted VM + private booted-systemd alternative used. Existing MAX isolation is preserved.

## Git/GitHub and next step

Public Kerim09/vpn-app-isolation, main, normal reviewed commits/pushes. No secrets/raw owner diagnostics/settings/pcaps/backup files tracked. Next: finish exact final packaging/source CI and publish **v0.1.2 prerelease**; then remaining real MAX/hardware acceptance. Version remains experimental.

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

Final safety review:59 local post-build tests PASS/no skips after nonblocking descriptor inspection (actual FIFO replacement negative) and private aggregate allocation refusal. New actual-kernel case verifies explicit remote10/8 refusal leaves main routes unchanged. This last hosted recheck is pending; earlier57/154/46 baseline remains recorded separately. No further feature work is planned before prerelease publication.

Final additional audit fix: stop/revoke now proves firewall ownership before flushing the allow-set; unconfigured/foreign reserved tables are preserved. Exact legacy link identity provides a broken-helper fallback. Unit negative and actual-kernel foreign-table preservation cases added. Last prior CI01d9d22 run46158787093 passed all three jobs; this ownership refinement is pending rebuild/recheck.

Actual local multiarch check reproduced false missing-library reports because dpkg-query concatenated installed statuses. Fixed architecture/newline-aware matching: require installed amd64/all, reject i386-only. Local --check now returns0 without installing anything; five unit fixture variants pass. Rebuild required for installer payload correspondence.
