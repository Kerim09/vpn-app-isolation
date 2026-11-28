# VPN App Isolation v0.1.2 — experimental recovery and acceptance prerelease

Экспериментальная версия: автоматическое восстановление незавершённой среды, расширенная реальная системная приёмка, безопасная диагностика и staged-миграция MAX. Рабочая изоляция MAX не изменялась. Реальный MAX, физические подключения/VPN-клиенты, reboot/resume и полная матрица целевой системы ещё не сертифицированы.

## Recovery and privileged-path fixes

- Replace manual-only partial creation handling with durable schema-2 write-ahead intent, random staging namespace, recorded inode before publication and staged/tagged veth publication. Actual kernel tests showed alias-on-create was not retained; tag explicitly before renaming the link.
- Refuse subnet allocation over an explicit remote private aggregate, preserving other applications’ main routes.
- Validate boot/owner tags/inodes, process absence, exact rules, route scope and DNS tree before rolling back an incomplete attempt. Retry creation and teardown idempotently; serialize network mutations and fsync journal parent directories. Foreign replacements refuse adoption/deletion.
- Quarantine a positively owned veth on corrupted journal/guard. Preflight teardown before restoring ordinary launchers; a live namespace process prevents removal. Legacy ready state remains supported; unidentifiable legacy partial state cannot safely be adopted.
- Prove current table ownership before stop/revoke; preserve foreign reserved-name tables when unconfigured. Broken-helper legacy fallback severs only the exact owned link.
- Keep a kernel-only stop revocation before the fixed Python helper, including partial-package/broken-helper failure. Retain the guard until owned packet paths are severed.
- Refuse symlink/hardlink/unprotected DNS/NSS sources before truncation. Preserve public bind-source readability after UID drop. Validate launcher list/boolean input shapes and reject executable-to-FIFO replacement with nonblocking descriptor inspection; keep permanent credential/capability drop and namespace pin. Polkit proxy follows authority restart.

## Installation and support tools

- Declare canonical Qt system-library dependencies needed on a clean Ubuntu image. Check the actual DEB control metadata; malformed controls or surplus options cannot return false success. No root pip or unverified remote shell scripts.
- Add explicit --purge for owned global conffiles; normal dpkg remove retains configuration with TryExec/absent-daemon guards. Root rollback validates protected paths and tracks the package actually restored. Downgrade of a modern runtime to0.1.1 requires the documented safe cleanup/snapshot procedure.
- Add a local0600 read-only diagnostic report, explicit --auto-start=no service queries and allowlist-only sanitized export.
- Add legacy/UFW backup+verify and user-only MAX plan/backup/prepare/apply/rollback. Explicit prepare enrolls the native system entry hidden by an old override through existing Polkit authorization. It never stops or edits legacy networking. The old launcher stays until actual ACTIVE/protected-process verification. Rollback restores exact recorded launcher bytes/mode and removes only unchanged introduced registration; shared manager resources are removed separately by reviewed uninstall.

## Actual validation

- **61 unit/package tests PASS**, exact source/payload/version/permissions/checksums and current package build.
- **156 actual private-kernel/UFW cases PASS**, including46 actual SIGKILL boundaries, corruption/ownership refusal, real TCP/UDP/DNS/IPv6, established transitions, virtual uplink selection/failover/gateway changes, new unknown VPN egress and a real kernel TUN with positive frame control/counted denial. Hardware/NM classification for virtual physical candidates is explicitly a fixture.
- **46 actual installed-system cases PASS** in a booted private Ubuntu24.04 systemd container on an independent VM: install/upgrade/reinstall/rollback/purge, actual service restarts, inactive Polkit denial and private authorized fixture, other-UID rejection, real child drop, SIGKILL/ExecStopPost, broken-helper fallback, fresh schema2, production resolver/NSS binds, journal recovery, native-entry preparation rollback and foreign-resource preservation.
- **5 native Wayland +5 xcb/XWayland source GUI cases PASS**, real KDE StatusNotifierWatcher registration/icon/close-to-tray/four pages. No fresh login, independent X11 session, human visual or actual MAX certification inferred.

Exact provenance and cases: [TEST_REPORT](https://github.com/Kerim09/vpn-app-isolation/blob/v0.1.2/TEST_REPORT.md), [CI evidence](https://github.com/Kerim09/vpn-app-isolation/blob/v0.1.2/docs/ci-evidence-0.1.2.json), [native GUI evidence](https://github.com/Kerim09/vpn-app-isolation/blob/v0.1.2/docs/gui-evidence-0.1.2.json). Failed intermediate runs and corrections are retained, not counted as acceptance.

## Limits and acceptance

A custom filesystem Unix relay **still forwards network data outside the app namespace**. This observed limit means the product does not contain arbitrary malicious same-UID software. Known brokers/proxies are tested; manual binaries, copied/pinned launchers, independent activation/custom IPC and a router-hosted VPN remain boundaries. Native/DEB is the supported implementation path; Flatpak/Snap/AppImage, per-app/multi-user enforcement and full target MAX/hardware testing remain incomplete. The release is **prerelease**, not stable.

Assets: VPN-App-Isolation-0.1.2-Linux-x86_64-installer.run, vpn-app-isolation_0.1.2_amd64.deb, SHA256SUMS. Verify hashes and run --check/--dry-run before any installation. [Safe Ubuntu install/acceptance/full rollback](https://github.com/Kerim09/vpn-app-isolation/blob/v0.1.2/docs/ACCEPTANCE_UBUNTU.md), [MAX handover](https://github.com/Kerim09/vpn-app-isolation/blob/v0.1.2/docs/MIGRATION_MAX.md), [security model](https://github.com/Kerim09/vpn-app-isolation/blob/v0.1.2/SECURITY.md). Preserve existing working MAX isolation until VM and target acceptance. Previous v0.1.0/v0.1.1 tags and assets remain unchanged.
