# Установка, обновление, rollback, удаление / Installation lifecycle

Версия экспериментальная; сначала disposable Ubuntu VM. Не мигрируйте рабочую изоляцию MAX до PASS обязательной матрицы.

## Read-only checks

```bash
./install.sh --help
./install.sh --check
./install.sh --dry-run
python3 scripts/audit.py --output .local/audit/before.json
# При необходимости вручную вне Codex, без системных изменений:
sudo python3 scripts/audit.py --output /root/vai-audit.json
```

Audit uses exclusive-create output and 0600 permissions; raw data is sensitive. Never upload it. `--check` tests OS/architecture/dependencies; it does not certify networking or Polkit. Dry-run succeeds while showing missing packages. System compatibility: Ubuntu 26.04/24.04 amd64. Qt wheels are pinned by filename/hash and bundled for both distributions. Default distro Python ABI plus binary wheel compatibility still needs 24.04 runtime testing.

## Build and install

```bash
.venv/bin/python scripts/fetch-wheels.py
python3 scripts/build.py
cd dist
sha256sum -c SHA256SUMS
./VPN-App-Isolation-0.2.2-Linux-x86_64-installer.run --check
sudo ./VPN-App-Isolation-0.2.2-Linux-x86_64-installer.run
# Alternative (same dpkg lifecycle/dependencies):
sudo apt install ./vpn-app-isolation_0.2.2_amd64.deb
```

The `.run` verifies its embedded payload hash before extraction into a private mktemp directory, then invokes the local installer. It executes no downloaded scripts. Qt wheel downloads happen only during unprivileged build, with exact hashes. apt resolves normal Ubuntu dependencies. No pip runs as root. Only root actual install is supported; GUI starts separately as user or from XDG Autostart after login. There is no wait for VPN/DNS/network in GUI startup.

Installed resources: `/usr/lib/vpn-app-isolation`, `/usr/bin/{vpn-app-isolation,vai-*}`, one systemd service, one NM dispatcher, one D-Bus policy, Polkit actions, manager desktop/icon, XDG tray autostart. Config is `/etc/vpn-app-isolation/config.json`, private root state/backups `/var/lib/vpn-app-isolation`. Per-user desktop backups are `~/.local/state/vpn-app-isolation/overrides`. Package code is 0644/0755 root:root, no setuid. Only project config files are backed up, never VPN secrets or foreign firewall configuration.

The service does not create networking until explicit enrollment. Existing MAX desktop files are untouched during install. Review UFW status and forwarding before enrollment:

```bash
sudo ufw status verbose
sysctl net.ipv4.ip_forward
sudo systemctl status vpn-app-isolation.service
```

If UFW is inactive or forwarding is 0, the daemon blocks network access. Do not blindly enable forwarding/UFW on an existing remote or VPN-managed host. In a prepared VM an administrator may explicitly configure them following the host's firewall requirements; no script in this project changes these global decisions automatically. A restrictive VPN kill switch can block direct traffic; it is never removed automatically.

Enrollment only adds an application to the registry and preserves its old launcher. First launch and inspect the protected process from the manager, then use **Enable in menu**; the GUI requires observed protected processes and ACTIVE runtime checks before writing an override. This is not a substitute for the full VM acceptance matrix.

GUI discovery prioritizes MAX, preserving the known env `QTWEBENGINE_CHROMIUM_FLAGS=--disable-gpu`. Native binary updates at the same path keep the launcher, but changing desktop IDs, copied shortcuts or executable paths requires recheck. Close previously unisolated MAX yourself; launcher refuses identified existing outside instances. Do not disable Electron/QtWebEngine sandbox on launch failures.

## Update and rollback

New `.run` / DEB uses dpkg upgrades; settings/registry/desktop backups are preserved. Installed service is blocked and stopped during upgrades. The wrapper installer makes timestamped private project-only backups, retains the last successful DEB, and stores it as `rollback.deb` in the next update's backup directory. On installation failure it leaves the guard blocked and prints the backup location. A first install has no previous version to roll back to. apt dependency transactions are not globally rolled back.

From a checked source checkout:

```bash
./update.sh --dry-run
sudo ./update.sh
sudo ./update.sh --rollback /var/lib/vpn-app-isolation/backups/<stamp>
```

Rollback installs the cached previous package and preserves current settings; it is a code rollback, not a blind filesystem restore. An administrator must review any schema incompatibility and private config backup before restoring old configuration. No unconditional automatic restart with permissive rules is attempted on failure.

## Remove

Close every isolated application first. The package prerm blocks and stops the service, refuses remaining namespace processes or changed runtime identities, restores recorded desktop overrides as the enrolled user (not root), deletes only owned UFW grants/veth/netns/rules/table/NAT/config bind sources, then permits package removal.

```bash
./uninstall.sh --dry-run
sudo ./uninstall.sh
# equivalent package lifecycle:
sudo apt remove vpn-app-isolation
```

Externally edited overrides cause removal to refuse rather than overwrite user changes. Restore using the private `original.desktop` backup after reviewing it, then retry. Modern schema-2 interrupted creation automatically rolls back/retries only after ownership and no-live-process checks. Foreign replacements, corrupt ownership, unexpected files and unidentifiable legacy partial intents still refuse speculative cleanup. Use the read-only report and preserve backups; never reset UFW or flush foreign rules.

User QSettings, private package state/backups, GUI autostart override and conffiles may remain for recovery. dpkg purge removes package conffiles, but intentionally retains private backups. Once launchers are verified restored and no namespace processes/resources remain, the owner can review and delete these private directories themselves. UFW, VPN clients, Docker/LXC, their rules and services are never uninstalled. Actual private booted-container install/upgrade/reinstall/rollback/purge and foreign-rule preservation PASS; full target desktop acceptance remains NOT RUN.

Troubleshooting is read-only first. A global or physical-interface strict `rp_filter`, VPN kill switch or offload policy can prevent direct return traffic. The daemon changes rp_filter only on its own veth and never weakens the host's global/physical settings automatically. Diagnose in the disposable VM before adopting a host-specific change. Custom XDG data/config locations and copied launchers require explicit restoration checks; default home paths are the first validated design.

The 0.1.1 patch retains the 0.1.0 ready-state schema and ownership identifiers. It verifies those identifiers live before reuse; incomplete or mismatching state is refused rather than migrated by guessing. Package and GUI versions derive from src/vpn_app_isolation/VERSION. No existing release assets are overwritten.

0.1.2 introduces durable schema-2 ownership for new runtimes and preserves exact legacy ready-state reuse. Downgrade to 0.1.1 cannot safely adopt a schema-2 runtime: use snapshot rollback, or close applications and remove the modern owned runtime using 0.1.2 before downgrading. Never restore an old network.json over live resources. The rollback wrapper now validates protected root paths and tracks the package actually restored.

For complete owned conffile removal use `sudo ./uninstall.sh --purge` after normal application closure and launcher restoration. Default remove retains conffiles; TryExec suppresses an absent GUI and dispatcher exits when the daemon is absent. Recovery backups/per-user settings intentionally remain. Exact commands: [ACCEPTANCE_UBUNTU.md](ACCEPTANCE_UBUNTU.md); legacy backup/handover: [MIGRATION_MAX.md](MIGRATION_MAX.md).

### v0.2.0 → v0.2.1

On a disposable VM, verify SHA256SUMS and run the new self-extractor with --check and --dry-run before installing. Close enrolled apps and exit the tray GUI manually. Run the verified installer as root, start the GUI as the desktop user and review vai-diagnose plus systemctl status vpn-app-isolation.service. Use the project backup printed by the installer for update.sh --rollback. Existing profiles and storage remain user-owned. Snapshots are preferred when testing upgrades across different network state schemas.

Fresh Ubuntu 26.04 uses polkitd. Rollback to 0.2.0 requires its original dependencies, including the retired policykit-1 package. On a clean Ubuntu 26.04 test system use the pre-upgrade VM snapshot for rollback testing.

### 0.2.1 → 0.2.2

In a disposable Ubuntu VM, close app sessions and the manager, check both downloaded assets with sha256sum -c SHA256SUMS, and run the verified 0.2.2 installer as shown above. The graphical pilot additionally needs Weston with Wayland/Pixman/kiosk support, Bubblewrap supporting descriptor mounts and libseccomp2. For optional PCM streams install pulseaudio-utils and use a local PulseAudio-compatible server. No audio service is configured by the installer. Launch as the desktop user:

```bash
vai-wayland 0123456789abcdef01234567 /usr/bin/weston-simple-shm
vai-diagnose
```

Choose --notifications or --playback before the ID to grant that operation for one run. For an ALSA capture client use --microphone-seconds 30 and confirm on the controlling terminal. Enter revokes recording. Close the client before starting another run with different permissions. To roll back, use the protected backup directory printed by the upgrading .run with the update.sh --rollback command above. If no cached previous DEB exists, restore the pre-upgrade VM snapshot. Не переносите в эту среду личный профиль MAX.
