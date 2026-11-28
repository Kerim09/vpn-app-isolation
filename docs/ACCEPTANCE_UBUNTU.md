# Safe installation, acceptance and rollback — Ubuntu 24.04/26.04

0.1.2 is experimental. Prefer a disposable Ubuntu VM snapshot first. Native Plasma/MAX/real physical Wi-Fi/Ethernet/VPN acceptance remains separate from the synthetic and booted-container evidence. Preserve existing MAX isolation and working VPN/UFW/Docker/LXC settings.

## Download and read-only checks

Run as your desktop user in a source checkout. Download through the existing GitHub CLI; no token in chat:

```bash
gh release download v0.1.2 --repo Kerim09/vpn-app-isolation --dir .local/release-0.1.2
(cd .local/release-0.1.2 && sha256sum --ignore-missing -c SHA256SUMS)
chmod +x .local/release-0.1.2/VPN-App-Isolation-0.1.2-Linux-x86_64-installer.run
.local/release-0.1.2/VPN-App-Isolation-0.1.2-Linux-x86_64-installer.run --check
.local/release-0.1.2/VPN-App-Isolation-0.1.2-Linux-x86_64-installer.run --dry-run
python3 scripts/diagnose.py --output .local/diagnostics/before-0.1.2.json
```

--check must return zero; resolve missing dependencies through Ubuntu apt. Reports are local 0600; do not upload raw addresses, sockets or journals. Optional protected observations, still read-only:

```bash
sudo python3 scripts/diagnose.py --output /var/lib/vpn-app-isolation/diagnostics/before-0.1.2.json
```

The report labels query completion separately from protection. It does not generate packets, restart services, autoactivate the manager, or establish MAX acceptance. Root output requires a root-owned protected path. --sanitized exports only fixed check statuses and runtime state.

## Install in the reviewed target test system

```bash
sudo .local/release-0.1.2/VPN-App-Isolation-0.1.2-Linux-x86_64-installer.run
systemctl status vpn-app-isolation.service --no-pager
vpn-app-isolation
python3 scripts/diagnose.py --output .local/diagnostics/after-0.1.2.json
```

GUI must run as the desktop user. The installer enables only this project's service and does not enable UFW/change global forwarding or migrate MAX. Check these prerequisites without changing them:

```bash
sudo ufw status verbose
sysctl net.ipv4.ip_forward
```

If UFW is inactive or forwarding is disabled, isolation remains offline. Changes to those global settings require a separate network-administrator decision and backup; there is no universal safe command that preserves an unknown existing firewall/VPN design. The disposable CI lab configures only its own temporary system explicitly.

## Automated acceptance in a disposable VM only

Review source and snapshot the VM first. This script is not a working-desktop test:

```bash
sudo ./scripts/vm-kernel-test.sh --disposable-vm
```

Expected: every printed test verdict PASS; nonzero exit means FAIL. It runs real private namespaces/UFW/packets, real SIGKILL recovery and simulated hardware classification. Leaving the private namespaces rolls back lab resources. The separate CI systemd container boots actual services and installs/upgrades/rolls back/removes real packages; it is not a Plasma desktop or an actual VPN client.

For the real target matrix follow docs/TESTING.md: MAX main/children and TCP/UDP tuples, DNS and IPv6; VPN on/off/reconnect/new interface; Wi-Fi/Ethernet metrics/failover/DHCP; stop/crash/restart of daemon/UFW/NM; reboot/resume, KDE menu/MIME/URL/tray/login and application updates. Capture matching isolated payload on every VPN interface (expected zero) while positive controls use that VPN. Observe routes, nft counters, sockets and process namespace inodes together. Never infer acceptance from one external IP. Store private evidence locally and mark PASS/FAIL/BLOCKED/NOT RUN honestly. Do not automate destructive service/network changes on a working machine.

## Roll back a manager update

Close isolated applications first. List private install backups:

```bash
sudo find /var/lib/vpn-app-isolation/backups -mindepth 2 -maxdepth 2 -name rollback.deb -type f -print
# Substitute the reviewed directory containing the desired previous package:
sudo ./update.sh --rollback /var/lib/vpn-app-isolation/backups/ACTUAL-DIRECTORY
```

The rollback validates root ownership/modes, blocks protection, stops this service and installs the previous local package with --allow-downgrades. Settings remain preserved. It updates previous.deb to the package actually restored. Recheck protection before use. Downgrading a newly created schema-2 runtime to 0.1.1 is not runtime-compatible: old code must stay blocked, not adopt it. For that case restore the VM snapshot, or close apps, remove the new owned runtime with 0.1.2 first and then downgrade/re-enroll under the reviewed old package. Do not copy a stale network.json over a live namespace. First installation has no prior package to restore.

## Full rollback of newly installed manager / uninstall

As the desktop user, restore managed launchers before removing the package:

```bash
vai-restore
# If the staged MAX handover tool was used instead:
python3 scripts/migrate-max.py rollback --directory .local/max-migration-backup
```

The manager's own per-user GUI autostart override is separate from MAX app launchers. Preserve it outside XDG Autostart if present (reversible, only this project's qualified filename):

```bash
mkdir -p .local/rollback
vai_user_rollback=$(mktemp -d "$PWD/.local/rollback/vai-0.1.2.XXXXXXXX")
if [[ -e "$HOME/.config/autostart/io.github.Kerim09.VpnAppIsolation.desktop" ]]; then
    mv -- "$HOME/.config/autostart/io.github.Kerim09.VpnAppIsolation.desktop" "$vai_user_rollback/gui-autostart.desktop"
fi
```

This does not touch MAX's desktop files or any old isolation script. To reverse that move, restore that exact backup file to its original qualified path after reinstalling the manager.

Close isolated apps normally, then remove only this manager:

```bash
./uninstall.sh --dry-run
sudo ./uninstall.sh --purge
```

Expected: project service/owned namespace/veth/rules/table/guard/package removed; original user launchers restored; UFW/VPN/Docker/LXC and foreign rules preserved. With --purge, owned global autostart/dispatcher/config conffiles are removed too; private recovery backups and per-user settings intentionally remain. Without --purge, standard dpkg remove retains conffiles; TryExec skips a missing GUI and the dispatcher exits if the daemon is absent. Teardown refuses running processes, changed namespace identity, foreign aliases/rules or unknown files. On refusal keep the backup and diagnose; never bypass with broad flush/reset. For complete reversal of all external/manual test changes use the prepared VM snapshot. Existing legacy MAX isolation was not changed by this installation or migration tooling.

After successful purge, a fresh-install rollback may also quarantine this manager’s retained private state without deleting backups (do not do this for a code-only update rollback):

```bash
# Only after owned runtime removal and launcher restoration succeeded:
vai_state_archive="/var/lib/vpn-app-isolation.rollback-$(date -u +%Y%m%dT%H%M%S)-$$"
if sudo test -d /var/lib/vpn-app-isolation; then
    sudo mv -T --no-clobber -- /var/lib/vpn-app-isolation "$vai_state_archive"
fi
```

The root-owned0700 archive preserves settings, enrollment and backups while leaving a future installation unconfigured. This touches only this manager’s private directory, not legacy MAX/UFW/NM/Docker/LXC data. Restore it to its original path only after reviewing ownership, conflicts and the desired installed version; never copy stale network.json onto live resources. Per-user QSettings/test reports are inert and can remain for review.
