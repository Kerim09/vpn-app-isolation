# Staged MAX migration and complete rollback of this tool's changes

Existing MAX isolation is never stopped, removed or edited by these scripts. Root backup copies are local/private and must not be pushed. Read-only inventory is incomplete for custom legacy mechanisms; inspect the diagnostic report and scripts before choosing a maintenance window. A backup does not certify compatibility of an unknown old implementation.

From the source checkout, as the desktop user:

```bash
python3 scripts/diagnose.py
python3 scripts/migrate-max.py plan --directory .local/max-migration-plan
python3 scripts/migrate-max.py backup --directory .local/max-migration-backup
python3 scripts/max-isolation-backup.py --check
```

Optional protected-file backup (reads/copies only, no root network changes):

```bash
sudo python3 scripts/max-isolation-backup.py --backup
# Use the exact protected directory printed by that command:
sudo python3 scripts/max-isolation-backup.py --verify /var/lib/vpn-app-isolation/migration-backups/ACTUAL-DIRECTORY
```

This captures readable regular legacy unit/script/dispatcher/netns files and UFW files with hashes/modes. Symlinks are inventoried, not followed/copied. Unknown paths, VPN private configuration and arbitrary external dependencies are not guessed. Root backups remain under /var/lib/vpn-app-isolation, mode 0700/0600. They are review evidence, not a script to replace the live firewall wholesale.

Before handover, complete docs/TESTING.md in a disposable VM with the actual old isolation and MAX. Resolve reserved identifier/rule conflicts there. Install the verified prerelease on the target only after accepting its limitations; preserve the old mechanism. A separate reviewed manual maintenance window is required if an active legacy service must be stopped. These tools deliberately cannot stop that service or remove its namespace. Record any manual commands and their inverse separately.

When a user override hides the native system desktop entry, explicitly prepare that entry through the existing authorized API:

```bash
python3 scripts/migrate-max.py prepare --directory .local/max-migration-backup
```

Prepare requires exactly one supported native MAX system entry and refuses active discovered legacy services or differing existing manager registrations. It can enroll MAX/create only the new manager's owned environment via Polkit, but keeps the old launcher and all legacy networking untouched. Its journal tracks whether enrollment was introduced by this transaction; repeat preparation does not lose that rollback fact. Initial reserved-resource conflicts fail closed. Do not run prepare on the working MAX setup before VM acceptance and a separately reviewed maintenance window.

In the new manager, launch the prepared native MAX entry in isolation, inspect all identifiable processes and verify the route/guard. Keep its original menu override until this succeeds. Close old MAX instances yourself; the manager refuses known outside instances. Do not disable the Electron sandbox. After a verified managed process and ACTIVE runtime, apply the user launcher handover:

```bash
python3 scripts/migrate-max.py apply --directory .local/max-migration-backup
```

Apply refuses discovered active legacy services, changed desktop files, unsupported entries or an unverified managed process. Apply itself does not register/launch MAX or mutate root network configuration; only explicit prepare performs new-manager enrollment. The desktop override keeps MIME/URL arguments and sets DBusActivatable=false. Direct calls to independent D-Bus activation files, manual binaries, copied/pinned launchers and arbitrary Unix relays remain limitations.

Complete rollback **of changes made by this tool**:

```bash
python3 scripts/migrate-max.py rollback --directory .local/max-migration-backup
```

Close managed MAX first. Rollback is retryable, verifies hashes, restores the exact original override bytes/mode (or removes the newly created override), removes only an unchanged registration introduced by prepare and retains the migration backup. It refuses a live identified MAX process, inaccessible service or externally changed registration. Existing matching registrations are preserved. Modified originals/overrides refuse speculative overwrite. No rollback of the old network/services is necessary because these tools never changed them. The new manager retains its shared protected namespace and installation ownership state after removing a registration; it must not tear down other enrolled applications. To undo the new manager installation/environment too, close its applications and use the purge procedure in docs/ACCEPTANCE_UBUNTU.md. If you manually stopped a legacy service, only your recorded inverse command restores that external action. Do not call automatic user-override rollback a guarantee of restoring unrecorded manual root changes.

To also remove VPN App Isolation, close isolated applications normally, restore overrides first and follow docs/ACCEPTANCE_UBUNTU.md. Teardown removes only proven owned resources and refuses live processes/foreign replacements. Do not use ufw reset, broad route/nft flushes or deletion of old MAX resources.

Версия 0.2.3 выбирает действующий поддерживаемый пользовательский desktop entry с тем же executable и сохраняет проверенный параметр GPU и %U. Другой executable требует отдельного разбора. Для неподдерживаемого legacy wrapper операция prepare требует --reviewed-legacy после просмотра локальной копии. Это явный выбор системного кандидата только для этапа регистрации. Изменение launcher требует отдельного apply и проверки всех наблюдаемых процессов. Копирование ONEME и проверка авторизации остаются вне этой операции.
