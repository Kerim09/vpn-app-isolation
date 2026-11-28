# Project status

Version: **0.1.0 experimental (not stable)**. Date: 2026-11-28.
Current stage: source implementation 1–7 and local validation completed; stage 8 mandatory system acceptance BLOCKED/NOT RUN; stage 9 publication in progress.

Completed: read-only system/Click&Paste audit, full persistent specification, network policy/guard/UFW/NAT/IPv6 block/DNS-NSS/NM implementation, narrow D-Bus/Polkit service, protected user launch path/broker masking, native XDG/MAX discovery and reversible overrides, Qt GUI/tray/settings/diagnostics, install/update/remove scripts, DEB/self-extracting installer/SHA256, pinned Qt for 24.04, docs/license inventory, unit/source/package/GUI checks, hosted CI workflow and isolated kernel-lab script.

Changed components: src/{networking,firewall,daemon,launchers,gui}, config, systemd, polkit, packaging, assets, scripts, tests, docs, workflows. Actual Python package paths are under src/vpn_app_isolation.

Tests: 23 local unprivileged tests PASS; source Python/shell/XML/desktop checks PASS; real offscreen four-page GUI startup PASS with unavailable service shown honestly; DEB owner/mode/no-setuid checks PASS; source and .run dry-run PASS. `nft --check` BLOCKED by netlink permissions. No working host routes/firewall/system services/launchers changed. Existing MAX/Amnezia/Docker/namespace preserved. Raw evidence is ignored .local/audit only.

Known gaps: live root/D-Bus/Polkit/UFW/kernel/physical/VPN/MAX testing pending; stage implementation is not acceptance. One UID/shared policy; unsupported packaging backends; manual binary bypass/remaining IPC; restart is limited to identified process trees; no automatic interrupted-creation repair; service-autostart toggle uses fixed authorized D-Bus/systemctl operations; full removal of user preferences remains manual. See SECURITY.md, ROADMAP.md and TEST_REPORT.md.

Artifacts (ignored dist): VPN-App-Isolation-0.1.0-Linux-x86_64-installer.run; vpn-app-isolation_0.1.0_amd64.deb; SHA256SUMS. Root install/upgrade/removal has NOT RUN. Backups/rollback are code-reviewed, not system-certified.

Next concrete step: scan/stage/commit, create Kerim09/vpn-app-isolation, push main, inspect independent CI and fix failures, publish **prerelease** only. Then run prepared VM acceptance matrix before any MAX migration.

Continue commands:
```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
python3 scripts/check.py
.venv/bin/python scripts/fetch-wheels.py
python3 scripts/build.py
# Separate disposable VM only:
sudo ./scripts/vm-kernel-test.sh --disposable-vm
```

Git: local main, no history overwritten. GitHub identity verified Kerim09; repository publication pending. Last verified implementation checkpoint: 1004153 (17 tests); latest working tree adds GUI/packaging/security hardening, 23 tests PASS. Subsequent commit hashes and CI results will be appended after publication.

Publication checkpoint: public repository created at https://github.com/Kerim09/vpn-app-isolation; main b788254 pushed without rewriting history. Actions run 46120017486 started. Synthetic kernel job initially FAIL in lab plumbing (inherited sysfs mount did not show interfaces created in new netns); changed lab ifindex discovery to netlink JSON. nft creation/check and topology setup had already executed successfully in that isolated runner before this lab error. Added guarded menu activation so enrollment preserves existing launchers until a real protected process is observed. Latest local suite: 20 PASS. CI recheck pending.

Latest source checks: 22 PASS including bus API wiring/sender UID/Polkit-denial/schema simulation (no actual authorization/network effects). CI 46120187721 build+offscreen PASS, kernel lab 8 PASS/1 FAIL due remaining connected prefix in no-uplink harness; corrected to mimic actual route-table flush. Next run also tests private broker masking and effective/bounding capability drop in the independent lab. No real MAX/hardware/UFW acceptance inferred.

Verified independent result: https://github.com/Kerim09/vpn-app-isolation/actions/runs/46120474718, source d112861, both jobs PASS, all 10 synthetic kernel/credential/broker checks PASS on Ubuntu 24.04. This is the last CI-verified commit; actual physical/UFW/MAX acceptance still BLOCKED. Added desktop-user pidfd restart (identity checks, SIGTERM only, no unrelated processes) and fixed-unit service-autostart Polkit method/GUI, with selection/API tests. Current local count 23 PASS. Publish after follow-up CI.
