# Project status — 0.1.2 development (2026-11-28)

Current stage: 8, system acceptance. Existing v0.1.1 remains an immutable prerelease.
Baseline main 2870e2e clean and synced, owner Kerim09 verified; previous CI 46126824330 PASS.

Implemented in this milestone (hosted execution pending): schema-2 durable creation journal, random staging namespace, tagged atomic veth/table creation, automatic ownership-checked rollback/retry of partial creation, retryable removal, root operation lock, parent-directory fsync, damaged-guard/journal quarantine. Legacy ready runtime reuse is retained; unidentifiable legacy partial state is refused.

Local unit tests: 45 PASS with 3 current-version artifact tests SKIPPED until 0.1.2 build. Real privileged recovery tests NOT RUN yet: new lab performs actual SIGKILL at every observed ensure/reconcile/remove mutation boundary, checks stopped egress and retry/recovery with real packets/UFW. No network or MAX changes on working host.

Local QEMU/KVM: qemu/virsh not installed, /dev/kvm absent, all capabilities zero, no_new_privs/seccomp active. No privilege bypass attempted. Investigating a separate ephemeral hosted VM/container for installed systemd/NM/Polkit/package lifecycle; do not infer these checks from mocked API tests.

Next: run/fix real recovery CI, add automatic uplink/proxy/IPC/lifecycle cases, diagnostic and MAX migration plan/rollback tools, final review, package and publish 0.1.2 prerelease only after available checks. Actual MAX/physical/Plasma acceptance remains BLOCKED/NOT RUN. No secret/raw owner evidence tracked.

Commands: python3 scripts/check.py; python3 scripts/build.py; PYTHONPATH=src python3 -m unittest discover -s tests -v; gh run list --limit 5. Only in a disposable reviewed VM: sudo ./scripts/vm-kernel-test.sh --disposable-vm.

Latest: diagnostic and user-only staged MAX handover scripts implemented and read-only modes actually run locally, private output ignored. Override restoration now checks missing/changed overrides and original backup hashes/modes. Actual first hosted recovery exposed veth-create alias behavior; corrected staging/tag/rename and expanded identity proof. Booted container preparation/boot succeeded; preflight mount detection corrected, installed lifecycle recheck pending.

Verified code 0ea56d2: test/build job PASS (50 tests after build), kernel job PASS (114 real cases, 45 SIGKILL boundaries), run 46152746520. Installed-container job FAIL at starting dependent services (timeout); not certified, timer-based post-boot acceptance and debug output prepared. Extended real uplink/proxy/Unix/D-Bus activation cases and protected legacy backup commands added, execution pending.

Additional review fixed teardown ordering (preflight before restoring launchers), safe recovery of quarantined link state while guard is closed, and no-follow/no-hardlink DNS source writes. Local first 0.1.2 build +52 tests PASS before the last DNS-path regression was added. New regression passes in isolation; final all-artifact rebuild pending. Extended uplink fixture now restores main routes on synthetic DHCP/link return; previous failure was a missing test route, with fail-closed retained. Full container repeatedly reaches boot but system bus startup times out; fixed-unit debug is now retained separately for diagnosis, not counted PASS.

739f13a / run 46154446542: build PASS (53 tests), expanded kernel PASS (152 cases /46 SIGKILL). Installed container now runs real system bus/Polkit/NM: install0.1.1/upgrade, inactive denial/authorized fixture/other-UID rejection, child drop, real ExecStopPost SIGKILL, service restarts/UFW off, diagnostics and root backup all PASS. GUI singleton FAIL exposed incomplete clean-system GUI dependencies; canonical Qt system-library manifest and stderr capture added. Lifecycle not yet certified past GUI. Pending final purge/fallback/new dependency recheck.
