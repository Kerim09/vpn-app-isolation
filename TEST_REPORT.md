# 0.1.2 development verification

PASS: 45 local tests (3 artifact cases skipped pending current build), 39 Python/source checks. NOT RUN: new real SIGKILL/recovery/private-UFW cases until hosted CI. Historical v0.1.1 evidence remains docs/ci-evidence-0.1.1.json and docs/release-evidence-0.1.1.json (41 tests / 62 kernel cases). Actual owner network/MAX/physical/Plasma remain BLOCKED/NOT RUN. No working isolation changed. Results will be updated after real hosted execution.

FAIL, corrected fixture and recheck pending: runs 46151874705 / 46152066967 reject recovery at veth ownership validation. Original 62-case paths still pass until the new recovery assertion; full new recovery is not certified. Investigating actual kernel metadata. Booted systemd-container installation/Polkit/NM/package lifecycle added; execution NOT RUN yet.

Kernel metadata established that the veth alias was not retained by create. Corrected to unpredictable staged veth name, explicit tag and rename; recheck pending. The first actual systemd container boot succeeded, but its lab safety preflight incorrectly used Path.is_mount for a same-filesystem directory bind; corrected to mountinfo before any poweroff/report finally handler. Full lifecycle remains NOT RUN beyond that point. Local 50 tests run successfully, 3 artifact tests skipped until current build.

PASS: run 46152746520 / 0ea56d2 kernel job, 114 real cases including 45 actual SIGKILL boundaries, damaged guard/journal quarantine and foreign alias refusal. Build job PASS with 50 post-build tests. FAIL: installed-container service startup timed out; acceptance scheduling changed to a post-boot timer and diagnostic output added. New uplink/IPC cases NOT RUN until next CI.
