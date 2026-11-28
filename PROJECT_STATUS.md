# Project status — 2026-11-28 continuation

Version: **0.1.1 experimental patch candidate**, not stable. Published prior version: v0.1.0; its tag/assets remain unchanged.
Current stage: **8 — security hardening and expanded system validation**. Architecture and components from stages 0–7 are retained. Actual Plasma/physical/VPN/MAX acceptance remains BLOCKED/NOT RUN.

## Context and actual baseline

Restored AGENTS, full specification, status/roadmap/decisions/changelog/test report/security/readmes and corresponding source/docs. Initial Git main was clean at **8e8cf0bf41a5bff607a12543dfa4ba899b728e3b**, matching origin. GitHub CLI owner Kerim09; public repo and v0.1.0 prerelease exist. Baseline run https://github.com/Kerim09/vpn-app-isolation/actions/runs/46121782221 PASS. Earlier 24 unit/package and 19 synthetic kernel/UFW/helper cases are historical evidence. Corrected stale changelog count and now separate new patch results from old release evidence.

## Completed this milestone

- Reproduced false ACTIVE on final route probe failure and missing namespace/veth/boot/ready ownership verification (five failing regression cases before fix).
- Initialize all required checks false; any observation error returns ERROR, including offline checks. ACTIVE requires complete checks and the selected gateway.
- Verify live namespace inode/veth ifindex+kind/boot against ready state before reuse/launch; child compares trusted pinned inode after entry, before any user execution.
- Final launch verification failure revokes egress and refuses launch. Verified empty guard can still launch offline.
- One VERSION source for runtime/setuptools/DEB/.run/installer. Current artifact tests check version, root permissions and packaged source equality, so old binaries cannot count as patch verification.
- Expanded safe private kernel lab for route-fault and real namespace-rebind regression; hosted execution pending.

Changed components: networking/identity.py, networking/engine.py, daemon/{diagnostics,service,launch,enter}, runtime/GUI version, builder/installer/CI, security and packaging tests, persistent documentation.

## Verification and known limits

37 local tests PASS after current build; 33 Python files plus shell/XML/desktop checks PASS; offscreen GUI PASS; install --check/--dry-run PASS; current DEB/.run and Python wheel 0.1.1 build PASS. All privileged/kernel observations in new unit tests are explicitly mocked. Run 46122953589: kernel job PASS, test harness nesting FAIL on Python 3.12; fixed via ExitStack. Follow-up **19b0d43**, run 46123399679, both jobs PASS: 37 tests and 22 actual synthetic kernel cases. No root commands or network/launcher modifications on the working host.

Remaining P0: actual system matrix and interrupted-creation recovery. Also incomplete: customized XDG restoration, detached process completeness, full install/update/rollback/remove acceptance, verified Flatpak/Snap/AppImage backends, multi-user/per-app namespaces and mandatory manual-launch enforcement. IPC/compositor/router-VPN boundaries remain documented in SECURITY.md.

## Git/GitHub and next concrete step

Repository https://github.com/Kerim09/vpn-app-isolation, main. Last fully CI-verified patch commit **6cec99f89be45d5efc12102ac26dfb0cb8fa23b7**, both jobs PASS in run 46124248188. Transition milestone **180c239**, run 46123706051: both jobs PASS, 37 post-build tests and 41 real synthetic kernel cases, including IPv6 counters, established flows and an in-memory VPN capture. Exact evidence: docs/ci-evidence-0.1.1.json. Resolver milestone **6cec99f**, run 46124248188: both jobs PASS, 37 tests and 49 actual kernel cases including real libc DNS, controlled peer query observations, broker positive/masked controls and DNS failure/recovery. Fresh Engine lifecycle run 46124795657 (062b679) exposed first-use FIB-table flush exit 2 after ensure PASS; guard remained closed. Fixed by creating/replacing unreachable default before flush. Added regression; full lifecycle recheck pending. Do not overwrite v0.1.0. Publish corrected v0.1.1 only as prerelease after checks, with its own artifacts and evidence.

Next: recheck the corrected actual Engine fresh-start/reuse/stop/UFW-off/incomplete-state cases, then finalize 0.1.1 package/release evidence. Actual hardware/MAX and complete installed-service lifecycle remain incomplete. Preserve all existing isolation until mandatory acceptance.

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
python3 scripts/check.py
python3 scripts/build.py
# Disposable VM only, reviewed opt-in script:
sudo ./scripts/vm-kernel-test.sh --disposable-vm
```
