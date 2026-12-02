## 0.2.3 · candidate checks

PASS — live synthetic multithreaded application and child, synthetic reparenting/PID reuse/foreign unit, XDG shadowing, reviewed GPU environment, desktop actions, exact rollback and UFW preparation fixtures. The development procfs did not expose a live MAX pair. Previous v0.2.2 results below apply to its own package. The 0.2.3 installed lifecycle, X11 pair, 30-minute soak and vendor loader runs require their own CI evidence. Physical VPN/Wi-Fi/Ethernet, real MAX account and media hardware: NOT RUN.

# 0.2.2 · graphical sandbox evidence

| Check | Result and scope |
|---|---|
| v0.2.1 checkpoint | PASS, tag 1710c40, documentation 621abf3 |
| MAX static audit | PASS, installed 26.42.0 and eight files compared to the fingerprinted vendor DEB. Native Wayland QPA missing from packaged platforms directories |
| Nested Wayland | PASS, real xdg-shell/shm client redrew repeatedly in Ubuntu 26.04 CI, private HOME, selected file, socket and device denials |
| Notifications and playback | PASS, allowed message received by a real private D-Bus fixture with fixed identity and escaped text. Foreign replacement refused. Captured expected playback samples on a null sink with capture denied |
| Microphone | PASS, real ALSA samples from a synthetic PulseAudio sine source, explicit refusal, manual revocation and expiry. Source-output disappeared while guest stayed alive and no new bytes reached the client |
| KDE/physical acceptance | NOT RUN for 0.2.2. Real Wi-Fi/Ethernet, AmneziaVPN/AmneziaWG, Docker, LXC, Thunderbird, fresh login, reboot, suspend/resume, hardware camera/microphone, calls and native notifications remain mandatory |
| Strict MAX / telemetry | BLOCKED. Verified online renderer isolation, camera grant/revoke and optional Linux network endpoints are pending |

Development GUI/media cases passed on [5ce8b6f](https://github.com/Kerim09/vpn-app-isolation/actions/runs/46601364018/job/142483223632). These use synthetic data only. Full historical evidence follows.

# 0.2.1 stabilization evidence

- PASS: 1000 synthetic status responses and 100 open/close cycles with Qt 6.10.2 offscreen and Python 3.14.4. RSS 80084 to peak 88768 KiB, threads 2 to 1 and descriptors 6 to 5 after exit. Queued work cancelled with a request in flight.
- PASS: native source Wayland and XWayland probes, five assertions each including real KDE tray registration and close-to-tray.
- UNCONFIRMED: original SIGSEGV and SIGABRT root causes. The supplied traces and removal of the old cross-thread Qt object lifecycle do not prove causality.
- PASS: local timed 30 min 02 s offscreen stress on the stabilization branch before the final modal-loop and packaging fixes, Python 3.14.4 and Qt 6.10.2. 1000 refreshes and 100 close/reopen cycles. RSS 80324 to peak 88828 KiB, threads 2 to 1, descriptors 6 to 5. Zero exit. The final packaged build passed the short 1000/100 stress in CI.
- NOT RUN: reboot/login, physical links, real VPN/Docker/LXC/Thunderbird coexistence and graphical MAX media or telemetry. Reproduction and upgrade commands are in docs/GUI_STABILITY.md and docs/INSTALL.md.

- PASS: 74 tests with no skips against the exact CI package, installer check and dry-run, all three published asset names, sizes, download hashes and release tag identity. [Release asset evidence](docs/release-evidence-0.2.1.json)
- PASS: all seven [CI jobs](https://github.com/Kerim09/vpn-app-isolation/actions/runs/46182716825) on 1710c40, including real synthetic kernel testing, Ubuntu 26.04 offline sandbox, clean installed Ubuntu 26.04 userspace with Python 3.14 stress and diagnostics, and upgrades/rollback from 0.1.1, 0.1.2 and 0.2.0 on Ubuntu 24.04.
- FAIL then corrected: clean resolute lacked the policykit-1 transitional package. Current artifacts depend on polkitd. Original v0.2.0 rollback still requires its original dependency.
- PASS: final local 1000/100 stress with installed vendor Qt and nested event-loop delivery check. Reproduction on v0.2.0 also completed 1000 refreshes offscreen and did not reproduce the original signal failures.
- PASS: Native diagnostic mappings on Python 3.14.4 found 13 bundled Qt/Shiboken paths before initialization and 16 after Wayland/XWayland setup, with no external Qt mappings. Local coredump records confirmed both original signals.

# 0.2.0 working-tree evidence · 2026-11-28

| Scope | Result |
|---|---|
| Source checks, rebuilt DEB and installer | PASS, 71 ordinary tests with no skips, checksums, install.sh --check / --dry-run and self-extractor --dry-run |
| Qt GUI test harness, first attempt | FAIL, Python 3.14 / PySide6 process received SIGSEGV with Window patched before Qt initialization. Cause unconfirmed |
| Qt GUI startup with isolated settings/runtime | PASS, normal offscreen --smoke-test exited 0 |
| MAX 26.41.1 package inventory and repeat fingerprint | PASS, seven matching installed components |
| Qt profile dialog RU/EN, copy/edit/reload/delete | PASS, offscreen user settings fixture |
| GUI offline action and file picker dispatch | PASS, offscreen with simulated execution/refusal; no network fallback observed |
| Offline kernel positive control | BLOCKED inside development sandbox; negative kernel checks could not run |
| New hosted Actions, actual app, desktop mediators, calls, real devices and complete matrix | NOT RUN |
| Historical kernel, lifecycle, Wayland/XWayland acceptance below | Applies to 0.1.2 only |

## Historical network baseline

# Test report — 0.1.2 prerelease

Use PASS / FAIL / BLOCKED / NOT RUN. Query completion, mocked unit effects, actual kernel evidence, installed system behavior and real desktop/MAX acceptance are different evidence.

## Verified baseline

[Run 46160484208](https://github.com/Kerim09/vpn-app-isolation/actions/runs/46160484208), **9e9f84944c942df23351fde379873dd4f88e7f4f**, all three jobs **PASS**. [Sanitized exact cases](docs/ci-evidence-0.1.2.json):

- **61 post-build unit/package tests PASS**, DEB/.run integrity/source/metadata, shell/XML/desktop checks and offscreen GUI. Local current-version build also passed 61 tests without skips. Privileged operations in ordinary tests are mocked; no local root mutations.
- **156 actual private-kernel/UFW cases PASS**, including **46 actual SIGKILL** boundaries in ensure/reconcile/remove workers. Parent invokes the fixed stop hook and checks real closure/recovery/direct packets/idempotent removal. Separate installed-service tests kill the actual daemon.
- Actual kernel cases cover IPv4/IPv6/DNS/NSS/TCP/UDP, established flows, UFW lifecycle, no-main fallback, actual veth/namespace/rule ownership failures, corrupted guard/journal quarantine, synthetic Ethernet/Wi-Fi transitions, newly created unknown virtual egress with DROP counter, HTTP/SOCKS TCP denial, known Unix brokers and real D-Bus activation. Hardware/NM classification alone is a fixture; packet/kernel/UFW operations are real.
- **46 actual booted-systemd-container cases PASS**: previous install/current upgrade/reinstall/rollback/purge; production inactive Polkit denial, explicit VM-only authorized branch and other-UID refusal; dropped UID/capabilities; kernel stop fallback with broken Python helper; ExecStopPost after SIGKILL with Restart disabled and a nonempty set; real UFW/NM/daemon restarts, inactive UFW; GUI singleton/root refusal, XDG entry, private diagnostics/root backup and foreign rules preserved. No native active-session admin-agent proof is inferred from fixture authorization.

## Actual native source GUI

**5 Wayland +5 xcb-on-XWayland PASS** in the existing Ubuntu26/Plasma session as normal user with private settings/runtime. Actual KDE StatusNotifierWatcher shows the probe's icon ownership, non-null icon, close-to-tray and four pages. [Exact sanitized report and GUI source hash](docs/gui-evidence-0.1.2.json). This is not a fresh login, separate X11 session, screenshot/human visual review or actual MAX acceptance. No root networking or existing MAX changed.

## Final extensions verified

**PASS:** actual newly born kernel TUN with outside positive frame control, isolated forced route, increasing DROP counter and zero isolated frame; installed fresh schema-2 runtime after purge, production DNS/NSS binds read by dropped-UID dd processes, refusal of teardown while a child remains, installed daemon recovery from an owned interrupted journal and modern purge. The installed recovery test explicitly injects pre-ready metadata into real owned resources; the separate46 worker cases use actual SIGKILL. **PASS:** real authorized preparation of a native system entry hidden by an old user override, blocked offline handover, idempotent registration rollback, preservation of the old launcher and foreign firewall. These are private fixtures, not actual MAX.

Local final exact-artifact build passed61 tests/no skips;47 Python/source checks pass. Extra options and malformed DEB controls are refused. Native GUI evidence remains5+5 actual cases. New diagnostic service properties use explicit --auto-start=no, never starting inactive services; raw resolver/NSS content is omitted from sanitized export.

## Failures found and corrected

| Finding | Actual result and correction |
|---|---|
| Alias on veth create not retained | Runs 46151874705/46152066967 rejected ownership safely. Use random staged name, explicit alias, rename. Real rollback/crash cases pass afterwards. |
| Synthetic link return lacked main routes | Run 46153556630 failed Ethernet/Wi-Fi return; actual kernel removed routes. Fixture now supplies NM/DHCP-style route restoration. Manager still refuses missing gateway. |
| Guest root mode0700 / mount safety preflight | Clean rootfs booted but non-root services failed; use0755 guest root inside private0700 host parent, mountinfo bind detection and post-boot timer. No host config touched. |
| Missing clean GUI shared libs | Run 46154446542 passed23 installed cases, then GUI failed. Canonical Qt library dependencies/preload, real DEB dependency checks and GUI logs; c77d877 full34 PASS. |
| Teardown restored launcher before live-process check | Review found ordering regression. Validate and close first; only then restore launchers/delete. Unit negative/order tests pass. |
| Corrupt installer DEB control returned success | Reproduced FAIL: process substitution hid dpkg-deb error, empty dependency loop returned0. Explicit metadata-status/nonempty validation; regression PASS. Extra options also refused. |
| Foreign reserved-name firewall on unconfigured stop | Review found unconditional set flush. Require table nonce or legacy identity/fingerprint; exact owned-link fallback, actual kernel preservation negative PASS. |
| Native SNI probe API / PID namespace | Harness initially used missing dbus helper and compared host bus PID to sandbox PID. Use explicit core method and same-bus credentials; final actual native cases PASS. |

## Demonstrated security boundary

A custom filesystem Unix relay **does forward a real private-WAN response outside the app namespace**. Absolute same-UID malicious-app confinement is therefore **not achieved**. A test asserting this expected documented limit passes as a boundary observation, not as proof of protection. Known broker masks and localhost/host HTTP/SOCKS denial passed with positive controls. See SECURITY.md. Router/upstream VPN remains outside host-interface guarantees.

## Remaining target acceptance

| Scenario | Status |
|---|---|
| Real MAX main/children/TCP/UDP/DNS/IPv6/menu/URL/single-instance/update | BLOCKED |
| Actual Wi-Fi/Ethernet metrics/failover/DHCP and real VPN client on/off/reconnect | BLOCKED |
| Actual target UFW/Docker/LXC/NM coexistence and timing/capture matrix | BLOCKED |
| Reboot/suspend, fresh XDG login, independent X11 login, active-session admin agent | NOT RUN |
| Ubuntu24/26 complete desktop/hardware matrix and successful actual MAX migration | NOT RUN |
| Rootless local QEMU/KVM execution | BLOCKED: tools/device absent, no privilege workaround; hosted VM/container used |

Reproduce with scripts/check.py, scripts/build.py, ordinary unittest, installer --check/--dry-run and SHA256SUMS. Root kernel lab is **disposable VM only**: `sudo ./scripts/vm-kernel-test.sh --disposable-vm`. Installed lifecycle CI boots its own rootfs with private network and no owner configuration mounts. Actual native GUI probe is opt-in; docs/TESTING.md. Safe real-Ubuntu commands/rollback: docs/ACCEPTANCE_UBUNTU.md. Migration never changes old networking: docs/MIGRATION_MAX.md.

Historical immutable prerelease evidence: docs/ci-evidence-0.1.1.json / docs/release-evidence-0.1.1.json and docs/ci-evidence.json / docs/release-evidence.json. No current stable or actual MAX-isolation claim is made.

Final review PASS: bounded FIFO descriptor refusal; private aggregate/split-default route tests and actual no-main-route-change refusal; engine and fixed stop-hook preserve a foreign reserved-name firewall. Actual local multiarch --check initially reported false missing libraries (concatenated installed statuses); corrected architecture/newline-aware query returns0 and five fixture variants reject i386-only/config-files. All 61 exact-artifact tests pass without skips. Stale artifact/source mismatches correctly failed before rebuilding; they are not acceptance failures after rebuild.

Publication PASS: immutable tagv0.1.2 targets9e9f849 after all three exact-source CI jobs succeeded. Release uses the same CI artifacts consumed by installed-lifecycle. All three uploaded sizes/digests verified; prior0.1.0/0.1.1 assets unchanged. docs/release-evidence-0.1.2.json records the publication. Main may add documentation-only evidence afterwards; it does not rewrite release assets. The exact downloaded CI artifacts also pass61 local tests/no skips; installer --check/--dry-run and checksums pass.

0.2.2 candidate 674d13a passed 78 local post-build tests and the installed Qt stress on Ubuntu 26.04 in 1801.9 seconds (1000 refreshes, 100 close/reopen cycles). The subsequent teardown assertion failed because the 300-second sleep fixture expired during the stress. The fixture now lives until explicit teardown. The initial vendor observation timed out downloading the pinned package before executing MAX. [Installed job](https://github.com/Kerim09/vpn-app-isolation/actions/runs/46602720663/job/142488558897)

Final 0.2.2 PASS on 5c83b8f. All eight [release CI jobs](https://github.com/Kerim09/vpn-app-isolation/actions/runs/46635515584) passed, including the installed 1800-second minimum Qt regression and teardown, four upgrade/rollback baselines and the graphical/media VM. The exact CI DEB passed 78 local tests and five native KDE assertions on each of Wayland and XWayland. All three [published assets](docs/release-evidence-0.2.2.json) matched the downloaded CI files. The [real MAX VM observation](https://github.com/Kerim09/vpn-app-isolation/actions/runs/46635515414) returned BLOCKED at dynamic loading. No vendor window, test-account session or call was verified.

На Ubuntu 26.04 с Python 3.14.4 прошли 84 локальных теста с собранным DEB, 5 проверок нативного KDE Wayland и 5 KDE XWayland на исходном GUI. Графический запрос отдельно проверен без звукового устройства на отказ, подтверждение и отзыв для RU и EN. Восемь хешей компонентов установленного MAX 26.42.0 совпали с аудитом. Native tray evidence is source-only; physical audio/video, account acceptance and the installed-package soak require separate results.
