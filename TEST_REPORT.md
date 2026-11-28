# Test report — 0.1.0 experimental

Statuses are PASS / FAIL / BLOCKED / NOT RUN. Configuration/code existence is not proof of isolation. Mandatory system acceptance has not passed.

## Real local checks

| Check | Status | Evidence / limits |
|---|---|---|
| Read-only audit | PASS | Ubuntu 26.04, Plasma 6.6.7, NM 1.54.3; links/routes/rules/netns/resolved/process/package listing; raw reports ignored under .local/audit, 0600 |
| Existing environment preservation | PASS | No host networking, existing namespace, MAX overrides, AmneziaVPN or Click&Paste modifications performed |
| 23 unit/package tests | PASS | `PYTHONPATH=src python3 -m unittest discover -s tests -v`; validation, field codes, restore, export, failure revocation, command ordering, physical classification, DEB modes |
| Python/shell/XML/desktop checks | PASS | `python3 scripts/check.py`; tracked credential scan included; new files rescanned before publication |
| GUI offscreen startup | PASS | Four real Qt pages constructed; MAX discovery; unavailable service reported ERROR, not protected; screenshot retained privately |
| Installer/package build | PASS | dpkg-deb build, exact named .run, SHA256SUMS, archive payload verification; no root installation |
| DEB owner/mode/capabilities design | PASS | Every archive member root:root, no group/world write, no setuid/setgid bits; this does not certify live capabilities |
| Source/.run --help/--check/--dry-run | PASS | Read-only modes exercised; dependency checks correct for bundled Qt |
| nft syntax/netlink validation | BLOCKED | `nft --check` fails cache initialization: Operation not permitted; no parser/kernel validity claim |
| Privileged UFW/nft/iptables audit | BLOCKED | Root unavailable in sandbox; scripts/audit.py supports user-run read-only privileged collection |
| Live D-Bus/Polkit/child mounts | NOT RUN | Prepared system service only; no deployment on working host |
| Actual Plasma tray/singleton/login | NOT RUN | Offscreen is not native KDE integration proof |

## Unit simulation boundary

Engine subprocess behavior is mocked in unit tests. Failure injection verifies that the final attempted operation revokes egress, unreachable routes are installed before choosing an uplink, and allow-set commit is last. These are genuine tests of Python planning behavior, **not successful network packets**. Physical classification uses synthetic sysfs fixtures. Root command construction tests verify order and variable handling; kernel credential/mount behavior remains untested locally.

## Synthetic kernel lab

Local execution: BLOCKED (requires root/unshare/nft permissions); not attempted through a sandbox bypass. `scripts/vm-kernel-test.sh --disposable-vm` prepares a private net/mount/PID lab with synthetic direct/VPN veth and local TCP/UDP servers, no internet. Hosted Actions job may supply independent evidence; record its actual result separately. UFW, real DNS resolution, hardware, MAX and desktop acceptance remain NOT RUN even if this lab passes.

## Mandatory real system matrix

| Scenario group | Status |
|---|---|
| Physical Wi-Fi only, Ethernet only, both, priority failover | BLOCKED |
| VPN on/off/reconnect/new unknown VPN | BLOCKED |
| DHCP, IP/gateway/Wi-Fi changes, direct link loss | BLOCKED |
| IPv4, IPv6, real DNS, real TCP/UDP and continuous established flows | BLOCKED |
| System/local proxies and known/custom Unix networking brokers | BLOCKED |
| UFW reload/restart/disable, FORWARD established ordering | BLOCKED |
| NetworkManager restart; daemon SIGTERM/SIGKILL; GUI crash | BLOCKED |
| Reboot, suspend/resume, actual tray/autostart/Wayland/X11 | NOT RUN |
| MAX real main/children/socket tuples/menu/URL/single-instance/update | BLOCKED |
| Reinstall/update/rollback/full uninstall/foreign rules preservation | NOT RUN |
| Polkit denied/inactive/other UID; root capability and sandbox checks | BLOCKED |
| Packet capture of transition windows on physical+VPN interfaces | BLOCKED |
| Ubuntu 24.04 runtime compatibility | NOT RUN |

Expected evidence and safe VM instructions are in docs/TESTING.md. No stable product or actual MAX isolation claim is made.

Hosted CI checkpoint (run 46120017486): synthetic kernel lab FAIL before packet probes due to inherited sysfs view after netns creation; fix uses `ip -j link` for ifindex. This was a real harness failure, not a successful isolation test. nft check/create and isolated topology setup did complete before failure. Current suite has 20 PASS including guarded menu activation; enrollment no longer replaces existing launchers before a protected process is observed. Follow-up CI pending.

Follow-up hosted run 46120187721: build/package/offscreen job PASS; synthetic lab 8 PASS, 1 FAIL. Failure was an invalid no-uplink test setup: a more-specific direct /24 to the test server remained after deleting only the default, so the server legitimately remained reachable without main-table fallback. The corrected case removes that prefix, matching Engine.reconcile's flush-to-unreachable no-uplink behavior. The FAIL is retained here; corrected result pending. Added real in-process D-Bus decorator/API simulation (mocked bus/Polkit/network effects) and strict DNS JSON-type checks: latest 23 local tests PASS. Added synthetic root-child capability/broker mask test for the next hosted run.

## Verified hosted kernel evidence

[Actions run 46120474718](https://github.com/Kerim09/vpn-app-isolation/actions/runs/46120474718), commit **d112861**, Ubuntu 24.04 ephemeral runner: **both jobs PASS**. Test/build/package/offscreen job passed, as did all **10 synthetic kernel checks**: empty guard, direct TCP with host VPN default, direct UDP/53 transport, absent endpoint control, forbidden-interface drop, TCP and UDP revocation, unreachable-default no-uplink, terminal-rule empty-table no-fallback, and actual UID/GID/groups/all capability sets/NoNewPrivs plus private synthetic broker masking. The two earlier harness FAILs above remain recorded; these are corrected real packet/privilege results, not mocked success.

This upgrades only the synthetic-kernel portion from BLOCKED to PASS in hosted CI. It does **not** certify real UFW lifecycle, physical Wi-Fi/Ethernet classification/failover, actual DNS/NSS broker integration, real MAX or Plasma. Local sandbox root checks remain BLOCKED. Subsequent source adds user-only pidfd restart and authorized service-autostart GUI control; latest 23 local tests PASS, follow-up CI required before release.

Added a hosted lab assertion for the daemon's actual route/guard JSON inspector against the real synthetic kernel topology. Only the UFW status response is explicitly stubbed; this remains no evidence of real UFW integration. Result pending the next run. GUI app restart uses unprivileged pidfd/SIGTERM with identity validation; selection has a negative unit test, real application restart remains NOT RUN.

Hosted run 46120757483 exposed an actual diagnostics compatibility bug: all real network/capability probes passed, but nft's iface_index JSON rendering produced an interface name, while the inspector expected only numeric elements. The inspector conservatively returned ERROR (no permissive launch). Added strict name-to-kernel-ifindex normalization and a regression test, preserving exact index allowlist comparison. This FAIL is retained; corrected CI result pending. Latest local suite: 24 PASS.

Extended the hosted lab to invoke real UFW against private bind-mounted copies of its configuration. The new cases cover scoped grant idempotence/deletion and guard preservation under reload/disable; no host UFW configuration is modified. Results pending. This will narrow the UFW testing gap without claiming physical/real-VPN/established-flow acceptance.

Hosted real-UFW run 46121017228 found a real removal-command bug after deny/grant/idempotence probes PASS: UFW accepts `route delete allow ...`, while the helper emitted `delete route allow ...`. The failed command returned before deleting any rule, so uninstall would conservatively refuse. Fixed ordering, strengthened regression check, and made initial ownership checks refuse preexisting UFW rules referencing the reserved veth. Reload/disable cases did not run in this failed job; corrected CI pending.
