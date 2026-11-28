# Test report — 0.1.1 candidate

## Current continuation milestone

- **PASS:** 41 local tests after building the current-version DEB/.run. New negative cases cover final route probe failure, incomplete marker, wrong boot, replaced namespace/veth, failed offline identity observation, privileged child inode pin, D-Bus refusal/revocation and current-version artifact metadata/source bytes.
- **FAIL reproduced before fix:** five of the first six new diagnostic tests returned ACTIVE on failed route query or unverified ownership. The corrected tests pass; this is fault injection, not evidence of a host packet leak.
- **PASS:** Python/shell/XML/desktop checks (36 Python files), offscreen GUI 0.1.1, installer --check/--dry-run, DEB build and unprivileged Python wheel metadata build 0.1.1.
- **PASS:** expanded hosted-kernel job in run 46122953589 (69a05b9), including actual namespace rebinding and child refusal.
- **FAIL (corrected):** same run stopped before package build because Python 3.12 rejected too many statically nested context managers in the expanded mocked API test. Python 3.14 local tests passed. Replaced the test patch nest with ExitStack; follow-up run 46123399679 at 19b0d43 has both jobs PASS (37 post-build tests and 22 private-kernel cases). This is a test compatibility failure, not a passing package job.
- **BLOCKED/NOT RUN:** working-host root/network/MAX/physical/Plasma and live package lifecycle acceptance. No working network or existing MAX isolation modified.

The earlier 0.1.0 evidence below is historical and does not certify this new patch. Current artifact tests intentionally ignore old 0.1.0 binaries.

# Historical 0.1.0 evidence

**24 local tests and 19 hosted synthetic kernel/UFW/helper cases PASS. Mandatory real desktop/hardware/MAX acceptance has not passed.** Statuses: PASS / FAIL / BLOCKED / NOT RUN. Implemented code/configuration is not proof of isolation.

## Real local checks

| Check | Status | Evidence / limits |
|---|---|---|
| Read-only host audit | PASS | Ubuntu 26.04, Plasma 6.6.7, NM 1.54.3; links/routes/rules/netns/resolved/process/package listing. Private reports .local/audit, 0600, ignored |
| Host preservation | PASS | No working network, MAX launcher/isolation, existing namespace, Amnezia, Docker, Click&Paste or Keenetic changes |
| 24 tests | PASS | `PYTHONPATH=src python3 -m unittest discover -s tests -v`; validation, revoke/order, fields/restore/menu guard, restart selection, export, nft JSON normalization, DEB permissions, in-process API simulation |
| Source/security checks | PASS | 30 Python files, shell syntax, XML, desktop validation, staged/tracked credential scan; no shell=True |
| GUI source/offscreen | PASS | Real four-page Qt startup, MAX discovery, missing service shown ERROR |
| GUI staged bundle | PASS | Imported Qt directly from staged DEB vendor directory and rendered all four pages on Ubuntu 26.04; no actual install |
| DEB/.run/integrity | PASS | Named installer built, embedded payload verification, root:root payload without group/world writes or setuid/setgid, SHA256SUMS, --help/--check/--dry-run |
| Local nft check/privileged audit | BLOCKED | Sandbox netlink/root denied; read-only user-run audit and opt-in VM script supplied; no bypass attempted |
| Native Plasma tray/singleton/login | NOT RUN | Offscreen is not KDE integration evidence |
| Actual dpkg install/update/rollback/removal | NOT RUN | Generated scripts reviewed/tested in read-only modes only |

## Real hosted synthetic integration

[Actions run 46121184071](https://github.com/Kerim09/vpn-app-isolation/actions/runs/46121184071), implementation commit **e85fb18f8b068119c92722955a75924471c6a2d7**, independent Ubuntu 24.04 ephemeral VM: both jobs PASS. Exact sanitized cases and provenance: [ci-evidence.json](docs/ci-evidence.json).

19 PASS cases exercise actual namespaces/netfilter/packets: empty guard, direct TCP/UDP with host VPN default, forbidden interface, revocation TCP/UDP, unreachable default and terminal-rule fallback; real UFW denies without grant, grants/deletes/idempotence, guard retained across reload, direct traffic after reload, forbidden VPN under reload/disable; runtime route/guard JSON; actual UID/GID/groups, all capability sets zero, NoNewPrivs and private synthetic Unix-broker mask.

The topology uses synthetic veth and documentation-address local servers. UFW config/defaults are copied and bind-mounted privately; original host UFW files are not written. The runtime inspector probe explicitly stubs only UFW status; separate subsequent packet/lifecycle cases run actual UFW. UDP/53 echo proves transport, not real resolver correctness. There is no real VPN client, physical hardware, MAX or Plasma in this lab.

Unit engine subprocesses, sysfs fixtures and in-process bus/Polkit are mocked. These prove Python validation/planning/API wiring, not real authorization/network success. Restart selection is unit-tested; actual MAX restart and detached-helper behavior are NOT RUN.

## Failures found and corrected (retained evidence)

| Run / checkpoint | Actual result | Correction and later evidence |
|---|---|---|
| 46120017486 | FAIL before packet probes: inherited sysfs did not expose newly created netns interface | Lab uses netlink ifindex; later packet tests PASS |
| 46120187721 | 8 PASS / 1 FAIL: no-uplink test retained a valid direct /24 | Remove connected prefix to match real flush-to-unreachable behavior; later PASS |
| 46120757483 | Network probes PASS, inspector FAIL on iface_index JSON names | Strict name-to-kernel-index normalization + regression test; later inspector PASS |
| 46121017228 | UFW deny/grant/idempotence PASS; deletion command FAIL | Fixed `ufw route delete allow` ordering, refuse initial foreign grants; all final 19 PASS |

No failed result was labelled successful. Earlier successful kernel run 46120474718 (d112861) had ten cases; final run supersedes it with expanded checks.

## Mandatory actual-system acceptance

| Scenario group | Status |
|---|---|
| Physical Wi-Fi only / Ethernet only / both / priority failover | BLOCKED |
| Real VPN on/off/reconnect/new interface; host routing preserved | BLOCKED |
| DHCP/IP/gateway/Wi-Fi change; direct loss; transition captures | BLOCKED |
| Real IPv4/IPv6/DNS/NSS/TCP/UDP and continuous established flows | BLOCKED |
| Actual system/local proxies, portals and custom Unix brokers | BLOCKED |
| Working host UFW/VPN/Docker coexistence, reload/disable timing | BLOCKED |
| NetworkManager restart, daemon SIGTERM/SIGKILL, GUI crash | BLOCKED |
| Reboot/suspend/resume, native Wayland/X11/tray/autostart | NOT RUN |
| MAX main/children/socket tuples/menu/URL/single-instance/update/restart | BLOCKED |
| Reinstall/update/rollback/full removal/foreign resource preservation | NOT RUN |
| Live Polkit denied/inactive/other UID, actual native app sandbox | BLOCKED |
| Ubuntu 24.04 full desktop/hardware compatibility | NOT RUN; hosted Python/Qt offscreen/packet tests PASS only |

Safe VM procedures and expected evidence are in docs/TESTING.md. No stable-product or actual MAX isolation claim is made.

## Published artifact verification

Release source/tag **cd29d1a**, [Actions run 46121411992](https://github.com/Kerim09/vpn-app-isolation/actions/runs/46121411992): both jobs PASS (same 24 unit/package and 19 synthetic cases). Published [v0.1.0 prerelease](https://github.com/Kerim09/vpn-app-isolation/releases/tag/v0.1.0), draft=false/prerelease=true. All three assets' uploaded sizes and GitHub SHA256 digests match local files. Exact public asset hashes and URLs are in docs/release-evidence.json. Local dist is intentionally ignored. Actual host installation was not performed.

## Established-flow / IPv6 lab extension (pending execution)

Added scripts/transition_lab.py under the existing private UFW/mount/net/PID lab. New real tests will cover IPv6 TCP/UDP with exact nft drop-counter increments, preexisting TCP/UDP streams under empty guard/UFW reload/forced virtual egress/UFW disable, recovery through permitted egress and an in-memory AF_PACKET capture on the synthetic VPN. An outside-namespace positive control must both exchange data and appear in that capture before a zero-isolated-payload result can pass. No packets or dumps from the working host are collected. Local status: syntax/source PASS, embedded server/client code compiled without execution; new privileged cases NOT RUN until CI. DNS resolution is still NOT RUN; UDP/53 transport is not resolver evidence.

## Verified transition milestone

[Run 46123706051](https://github.com/Kerim09/vpn-app-isolation/actions/runs/46123706051), commit **180c239**, both jobs PASS: 37 post-build tests, **41 actual synthetic kernel cases**. IPv6 positives/counter-backed drops, established TCP/UDP under guard close/reload/route-to-VPN/UFW disable, outside-namespace and capture positive controls, zero isolated payload observed on the synthetic VPN, and new allowed-uplink sessions all passed. Exact sanitized evidence is docs/ci-evidence-0.1.1.json. This does not certify hardware, real VPN clients or transition behavior of MAX.

Next DNS extension NOT RUN: controlled DNS responders in both private peers, actual getaddrinfo with per-child resolver/NSS binds and known broker masks after UID drop, negative/recovery cases and a positive unmasked desktop-UID broker control. The old generic broker test lacked an explicit readable/writable socket precondition; its private fixture now has 0777 mode so denial depends on masking, while the new resolver test independently demonstrates unmasked reachability first. Old capability results remain valid; earlier broker-mask evidence had this coverage limit.

## Verified resolver milestone

[Run 46124248188](https://github.com/Kerim09/vpn-app-isolation/actions/runs/46124248188), **6cec99f**: both jobs PASS, 37 post-build tests and **49 actual synthetic kernel cases**. Real libc getaddrinfo succeeds through the direct controlled resolver after child credential drop and broker masking, fails under closed guard/forced forbidden egress, produces no isolated query at the working VPN-side resolver, and recovers. An unmasked desktop-UID socket control and outside DNS through the unchanged host VPN default both pass. Exact sanitized evidence updated in docs/ci-evidence-0.1.1.json. Resolver mount setup is a trusted test fixture; full NetworkManager/daemon integration is not inferred.

Next full Engine startup/reuse/stop/UFW-off/incomplete-state tests NOT RUN. They run in a second nested private lab using actual Engine kernel commands and UFW, with only physical discovery injected (a synthetic veth cannot pass real hardware classification). DNS config files use an internal trusted temporary namespace_root constructor dependency; it is not a D-Bus/config parameter and production still uses /etc/netns. Effective resolver mounting is covered separately above. This closes a gap in earlier tests, which assembled the topology directly rather than invoking Engine.ensure/reconcile.

## Fresh startup failure found (corrected code, recheck pending)

Run 46124795657 / **062b679**: build/37 tests PASS; the existing 49 kernel cases PASS and fresh Engine.ensure PASS, but the first actual Engine.reconcile FAILed at `ip route flush table 42760` (exit 2): adding the policy rule had not created the FIB table. The old unit suite and manually assembled lab did not catch this first-use availability bug. The guard stayed closed; no permissive fallback occurred. Added idempotent unreachable-route materialization before flush and a missing-table regression. Corrected full lifecycle results pending.

After the missing-FIB fix, [run 46125028127](https://github.com/Kerim09/vpn-app-isolation/actions/runs/46125028127), **b889f24**, both jobs PASS: 38 post-build tests and **60 actual private-kernel cases**. All eleven fresh Engine lifecycle cases passed, including first packet, unchanged host default, namespace-only IPv6 disable, stop/reuse, UFW off/recovery, wrong ownership and incomplete-state refusal.

Final review also found that Diagnostics did not stop at failed ownership checks. It now refuses unverified namespace data, and fixed ss/IPv6 tools run through the same inode-pinned credential-drop entrypoint as launch. New unit checks and a real nested-lab diagnostic invocation were added; final recheck pending. The installer tar also normalizes UID/GID/account/mode metadata and tests an exact release-file manifest, preventing build-account metadata or unrelated files in the payload.

Code review found a second first-use availability issue: service umask 0077 made freshly written resolver/NSS sources mode 0600; per-netns bind mounts preserve that mode after UID drop. Reproduced with ordinary temporary files under umask 0077. The writer now explicitly uses 0644 for public resolver/NSS data while retaining its inode for live bind updates; state remains 0600/0700. Added unit regression and an actual nested-lab read test after drop under daemon-identical umask. The private fixture also creates public /run resolver-symlink parent directories explicitly; it never chmods the owner's /run. Final hosted results pending.
