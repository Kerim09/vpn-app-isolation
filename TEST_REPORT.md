# Test report — 0.1.1 experimental patch

Statuses: **PASS / FAIL / BLOCKED / NOT RUN**. Implemented code and injected tests do not establish actual MAX isolation.

## Current evidence

- **PASS, local:** 41 post-build unit/package tests; Python/shell/XML/desktop and tracked credential checks (36 Python files); Qt offscreen startup; current .run --help/--check/--dry-run; DEB/.run build and SHA256SUMS verification. Python wheel version 0.1.1 was also built unprivileged earlier in this continuation. No working-host network/launcher changes.
- **PASS, actual private kernel:** 62 cases in Ubuntu 24.04 ephemeral VM, release-source commit 5246abdc102d457deaf26cda8936ef7e2361cf1c, [Actions 46126537671](https://github.com/Kerim09/vpn-app-isolation/actions/runs/46126537671). Both jobs PASS, including 41 post-build tests, exact package build and offscreen GUI.
- Private kernel cases cover no main-table fallback, UFW permissions/idempotence/removal/reload/disable, direct TCP/UDP with host VPN default, established streams under revoke/reload/forced virtual route, exact IPv6 drop counters, controlled AF_PACKET positive/zero-isolated-payload observations, real libc DNS queries/failure/recovery with controlled peers, unmasked/masked broker controls and credential/capability drop.
- Ownership cases perform a real namespace bind rebind, reject stale child inode and restore the binding. The final-route fault is injected and must yield ERROR.
- Fresh nested Engine lab invokes actual ensure/reconcile/block/reuse with real UFW/kernel operations and packets. It checks first startup, unchanged host default, isolated-only IPv6 disable, UFW off/recovery, changed/incomplete ownership refusal, DNS/NSS readability after UID drop under daemon umask 0077, and pinned unprivileged diagnostics. **Only physical discovery is injected** because synthetic veth is not real hardware. DNS/NSS mount setup is a trusted per-child fixture, not full installed NM integration.

Exact sanitized case names, commit and job results: [ci-evidence-0.1.1.json](docs/ci-evidence-0.1.1.json). Raw runner logs remain ignored under .local; no owner routes, captures or journals are published. The evidence does not certify actual hardware, real VPN clients, live D-Bus authorization or MAX.

## Published 0.1.1 assets

**PASS:** [v0.1.1](https://github.com/Kerim09/vpn-app-isolation/releases/tag/v0.1.1) is published with draft=false/prerelease=true. All three uploaded sizes and SHA256 digests match the final local .run/DEB/SHA256SUMS. Exact tag source, successful CI and public asset hashes/URLs: [release-evidence-0.1.1.json](docs/release-evidence-0.1.1.json). Final local post-build tests and installer dry-run PASS. No actual host installation was performed. Prior v0.1.0 asset size/digests were rechecked unchanged.

## Failures found and corrected

| Finding | Reproduction and final scope |
|---|---|
| False ACTIVE after final route probe failure / unverified runtime | Five new diagnostic regressions initially failed. Initialize every required check false, fail on observation errors and verify ready/boot/inode/veth/gateway. Unit fault injection plus real private ownership/rebind checks PASS. No working-host leak was measured. |
| Python 3.12 test nesting | Run 46122953589 built kernel tests successfully but unit harness failed to compile. ExitStack fixed portability; later build jobs PASS. |
| First-use missing FIB table | Run 46124795657 at 062b679 failed actual fresh reconcile (`ip route flush table 42760`, exit 2). Guard stayed closed. Materialize unreachable default before flush; subsequent first-start/reuse/packet tests PASS. |
| Namespace diagnostics after failed ownership | Review found unchecked root namespace reads. Refuse unverified identity, use fixed pinned UID-drop tools. Unit/API checks and real nested-lab tool invocation PASS. |
| DNS/NSS unreadable after drop | Ordinary temporary-file reproduction confirmed write_text under umask 0077 creates 0600 files. Explicit descriptor mode 0644 preserves source inode. Unit and actual bound non-root reads PASS; private state permissions unchanged. |
| Build-account tar metadata | Archive normalization and exact six-file manifest tests PASS. Current package/source/version correspondence checked, old artifacts ignored. |

## Remaining mandatory acceptance

| Scenario on target Ubuntu/Plasma system | Status |
|---|---|
| Physical Wi-Fi only / Ethernet only / both / metrics and failover | BLOCKED |
| Real VPN on/off/reconnect/new interface, DHCP/gateway/Wi-Fi changes | BLOCKED |
| MAX main/children/TCP/UDP/DNS/IPv6/menu/URL/single-instance/update | BLOCKED |
| Real proxy/portal/custom IPC, native Electron sandbox, live Polkit denied/inactive/other UID | BLOCKED |
| Working-host UFW/VPN/Docker coexistence and continuous transition captures | BLOCKED |
| Installed systemd SIGTERM/SIGKILL, NM restart, GUI crash | NOT RUN |
| Reboot/suspend/resume, Wayland/X11, native Plasma tray/login/autostart | NOT RUN |
| Reinstall/update/rollback/full uninstall and foreign-resource preservation | NOT RUN |
| Ubuntu 24.04 and 26.04 complete desktop/hardware matrix | NOT RUN; hosted 24.04 and local 26.04 checks are partial evidence only |

Exact safe VM commands, expected outcomes and snapshot rollback are in [docs/TESTING.md](docs/TESTING.md). No privileged lab was run against the working network; existing MAX isolation is preserved. Stable release remains blocked. Interrupted same-boot creation still requires explicit ownership review/manual repair and remains closed.

## Reproduction without host network mutation

```bash
python3 scripts/check.py
python3 scripts/build.py
PYTHONPATH=src python3 -m unittest discover -s tests -v
(cd dist && sha256sum -c SHA256SUMS)
./install.sh --check
./install.sh --dry-run
```

For root/kernel checks, only after reviewing the script inside a disposable VM:

```bash
sudo ./scripts/vm-kernel-test.sh --disposable-vm
```

Private namespace exit is the lab rollback; the actual installed lifecycle requires VM snapshot rollback. A single observed external IP is not acceptance.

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

## Published 0.1.1 assets

**PASS:** [v0.1.1](https://github.com/Kerim09/vpn-app-isolation/releases/tag/v0.1.1) is published with draft=false/prerelease=true. All three uploaded sizes and SHA256 digests match the final local .run/DEB/SHA256SUMS. Exact tag source, successful CI and public asset hashes/URLs: [release-evidence-0.1.1.json](docs/release-evidence-0.1.1.json). Final local post-build tests and installer dry-run PASS. No actual host installation was performed. Prior v0.1.0 asset size/digests were rechecked unchanged.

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
