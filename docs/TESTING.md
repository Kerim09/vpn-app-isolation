# Test plan and acceptance

Use PASS / FAIL / BLOCKED / NOT RUN. Never infer success from installed rules or an external-IP page. Preserve raw evidence locally with 0700 directory / 0600 files; public reports contain only sanitized verdicts.

## Unprivileged checks

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
python3 scripts/check.py
python3 scripts/build.py
./install.sh --dry-run
./dist/VPN-App-Isolation-0.2.2-Linux-x86_64-installer.run --dry-run
mkdir -p .local/runtime
chmod 700 .local/runtime
PYTHONPATH=src XDG_RUNTIME_DIR="$PWD/.local/runtime" QT_QPA_PLATFORM=offscreen \
  .venv/bin/python -m vpn_app_isolation.gui.main --smoke-test
```

Qt is optional for pure unit tests; install pinned requirements in a local venv with system site packages for GUI. The sandbox cannot write the real /run/user singleton socket; source smoke uses an owned workspace runtime directory instead. This does not change the real desktop autostart or launch MAX.

## Isolated kernel lab (root, disposable VM / hosted CI)

Review the source and use a separate test VM, never the working host:

```bash
sudo ./scripts/vm-kernel-test.sh --disposable-vm
```

The wrapper creates private mount/net/PID namespaces, then masks /run with tmpfs. The nested Engine lab also masks /var/lib with tmpfs and uses the fixed production state path there, so the real shell stop hook reads only its private journal. No host routes, firewall or /etc files are written. The lab creates only synthetic veth uplinks, documentation-address TCP/UDP servers, direct table and nft guard. It checks default-deny, direct TCP and UDP/53, forbidden egress, allow-set revocation, unreachable default and terminal-policy fallback. All resources disappear with the lab's private namespaces. Its JSON verdicts explicitly say physical hardware/UFW/MAX NOT RUN. UDP/53 echo tests transport only, not the DNS resolver. This is real kernel integration on synthetic interfaces, not simulated packet success and not the complete system matrix.

If namespace creation or nft netlink access is denied, report BLOCKED. Do not remove sandbox restrictions to make it run. The GitHub hosted job, if available, uses an independent ephemeral runner; it never accesses the owner's desktop network.

## Mandatory real Ubuntu matrix

Use fresh snapshots of Ubuntu 26.04 and 24.04 amd64 with Plasma Wayland and X11, NetworkManager/UFW, a physical or separately controlled bridged Ethernet/Wi-Fi test connection and each relevant VPN. Keep another management channel. Record host/versions locally, snapshots, exact trigger time, pre/post route/rule/guard state and continuous traffic counters. A virtual-only CI runner cannot certify physical failover.

| Case | Expected evidence / acceptance |
|---|---|
| Wi-Fi only / Ethernet only / both | Verified physical class; chosen metric/preference; TCP+UDP flow on only selected uplink |
| VPN on / off / reconnect | Host control app follows normal routing; isolated streams never captured on VPN |
| New unknown VPN | Candidate rejected positively; zero isolated payload on new interface |
| DHCP/IP/gateway/Wi-Fi change | Guard revoke before reconfiguration; new correct direct route or BLOCKED |
| Ethernet connect/disconnect | Configured priority selects valid uplink; no main fallback |
| No physical link | New and existing TCP/UDP cease; unreachable policy; zero VPN packets |
| IPv4 / IPv6 | IPv4 direct; isolated IPv6 blocked even with host IPv6 VPN default; other apps unchanged |
| DNS | Real getaddrinfo inside app uses configured public IPv4 resolver over physical route only; host resolved/nscd paths unavailable |
| TCP / UDP / long-lived streams | Capture/sockets/counters agree; transitions include established flows and UDP sessions |
| Proxy environment / host proxy / LAN proxy | Proxy environment absent, host/LAN TCP blocked, known Unix brokers masked; custom IPC limitations recorded |
| UFW reload / restart / disable | Scoped nft guard remains, no established accept bypass, no VPN leak window |
| NetworkManager restart | Guard blocks/reconciles; foreign services/config unchanged |
| Daemon SIGTERM / SIGKILL | ExecStopPost and retained guard block egress; apps cannot fallback |
| GUI crash / exit | Service and guard continue; GUI exit never tears down protection |
| Reboot / suspend/resume | Desktop GUI tray autostarts once without network wait; safe runtime reconstruction/reconciliation |
| MAX system/user menu | User override active, DBusActivatable false, original parameters preserved; actual process namespace verified |
| MAX children / existing instance | Every identifiable child stays in group netns; old outside instance refuses managed launch |
| MAX update | Same desktop/executable path still intercepted; changed path/ID detected and re-enrolled |
| Manager reinstall / update / rollback | Settings/backups retained; guard blocks on failure; no duplicate UFW permissions |
| Manager full uninstall | Close apps first; original launchers restored exactly, only owned resources removed, foreign rules/services unchanged |
| Polkit denied/inactive/other UID | No mutation or launch; no arbitrary root command/path possible |
| Electron/Chromium sandbox | UID/groups/capabilities verified; native sandbox intact, no disabling flags |

Read-only inspection examples, from the prepared VM only:

```bash
sudo ip netns list
sudo ip -4 rule show
sudo ip -4 route show table 42760
sudo nft -a list table inet vai_guard
sudo ufw status verbose
sudo ip netns exec vai-direct ip -4 route
sudo ip netns exec vai-direct ip -6 route
sudo ip netns pids vai-direct
sudo ip netns exec vai-direct ss -tupn
sudo journalctl -u vpn-app-isolation.service --no-pager
```

For each MAX PID compare `stat -Lc %i /proc/<pid>/ns/net` with `/run/netns/vai-direct`; recursively enumerate PPIDs and helper executables. In `/proc/<pid>/status`, expect UID/GID of enrolled user, empty supplementary groups, CapInh/CapPrm/CapEff/CapBnd/CapAmb zero and NoNewPrivs 1. Check `/proc/<pid>/mountinfo` for known broker masks, nsswitch/resolv mounts. Audit app-specific proxies and single-instance sockets locally.

Capture both physical and VPN interfaces before triggering transitions. Generate uniquely identifiable test payload from an isolated test process and verify **zero matching payload** on every VPN interface, not zero overall VPN traffic (other apps still use VPN). MAX may use encryption: correlate its actual tuples from the namespace, connection tracking and scoped guard counters with captures; lack of one external IP observation is insufficient. Include established traffic and sub-second transition windows. Do not publish captures, real addresses, routing dumps or user journals.

Host-mutating commands such as UFW reload/disable, NM restart, VPN manipulation and reboot are intentionally not automated on the user's working machine. Run them under the VM snapshot plan and record results separately. A failed case blocks stable release. A prerelease may be published with explicit evidence and limitations.

The lab additionally exercises the fixed child launcher against a synthetic Unix broker in its private /run and checks real UID/GID/groups, all capability sets and NoNewPrivs after setpriv. This narrow root-helper test does not validate real session portals, all host brokers or native Chromium sandbox behavior.

The extended synthetic lab copies and bind-mounts `/etc/ufw` and `/etc/default/ufw` privately before invoking real UFW. It tests deny-without-grant, idempotent route grant/add/delete, reload retaining the independent guard, and forbidden VPN egress under reload/disable. Original host UFW files are not written. This is actual UFW behavior in a synthetic topology, not acceptance of the user's UFW/VPN/Docker rules or established-flow timing. UFW must be installed in the disposable VM.

0.1.1 adds strict runtime ownership checks and an explicit child namespace pin. The lab performs a real private bind rebind of the named namespace, verifies that the child refuses execution under the stale verified inode, then restores the original binding. It also injects a failed final route observation and requires ERROR. These are synthetic regression checks, not hardware or MAX acceptance.

The transition extension runs only while the lab's private UFW bind mounts are active. It deliberately enables IPv6 in the synthetic app namespace and adds static IPv6 neighbors, so tests can observe the FORWARD IPv6 drop independently of the production IPv6-disable setting and the host INPUT deny. Positive endpoint controls precede negative tests; each IPv6 negative requires the exact drop counter to increase. TCP/UDP sockets persist across revocation/reload/forced-route/disable. AF_PACKET watches only lab-tun in the private namespace; a control payload must first be observed. Raw frames remain in memory and are never exported; only test verdicts are printed. Cleanup restores the caller's private UFW/guard/route state and destroys all new clients/servers. Do not run this on the working host.

The resolver extension supplies actual controlled DNS responses for unique `.invalid` names in both peers and runs libc getaddrinfo as a regular UID through the real child launcher. Resolver/NSS files are bind-mounted only in that child's private mount namespace; the owner's /etc is not written. Public resolver address 9.9.9.9 is assigned only to private peer loopbacks, so no public DNS service is contacted. The host-side control uses its existing synthetic VPN default and proves that peer's resolver works. Tests then require direct-peer observation, closed-guard/forbidden-egress DNS failure, no VPN-side isolated query and recovery. A deliberately 0777 synthetic Unix resolver socket is first reached without a mask as the desktop UID; the launcher must mask it before getaddrinfo. This validates the effective resolver environment, not the entire daemon/NetworkManager DNS lifecycle.

The fresh Engine sub-lab starts in an additional private mount/net/PID namespace with its own /run and private UFW copies. It calls actual Engine.ensure/reconcile/block/reuse against a synthetic gateway and checks real packets, unchanged host defaults, isolated-only IPv6 disable, service-style stop/restart, UFW off/recovery and incomplete/changed state refusal. Only hardware discovery is injected. An internal constructor-only namespace_root points DNS file writes at a private temporary tree so /etc/netns on the host is never written; it is not exposed to GUI or D-Bus. Resolver bindings are tested by the separate libc fixture. Namespace exit is the rollback for all resources. Full installed systemd/Polkit/NetworkManager behavior still needs target-VM acceptance.

The fresh Engine lab uses service umask 0077 and verifies that its DNS/NSS sources are readable after actual UID drop through private binds; it also invokes the two fixed namespace diagnostic tools through the pinned credential-drop entrypoint. Neither test exposes a caller-selected root command or changes the owner’s /etc or /run.

## 0.1.2 recovery, virtual transitions and installed lifecycle

The nested Engine lab enumerates mutation boundaries and actually SIGKILLs a forked worker at each one during ensure/reconcile/remove. The parent runs the fixed stop hook, checks closure, retries, sends real direct packets and removes twice. Corrupt guard/journal, foreign alias/namespace rebind and foreign policy-rule cases refuse unsafe deletion. This is fault scheduling around real kernel operations, not simulated successful command results.

Two synthetic uplinks use actual netlink address/default-route observations and packets. Only hardware membership and nmcli device classification are supplied by the fixture. Link return explicitly restores the main route as NM/DHCP would; the manager never guesses a missing gateway. Unknown VPN is created after protection is configured; forced egress must increment an actual guard DROP counter while an outside control reaches the endpoint.

Proxy tests perform actual HTTP CONNECT/SOCKS5 handshakes outside, then require TCP-connect failure from the dropped UID. Known filesystem brokers have reachable positive controls and masked negatives. A real private D-Bus daemon activates a service outside the app namespace; masking must block that activation. A custom Unix network relay deliberately remains reachable and forwards a real private-WAN response: this documents a model limitation, not successful arbitrary-malware containment.

The installed-lifecycle CI job builds a clean Ubuntu 24.04 rootfs using signed Ubuntu apt metadata and boots systemd-nspawn inside the separate ephemeral VM with private network/own /etc,/run,/var/lib. It installs a hash-verified 0.1.1 installer and the current artifact, invokes actual system bus/Polkit/NM/UFW/systemd/package lifecycle and GUI singleton. Authorized bus paths use a temporary explicit VM-only Polkit rule; inactive denial uses the production policy. Native Plasma session authorization, tray protocol/display and actual MAX are not inferred. These results must be recorded separately after execution. No privileged test may be run on the working desktop.

Local virtualization read-only audit: qemu/virsh absent, /dev/kvm absent, capabilities zero and sandbox restrictions active; no host installation or privilege bypass was attempted. The hosted VM and nested systemd-container alternative are used instead.

## Opt-in native source GUI/tray probe

Run as the desktop user with a real session bus/compositor. No root, enrollment or isolated-app launch occurs. It opens/closes only its own window briefly and writes private test settings. Example from the source checkout (not root):

```bash
mkdir -p .local/native-runtime
chmod 700 .local/native-runtime
QT_QPA_PLATFORM=wayland WAYLAND_DISPLAY=/run/user/$(id -u)/wayland-0 \
  DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus \
  XDG_RUNTIME_DIR="$PWD/.local/native-runtime" PYTHONPATH=src \
  .venv/bin/python scripts/gui-session-test.py --native-session --state .local/gui-native-wayland
# In an existing X11/XWayland session, preserve its DISPLAY/XAUTHORITY:
QT_QPA_PLATFORM=xcb DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus \
  XDG_RUNTIME_DIR="$PWD/.local/native-runtime" PYTHONPATH=src \
  .venv/bin/python scripts/gui-session-test.py --native-session --state .local/gui-native-xcb
```

Use the actual Wayland socket name if different. Expected five PASS verdicts per backend. The SNI ownership test compares process credentials as seen by the same bus, not PID numbers from different sandbox namespaces. Existing native source runs are in docs/gui-evidence-0.1.2.json. A source fallback-icon warning when the package icon is absent is not a null-icon result if the KDE theme supplies it. No screenshot/human layout, new login/autostart or installed MAX acceptance is inferred.

The final TUN extension creates a real kernel TUN using a temporary0600 character node in the lab’s private /run, never the owner’s /dev. An outside UDP frame must reach its file descriptor; the isolated forced route must increment the actual DROP counter and deliver no frame. Frames stay in memory; closing the nonpersistent fd destroys interface/routes. This follows the [kernel TUN interface](https://docs.kernel.org/networking/tuntap.html). It is not a real VPN client/server acceptance test.

## 0.2 offline and application acceptance

Run the ordinary test suite against the rebuilt DEB. For the separate strict MAX session use the scenario matrix in [the acceptance contract](V0.2_REQUIREMENTS.md), an artificial account and dummy media/files. Record the exact package hashes, kernel, desktop backend and independent broker observations. Test revocation during a live stream before claiming support.

## 0.2.1 stability

Run `scripts/gui-stress-test.py` against the bundled Qt on both distro versions. See [GUI stability](GUI_STABILITY.md) for the long profile, native tray, and recorded outcome. Installed lifecycle adds clean resolute userspace on an Ubuntu 26.04 runner. Upgrade and rollback using the original 0.2.0 installer run on Ubuntu 24.04 because the old package requires the retired policykit-1 transitional package. Actual native KDE autostart on fresh login and the physical VPN/container matrix remain separate work.

## 0.2.2 offline graphical acceptance

In a disposable Ubuntu 26.04 VM install weston, bubblewrap, libseccomp2, python3-dbus, python3-gi, dbus-daemon, alsa-utils, pulseaudio and pulseaudio-utils. As an ordinary user run the following with synthetic storage:

```bash
python3 scripts/wayland-session-test.py
python3 scripts/desktop-services-test.py
python3 scripts/microphone-session-test.py
```

The audio scripts start private servers. The microphone fixture supplies a sine source and opens a private terminal to exercise denial, consent, live revocation and expiry. Проверяйте реальные устройства, прекращение захвата и звонки отдельно. CI installs the exact artifact into a clean booted guest, then runs the stress harness against /usr/lib/vpn-app-isolation and its vendor directory for at least 1800 measured seconds. The MAX vendor workflow is an opt-in observation, and its step summary records the application verdict separately from job completion.

## 0.2.3

Unit tests include a live synthetic main/child/thread pattern. On the disposable CI guest run `python3 scripts/xwayland-session-test.py` to exercise two private X servers and cookie denial. The opt-in MAX observation workflow uses the pinned vendor package as a desktop user. A successful CI job that returns BLOCKED for vendor startup is not a successful MAX window or renderer test.
