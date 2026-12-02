## 0.2.3 · process identity and activation

Process attribution combines executable, stable PID/start time, ancestry, private package paths, systemd unit and launch session. Namespace equality is separate evidence. Observation by package or cgroup alone grants no signal authority. D-Bus launch refuses the direct backend when the registry requests offline. A profile change requires observed components to exit. Offline menu activation with external file arguments remains blocked until a broker grants them. [Kernel cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html) · [Desktop Entry Exec](https://specifications.freedesktop.org/desktop-entry/latest/exec-variables.html)

# Architecture decisions

## ADR-001 — namespace per Unix user/policy group
0.1 uses one owned netns/veth for a single enrolled UID and shared direct-only policy. This prevents cross-user local sockets; isolated apps in that group share loopback. Per-app namespaces will require independent subnets/tables and extra lifecycle complexity; defer until the shared safety kernel is validated. The service refuses enrollment by another UID.

## ADR-002 — fail-closed independent of UFW lifecycle
UFW route rules own forwarding grants. A dedicated nft inet table only restricts packets involving our veth and performs scoped NAT. Its early drops survive UFW disable/reload, established accept rules and daemon exit. It never grants bypass of UFW: accept at an earlier base chain still passes later hooks. Guard starts with empty egress allow set; only verified physical ifindices may be added. IPv6 is dropped on this veth. A high-priority iif policy lookup plus terminal unreachable rule and unreachable default prevent main fallback. Host input from veth is always dropped.

## ADR-003 — trusted root boundary
System D-Bus daemon with Polkit unique-name authorization, no root GUI, no shell, no arbitrary root execution. Root launches fixed ip/setpriv helpers; application exec occurs after irreversible UID/GID/group/capability drop with sanitized env and closed descriptors. DNS mounted using ip-netns convention. Session D-Bus is withheld; filesystem IPC remains a declared limitation. No disable-sandbox flags.

## ADR-004 — prerelease until real evidence
Sandbox tests cannot prove Linux firewall/route behavior or MAX functionality. Publish source and experimental prerelease, with blocked system matrix and opt-in VM scripts. Do not replace existing MAX isolation automatically.

## ADR-005 — scoped UFW route permissions rather than before.rules edits
Use idempotent `ufw route allow in on vai-host out on <physical> from <owned subnet> comment vpn-app-isolation`. No global policy or before.rules edits. Guard drops forbidden traffic before UFW established handling. NAT is confined to our veth/source and selected physical ifindex. Enabling global IPv4 forwarding is an explicit administrator prerequisite; installer never toggles it behind the user's back. Reboot recovery uses a boot-ID marker and conflict checks; unidentifiable legacy partial setups refuse automatic adoption. Modern schema-2 journaled rollback/retry supersedes this initial behavior in ADR-016.

## ADR-006 — launch and management authorization differ
Manage/register/remove/configure require active-session administrator authorization. Launch/diagnostics have a separate Polkit action permitted to the active enrolled desktop user only, so ordinary menu launches do not fail when the administrative authorization cache expires. The daemon additionally binds all mutations and launches to the bus sender's UID.

## ADR-007 — pinned Qt bundle for Ubuntu 24.04
Ubuntu 24.04 repositories do not supply the required PySide6 modules. Binary artifacts vendor unmodified PySide6-Essentials/shiboken6 6.10.2 abi3 x86_64 wheels, verified against exact lock hashes. Only the unprivileged GUI wrapper imports vendor Qt. Root daemon remains on distro Python/dbus/gi. Upstream source-tag license texts and corresponding-source locations accompany the bundle; MIT applies to our source, not upstream Qt. No root pip or downloaded install scripts.

## ADR-008 — NSS and known Unix networking brokers
A network namespace alone does not stop glibc nss-resolve/nscd or filesystem D-Bus relays. Mount per-netns `hosts: files dns`, explicit resolvers, and mask known broker sockets in a private child mount namespace before credential drop. Leave compositor access for GUI operation and state the remaining same-UID IPC boundary. Any masking failure refuses launch.

## ADR-009 — restart belongs to the desktop user
GUI restart uses pidfds, checks UID/start time/netns against observed process records, signals only the selected application's observed tree with SIGTERM and waits at most three seconds. No root kill-PID API, forced kill, or unrelated namespace process termination. Detached/reparented helper completeness remains a documented limitation. Service boot activation uses a separate fixed boolean D-Bus operation with administrative authorization and never stops current protection.

## ADR-010 — complete observations and pinned runtime ownership (0.1.1)
Initialize every required health check to false and treat any observation failure as ERROR, including offline verification. ACTIVE requires the full check set, not all values accumulated so far. Reuse/health checks compare the ready record, boot ID, live namespace inode and live veth ifindex/type. The service passes the verified inode internally to the root child; after `ip netns exec`, the child compares `/proc/self/ns/net` before private mounts, credential drop or user execution. This closes the named-namespace rebind window without adding a caller-selectable namespace or root API. The root-administrator trust boundary remains unchanged.

## ADR-011 — one release version source
`src/vpn_app_isolation/VERSION` feeds runtime, setuptools metadata, DEB builder, self-extractor and installer selection. The payload includes that version. Tests select only artifacts for the current version and compare packaged source to the working source; old 0.1.0 artifacts cannot count as verification of 0.1.1. Existing published tags/assets are immutable.

## ADR-012 — test the Engine itself without touching host configuration
Earlier lab cases assembled the network using the same primitives but did not execute Engine.ensure/reconcile. A nested private lab now exercises that orchestration against real kernel/UFW operations. The Engine accepts a trusted constructor-only namespace_root for DNS file output in tests; production default remains /etc/netns and no GUI/D-Bus/config field can select a root path. Physical discovery alone is injected because synthetic veth cannot honestly be classified as hardware. This evidence is distinct from complete installed-service acceptance.

## ADR-013 — materialize the owned FIB before flushing it
Actual fresh-start integration found that `ip rule add ... lookup` does not create an IPv4 FIB table, and flushing an absent table exits 2. Reconciliation now replaces an unreachable default first, then flushes/reinstalls the deny route. Egress guard is already empty throughout; terminal rule 101 prevents main fallback during the flush. This preserves the architecture and fixes first-install availability without weakening fail-closed.

## ADR-014 — diagnostics share the pinned user entrypoint
Namespace diagnostics must not dump a rebound/foreign namespace with root privileges. The D-Bus method now refuses unverified ownership and revokes egress. Its two fixed namespace tools (ss and IPv6 route read) use the same expected-inode check and permanent UID/capability drop as app launch. There is no caller-selected command or namespace. Host table/DNS reads remain fixed-path and are permitted only after ownership verification.

## ADR-015 — public bind-source permissions differ from private state
The daemon intentionally uses umask 0077, but app-visible resolv.conf/nsswitch.conf bind sources must be readable after UID drop. Explicit fchmod(0644) is applied to these non-secret sources on their open descriptors. Writes retain the inode so existing app bind mounts receive DNS changes. Private registry/ownership/backups keep 0600/0700. The nested Engine test now uses umask 0077 and verifies actual non-root reads through private binds.

## ADR-016 — journaled partial-creation recovery (0.1.2)
Use schema-2 root-only write-ahead intent, random staging namespace, random owner comment in the atomic nft transaction and a veth created under an unpredictable staging name, tagged before publishing its permanent name. Record namespace inode before publishing its stable bind. On interrupted creation, validate the journal/boot, ownership tags, inodes, process absence, rules, routes and DNS tree; close egress/sever the owned veth, delete only owned resources, then start afresh. Removal retains its intent until cleanup finishes and is retryable. Lock network mutations and fsync journal parent directories. Legacy ready runtimes remain supported; legacy partial states with no ownership proof cannot be safely adopted. Concurrent foreign root resource changes are conflicts, not adoption permission. A structurally damaged guard or corrupt journal quarantines only a positively project-tagged veth (or exact legacy ready identity). Root is trusted; tags are not authentication against malicious root.

Actual kernel validation found that veth alias supplied in the create command was not retained; therefore the staging-name/tag/rename sequence replaces that assumption. Every intermediate object can be attributed using the persisted unpredictable staging identifier; the stable veth is never exposed without its verified alias.

## ADR-017 — teardown preflight before launcher restoration
Package maintenance first closes egress and validates all network ownership and absence of live namespace processes. Only after that succeeds may it restore user launchers, then perform retryable deletion. Failed uninstall preflight must not silently restore an ordinary MAX launcher while protected processes remain. This fixes an ordering regression introduced when maintenance delegated deletion to Engine. The lock also covers reconciliation; corrupt scalar journals quarantine tagged owned links. Polkit proxies follow authority name-owner changes so service restart does not pin authorization to a dead unique bus owner.

## ADR-018 — bounded format inspection and explicit private-route conflicts
Format inspection uses nonblocking/no-follow open and descriptor regular-file validation before a bounded header read, so home-path replacement with a FIFO cannot stall the privileged main loop. Before allocating10.203.254.0/30, an explicit remote10/8-or-narrower private aggregate is a conflict even if less specific than /30; otherwise the connected route would shadow existing remote destinations. Broad public split-default VPN routes remain distinct from an explicit private address allocation. Refuse before network mutation rather than guessing an unused remote address.

## ADR-019 — prove ownership before stop revocation
Reserved resource names are not ownership proof. Engine.block requires a current boot and matching schema-2 table nonce, or exact legacy runtime plus the stored guard fingerprint, before changing the nft set. A mismatched/damaged guard quarantines only an identified owned veth. The fixed shell stop hook independently checks the protected journal and table-level nonce before flushing; if the Python helper is broken, exact saved namespace inode/veth index can sever the owned link without touching an unproven firewall. Unconfigured stop/uninstall must preserve a foreign table even when named vai_guard. The private Engine lab masks /var/lib as well as /run so the fixed stop hook reads production-shaped private state.

## ADR-019 — separate offline launch and policy templates

Implement a desktop-user Bubblewrap backend for offline, headless native commands first. No additional privileged daemon method is required. A fresh offline network namespace is appropriate only for offline mode. Combined direct mode requires preserving the verified existing namespace and checking the full process tree. Profile import carries only enumerated policy values. User-selected file exchange copies a pinned regular inode into an unnamed file, publishes it without overwrite and grants no directory access.

## ADR-020 — Qt-affine GUI and observed UFW prerequisites

Python I/O tasks carry plain data and no Qt references. The main-thread timer owns completion delivery and a bounded queue coalesces status polling. A separate parented QProcess handles offline launches. On shutdown pending operations are cancelled and late replies have no Qt callback. An already delivered daemon request can complete separately. UFW active/inactive/unavailable/unknown comes from the command, not its service unit. Reconciliation closes egress before changes and checks UFW again before reopening the guard.

## ADR-021 — one nested display per graphical offline session

Keep the host display in a separate Weston mount/network/PID namespace. Give the app only a connected FD. Share the console launcher’s pinned storage and syscall restrictions. Use private TCP loopback only for an explicitly requested private notification bus, restrict connected Unix pairs and forward expiring plain text under the trusted app identity. Use one-way PCM streams for playback and capture. The trusted terminal names the recording source and executable, requires affirmative consent and allows revocation while the client runs. Kernel expiry and parent-death handling bound recorder lifetime. Camera access needs a separate proven broker. Прямой доступ к общей шине, X11, PipeWire и физическим устройствам приложению не требуется.
