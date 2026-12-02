## 0.2.3 · boundaries

Привязка процесса к desktop entry служит наблюдению. Для отправки SIGTERM нужны идентичность сеанса управляемого запуска, проверка netns, PID/starttime и pidfd. После потери достоверной идентичности требуется штатное завершение самим приложением. Разделяемый vai-direct допускает loopback между приложениями этой группы. Строгий online и доступ к камере заблокированы. X11 offline имеет отдельный loopback, cookie и сервер для каждого запуска. [Architecture](docs/SANDBOX_ARCHITECTURE.md)

# Security model / модель безопасности

**0.1.2 is an experimental prerelease; 0.1.1 is the previous prerelease. Mandatory system acceptance is BLOCKED / NOT RUN. Do not replace existing MAX isolation on a working computer yet.**

## Protected path

An enrolled native application launched through `vai-launch` enters `vai-direct` before executing. A dedicated veth has no VPN devices in its namespace. Host ingress from this veth uses table 42760 at priority 100; an unreachable default and terminal unreachable rule at 101 prevent falling through to main. The early nft guard restricts forwarding to positively identified physical ifindices, denies host input/private destinations and IPv6, checks original source, and restricts return traffic to the veth. UFW route grants and default policy still apply. No application-server IP lists are used.

The guard is installed empty before the veth is enabled. Reconciliation empties the allow set before changing routes and populates it last. It remains in kernel when GUI exits, daemon stops, UFW reloads or disables. Daemon stop/crash also invokes a fixed ExecStopPost revocation script. No daemon cleanup removes live protection. A stopped daemon requires service start to reenable direct connectivity. Other applications' defaults/rules remain unchanged. IPv4 forwarding is a global prerequisite; it is never enabled silently.

The daemon requires a complete observation set: real guard structure, policy, UFW, forwarding, a ready ownership record matching boot ID/live namespace inode/live veth index and type, and a forwarded route/gateway lookup. Any probe error returns ERROR, never ACTIVE from partial results. Process checks use `/proc/*/ns/net`, not a saved enabled flag. ACTIVE means runtime structure checks passed; it is not a packet-capture certification. The mandatory test result remains NOT RUN until separately recorded.

## Trust boundary

- GUI and XDG override operations run as the logged-in user.
- Root system service is installed under root-owned, non-group/world-writable `/usr/lib/vpn-app-isolation` and `/usr/bin` with isolated Python import (`-I`). No user-site/PYTHONPATH imports. Fixed absolute tool paths, closed inherited FDs, sanitized privileged environment; no shell command execution.
- System bus methods: Status, Register, Remove, Configure, SetServiceAutostart, Launch, Diagnostics. No generic Execute or caller-chosen root output paths. Administrative mutations require Polkit `auth_admin_keep`, a unique bus sender and enrolled UID match. Launch/diagnostics require a separate active-session Polkit action and the same UID. First enrollment requires an administrator. 0.1.x supports one user/policy group.
- The child creates private mounts and masks known system/session D-Bus, systemd-resolved, nscd and accessibility broker sockets. App-visible resolver/NSS bind sources explicitly use 0644 even under the daemon umask 0077; private state remains 0600/0700. Per-netns nsswitch uses `files dns`; per-netns resolv.conf contains only validated public IPv4 DNS. NSS-resolve cannot silently hand DNS to the host broker through a known socket.
- The root child receives an expected namespace inode from the verified root-owned record, never from D-Bus launch payload. After entering the named namespace it compares its actual `/proc/self/ns/net` inode; a rebind aborts before app execution. This is a cooperative configuration safeguard, not a defense against a malicious root administrator.
- `setpriv` permanently drops real/effective UID/GID, supplementary groups, bounding/inheritable/ambient capabilities and sets no_new_privs BEFORE executing the user's executable. It never receives user loader/proxy variables in its root environment. No setuid executable or sudoers rule is installed.
- Namespace diagnostic tools also require verified ownership and run through the pinned entrypoint as the enrolled UID with capabilities removed. Unverified identity refuses the diagnostic instead of dumping a potentially foreign namespace.
- No `--no-sandbox` / `--disable-setuid-sandbox` is added or accepted. Electron/Chromium may require a functioning user-namespace sandbox and a suitable Ubuntu AppArmor profile. If unsupported, launch fails; never disable its sandbox to work around this.

## Explicit limits

This is network routing isolation for cooperative desktop software, **not containment of arbitrary malicious software running as the same UID**. Home files, filesystem IPC, compositor sockets (especially X11), arbitrary custom Unix sockets, already open/passed descriptors, runtime mounts not known to the manager, other helper services and local executables can offer bypasses. The known broker masks are best-effort and require real integration verification. Applications may deliberately reconnect to unmasked sockets or ask an out-of-namespace process to communicate. Application-specific proxy/PAC settings and outbound remote relays are not comprehensively audited. LAN proxies and host network sockets are blocked by the managed path; proxy environment is removed. Remote proxy/VPN services contacted over a physical interface cannot be identified universally.

A direct manual binary launch is outside this mechanism. User overrides intercept menu/MIME/URL launches that actually resolve that desktop ID; old copied/pinned launchers and explicit D-Bus activation can bypass them. DBusActivatable is disabled in the override; existing independent D-Bus service files are not rewritten. Existing outside instances block managed launch when their executable can be identified. Scripts/wrappers, renamed executables, updates that replace executable paths and single-instance custom IPC require manual verification. Desktop actions and custom working-directory/terminal wrappers are not supported. Original overrides are backed up and restored; modified backups/overrides cause safe refusal. There is no system-wide mandatory execution enforcement/AppArmor policy yet.

All apps in one enrolled UID/group share the namespace and loopback. Per-application isolation and multiple users are not implemented. Restart uses SIGTERM through desktop-user pidfds, validating start time/UID/namespace; detached/reparented helpers may require manual close, and no forced kill occurs. Flatpak/Snap/AppImage require separate verified backends and are rejected in discovery. Manually registering an unsupported wrapper does not turn it into a supported backend. Direct HTTP connectivity is not guaranteed through a restrictive VPN kill switch or UFW policy: denial wins over availability.

Network administrators/root, firewall offload, tc/eBPF redirects, malicious kernel/drivers, foreign deletion of the guard or namespace, and post-hook redirection are outside the cooperative configuration assumption. Initial flowtables are refused; dynamic offload changes are not certified. The physical classifier uses hardware sysfs plus NM type/state and rejects virtual links; modem/bridge/bond/VLAN are intentionally unsupported. A VPN on the router/upstream network cannot be ruled out by physical interface choice. Public DNS can be blocked by a LAN; offline is the safe result.

Two-second discovery/health polling plus NM-triggered restart handles topology changes conservatively. The retained guard prevents VPN fallback between polls under the assumptions above, but hardware transitions, resume, UFW reload, daemon SIGKILL, reboot, conntrack changes and exact leak windows still require the system matrix. Stale established NAT flows may fail after an uplink change and require application reconnection.

## Reporting vulnerabilities

Until private GitHub security reporting is enabled, use GitHub's private vulnerability reporting UI if available. Do not post secrets, private routes, raw journals or packet captures in public issues. Public issues should contain only sanitized status exports and a minimal reproduction using documentation/test networks. Never send tokens in chat. No response-time guarantee is made for this experimental project.

## 0.1.0 correction notice

Code review and failure-injection tests reproduced a false ACTIVE status when the final route probe failed, and missing live ownership validation before launch. The 0.1.1 patch makes these paths fail closed and pins the child namespace. The existing 0.1.0 kernel guard is not claimed to have leaked packets in this test; its diagnostic/launch verification was insufficient. Use the corrected candidate for subsequent VM validation; neither version is certified for the working desktop.

## 0.1.2 recovery and audit changes

Root-only schema-2 intent reserves resources after conflict checks. A random staging namespace is recorded before mutation; its inode is saved before publishing the stable binding. Veth creation uses an unpredictable temporary name, then an explicit alias and rename: actual kernel tests showed that alias on create was not retained. The nft transaction carries the same owner token. These are cooperative root-ownership markers, not credentials against malicious root. Creation, reconciliation and removal share a file lock. Journal replacement fsyncs its parent directory.

Interrupted modern creation is closed and rolled back only after validating boot/tags/inodes, absence of namespace processes, exact reserved rules, route scope and DNS tree. Retry uses observations; missing already-deleted objects are safe. Foreign replacements, duplicates or unexpected files refuse deletion. Legacy ready runtimes retain exact identity support; legacy partial state without proof cannot be adopted. Bad journals/guard structure quarantine a tagged owned veth (legacy requires exact ready identity). ExecStopPost uses the fixed maintenance block helper. Corrupt ownership metadata still requires administrative review; no broad deletion is offered.

Read-only diagnose.py creates local 0600 reports; PASS for a query does not mean isolation passed. Sanitization uses an allowlist. MAX migration scripts never stop or modify legacy networking: they inventory/back up first and require a verified ACTIVE managed process before a user desktop handover. Rollback covers their own recorded user changes, not unrecorded manual root actions. Root backup copies remain private, and global UFW files are never automatically restored over foreign changes.

The resolver/NSS writer now opens without following symlinks or truncating first, verifies regular-file ownership/link count/mode, and only then writes. Namespace config directories must be owned/protected. This prevents damaged bind-source paths from overwriting unrelated root files. Teardown checks live processes/ownership before restoring ordinary user launchers. The IPC lab deliberately includes a custom filesystem Unix network relay: reachability there is an explicit model limitation, not a passing arbitrary-malware confinement claim.

Explicit migration prepare is a separate authorized enrollment step: it may create only the new manager’s environment through the existing Register method, never old network/service edits. Apply still requires actual ACTIVE/protected processes before changing a user launcher. Rollback removes only unchanged enrollment introduced by that transaction and refuses live identified processes/external changes. Corrupt DEB metadata and surplus installer flags are errors; read-only modes cannot silently ignore failed dependency queries.

Diagnostic service properties use busctl --auto-start=no for the manager, NM and resolved; static resolver/NSS files are read locally. No status query is allowed to start an inactive networking service. Raw resolver/process/address data stays in local0600 output; the sanitized export discards it.

Executable-format inspection opens nonblocking/no-follow and checks the opened descriptor is regular before reading its bounded header. A user-controlled replacement with a FIFO is rejected without blocking the privileged event loop; executable code still runs only after permanent drop. This does not promise malicious same-UID IPC confinement.

Before allocating the fixed10.203.254.0/30, explicit remote10/8 or narrower private aggregates are conflicts even when less specific than /30. Otherwise the new connected route could shadow another application’s remote private destination. Broad public split-default VPN routes are not treated as explicit private address allocations. Creation refuses before mutating network state.

Stop revocation also validates firewall ownership: current boot plus schema-2 table nonce, or exact legacy runtime and guard fingerprint. A reserved table/set name alone never authorizes modification. The independent shell fallback validates the protected fixed journal; when table ownership is unproven it may only sever the exact journaled namespace/veth identity. An unconfigured service leaves a foreign vai_guard table unchanged.

See [system threat model](docs/THREAT_MODEL.md) and [permission boundaries](docs/PERMISSIONS.md) for 0.2 development. Historical kernel acceptance applies to the network baseline.

The 0.2.1 GUI worker cannot change firewall policy outside the existing typed daemon calls. See [firewall coexistence boundaries](docs/FIREWALL_COMPATIBILITY.md).

## 0.2.2 graphical offline boundary

The nested compositor handles untrusted Wayland messages and can interact with its parent display. Fonts, keyboard input to the nested window, shared memory and protocol parsers have their own attack surface. The sandboxed client gets one already connected display, no host runtime directory, no GPU or input devices and no shared X11. The private notification bus admits loopback only in the isolated network namespace. Its host bridge accepts bounded UTF-8 text with a fixed identity and expiry. Audio passes as PCM, without a desktop media socket. A microphone grant exposes samples only for the approved interval. Revocation cannot erase samples already copied by an application. Same-account host interference, kernel or broker compromise and resource exhaustion remain outside the verified boundary. See [architecture](docs/SANDBOX_ARCHITECTURE.md).

Строгий запуск MAX через онлайн-namespace остаётся заблокированным. Наличие установленных Weston, PipeWire и Camera portal не подтверждает работающую камеру, изоляцию Qt WebEngine или звонок.
