# Security model / модель безопасности

**0.1.1 is an experimental patch candidate; 0.1.0 is the previous prerelease. Mandatory system acceptance is BLOCKED / NOT RUN. Do not replace existing MAX isolation on a working computer yet.**

## Protected path

An enrolled native application launched through `vai-launch` enters `vai-direct` before executing. A dedicated veth has no VPN devices in its namespace. Host ingress from this veth uses table 42760 at priority 100; an unreachable default and terminal unreachable rule at 101 prevent falling through to main. The early nft guard restricts forwarding to positively identified physical ifindices, denies host input/private destinations and IPv6, checks original source, and restricts return traffic to the veth. UFW route grants and default policy still apply. No application-server IP lists are used.

The guard is installed empty before the veth is enabled. Reconciliation empties the allow set before changing routes and populates it last. It remains in kernel when GUI exits, daemon stops, UFW reloads or disables. Daemon stop/crash also invokes a fixed ExecStopPost revocation script. No daemon cleanup removes live protection. A stopped daemon requires service start to reenable direct connectivity. Other applications' defaults/rules remain unchanged. IPv4 forwarding is a global prerequisite; it is never enabled silently.

The daemon requires a complete observation set: real guard structure, policy, UFW, forwarding, a ready ownership record matching boot ID/live namespace inode/live veth index and type, and a forwarded route/gateway lookup. Any probe error returns ERROR, never ACTIVE from partial results. Process checks use `/proc/*/ns/net`, not a saved enabled flag. ACTIVE means runtime structure checks passed; it is not a packet-capture certification. The mandatory test result remains NOT RUN until separately recorded.

## Trust boundary

- GUI and XDG override operations run as the logged-in user.
- Root system service is installed under root-owned, non-group/world-writable `/usr/lib/vpn-app-isolation` and `/usr/bin` with isolated Python import (`-I`). No user-site/PYTHONPATH imports. Fixed absolute tool paths, closed inherited FDs, sanitized privileged environment; no shell command execution.
- System bus methods: Status, Register, Remove, Configure, SetServiceAutostart, Launch, Diagnostics. No generic Execute or caller-chosen root output paths. Administrative mutations require Polkit `auth_admin_keep`, a unique bus sender and enrolled UID match. Launch/diagnostics require a separate active-session Polkit action and the same UID. First enrollment requires an administrator. 0.1.x supports one user/policy group.
- The child creates private mounts and masks known system/session D-Bus, systemd-resolved, nscd and accessibility broker sockets. Per-netns nsswitch uses `files dns`; per-netns resolv.conf contains only validated public IPv4 DNS. NSS-resolve cannot silently hand DNS to the host broker through a known socket.
- The root child receives an expected namespace inode from the verified root-owned record, never from D-Bus launch payload. After entering the named namespace it compares its actual `/proc/self/ns/net` inode; a rebind aborts before app execution. This is a cooperative configuration safeguard, not a defense against a malicious root administrator.
- `setpriv` permanently drops real/effective UID/GID, supplementary groups, bounding/inheritable/ambient capabilities and sets no_new_privs BEFORE executing the user's executable. It never receives user loader/proxy variables in its root environment. No setuid executable or sudoers rule is installed.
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
