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
Use idempotent `ufw route allow in on vai-host out on <physical> from <owned subnet> comment vpn-app-isolation`. No global policy or before.rules edits. Guard drops forbidden traffic before UFW established handling. NAT is confined to our veth/source and selected physical ifindex. Enabling global IPv4 forwarding is an explicit administrator prerequisite; installer never toggles it behind the user's back. Reboot recovery uses a boot-ID marker and conflict checks; partial same-boot setups refuse automatic adoption.

## ADR-006 — launch and management authorization differ
Manage/register/remove/configure require active-session administrator authorization. Launch/diagnostics have a separate Polkit action permitted to the active enrolled desktop user only, so ordinary menu launches do not fail when the administrative authorization cache expires. The daemon additionally binds all mutations and launches to the bus sender's UID.
