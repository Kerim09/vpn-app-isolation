# Architecture 0.1.x

```mermaid
flowchart LR
    GUI[Qt GUI / user XDG overrides] -->|system D-Bus + Polkit| D[Root service]
    L[Menu / MIME / URL vai-launch] --> D
    D -->|private mounts + permanent credential drop| A[Application: vai-direct]
    A --> V[vai-app / vai-host]
    V --> P[rule 100: table 42760]
    P --> U[UFW route permission]
    P --> X[unreachable default / rule 101]
    U --> G[nft physical-ifindex guard + NAT]
    G --> E[Verified Wi-Fi / Ethernet]
    G --> B[DROP other interfaces / IPv6 / host / private destinations]
```

The diagram is logical; the nft FORWARD guard executes at priority -50 before UFW filter handling. Accept does not override later UFW drops. NAT has its own postrouting chain at priority 95 and matches only source/veth/physical set. No foreign chain/table is flushed. UFW grants use comments and are idempotent; removal tracks exact owned permissions. before.rules/before6.rules remain untouched.

A single namespace serves one enrolled user and direct policy. Physical candidates need both hardware `device` sysfs association with ARPHRD_ETHER and active NM ethernet/wifi type. Bridges, VLANs, bonds, virtual Ethernet, TUN and unknown devices are rejected. Candidate gateways must be on-link. Defaults are read from all host tables, excluding the owned table, and ordered by metric or preferred interface type. If VPN removes every observable physical default, the service blocks rather than guesses a gateway.

Boot-ID-scoped ownership records prevent unintentional adoption of colliding names, table 42760, priorities 100/101 or subnet. Restart blocks before reuse, validates actual guard/rules and then reconciles. New boot recreates runtime only if resource checks are clear. 0.1.2 uses a schema-2 root-only write-ahead journal, random staging namespace, staged/tagged veth publication and nft table owner comment. It validates boot/tags/inodes/process absence/rules/routes/DNS before rolling back an incomplete attempt and recreating it. Deletion is likewise retryable and guarded. An unidentifiable legacy partial intent alone never authorizes deletion. Completed ownership includes veth ifindex and namespace inode. Version 0.1.1 verifies those live identifiers plus boot ID/ready phase before reuse and every launch check; missing or failed observations cannot produce ACTIVE. The child checks the expected inode again after entering the namespace, so rebinding its name during launch refuses application execution.

Topology polling every two seconds and nonblocking NetworkManager Dispatcher restart cover NM events. Dispatcher restarts block the guard through service stop. Existing conntrack/NAT entries can require TCP reconnection after uplink change. Continuous-stream transition verification, suspend/resume and offload interactions remain system acceptance gates.

A service-launched root child first enters netns via ip, creates private mount namespace, masks known Unix networking brokers, then invokes setpriv with zero capability sets and no_new_privs before user executable. Per-netns resolv.conf and nsswitch avoid resolved/nscd DNS detours. Proxy/loader environment is not propagated. D-Bus activation is disabled in user desktop overrides; originals are privately backed up. Unsupported desktop syntax is rejected instead of guessing. Root-launch helpers never take a caller-selected mount path or privileged command.

Daemon uses `KillMode=process` so stopping it can preserve offline applications. This is an intentional systemd lifecycle compromise; app transient units/cgroups are a future improvement. It requires ExecStopPost and retained guard to block old apps. Uninstall refuses while namespace processes remain. Private kernel/UFW/SIGKILL and virtual-uplink/proxy/IPC behavior is tested on an independent CI VM; actual target hardware/MAX/Plasma acceptance remains separate. See TEST_REPORT.
