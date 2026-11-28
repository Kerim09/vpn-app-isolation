# v0.1.0 — experimental prerelease

This release provides the first complete source distribution and installable experimental components. It is **not a stable VPN-isolation guarantee** and must first be evaluated in a disposable Ubuntu VM.

Implemented source: namespace/veth and terminal policy routing, scoped UFW permissions, persistent physical-egress drop guard/NAT, isolated IPv6 blocking, explicit DNS/NSS, restricted D-Bus/Polkit service, permanent launch credential/capability drop, known Unix broker masks, Qt manager/tray/autostart, XDG discovery and reversible overrides, local diagnostics and status-only anonymized export. Native MAX desktop discovery is included. Unsupported Flatpak/Snap/AppImage backends refuse enrollment through discovery.

Assets: `VPN-App-Isolation-0.1.0-Linux-x86_64-installer.run`, `vpn-app-isolation_0.1.0_amd64.deb`, `SHA256SUMS`. Target Ubuntu 26.04/24.04 amd64, with pinned bundled Qt. See README and docs/INSTALL.md before installation.

Local unit/source/package/offscreen checks are recorded in TEST_REPORT.md. Root kernel, UFW lifecycle, D-Bus authorization, actual MAX, physical failover, VPN transition captures, suspend/reboot and uninstall acceptance require independent evidence. The synthetic hosted kernel job, when successful, validates only its documented synthetic topology. Mandatory system acceptance remains BLOCKED / NOT RUN. Existing working MAX isolation was not altered.

Known limitations: one enrolled user/shared namespace; no per-app network separation or mandatory manual-binary enforcement; restart covers the observed process tree only; filesystem IPC and compositor remain security boundaries; copied/pinned launchers and arbitrary custom brokers need verification. Interrupted namespace creation requires explicit repair. Router-side VPN cannot be excluded. Root tests were never run against the owner's working network.
