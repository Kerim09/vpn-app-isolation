# VPN App Isolation v0.1.1 — experimental security/availability patch

This is a **prerelease**, intended for review and disposable Ubuntu VM testing. Mandatory actual Plasma/MAX/physical-uplink/VPN and installed-service lifecycle acceptance is incomplete. Keep existing MAX isolation on the working machine.

Changes from v0.1.0:

- Health checks fail closed on incomplete observations; a failed final route query can no longer report ACTIVE. Verify the selected gateway too.
- Match the ready runtime against boot ID, namespace inode and veth ifindex/type. Pin the child to the verified namespace inode after entry, before mounts or user execution. Failed final launch verification revokes egress.
- Refuse namespace diagnostics if ownership is unverified; execute fixed namespace inspection tools through the pinned, permanent credential/capability drop.
- Materialize the dedicated unreachable routing table before first flush. Previously a new FIB table caused exit 2 and kept first installations offline.
- Make public DNS/NSS bind sources readable after UID drop under the daemon's private umask; keep their inode for updates and keep private state permissions.
- Use one version source for runtime, Python metadata, DEB and installer. Normalize installer archive ownership and test an exact release-file manifest.
- Expand private-kernel tests for established TCP/UDP, IPv6 drop counters, controlled VPN packet capture, actual libc DNS with broker controls, namespace rebinding and fresh Engine lifecycle. Physical discovery alone is injected in the Engine lab because synthetic veth devices are not hardware.

Local verification passed 41 tests and source checks. The private Ubuntu 24.04 kernel lab passed 62 cases. These include actual kernel/UFW/helper operations; ordinary unit tests mock privileged effects.

Validation and exact source/run identifiers are in TEST_REPORT.md and docs/ci-evidence-0.1.1.json. Unit fault injection and actual private kernel evidence are distinguished from the mandatory real-system matrix. Live Polkit, NetworkManager, actual MAX/menu/children/update, native Plasma tray/login, hardware switching, reboot/suspend, and complete installation/update/rollback/removal are not certified.

Artifacts: VPN-App-Isolation-0.1.1-Linux-x86_64-installer.run, vpn-app-isolation_0.1.1_amd64.deb and SHA256SUMS. Verify hashes, use --check and --dry-run, and follow docs/INSTALL.md only in a prepared test system. The installer does not enable UFW, change global forwarding or migrate MAX automatically. GUI runs as the desktop user. Existing v0.1.0 tags/assets remain unchanged.

The security model and IPC/manual-launch/router-VPN limitations in SECURITY.md apply. This patch is not a claim of complete isolation from an intentionally malicious local application or a VPN on the router.
