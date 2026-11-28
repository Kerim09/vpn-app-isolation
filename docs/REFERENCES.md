# Primary references consulted

- Click&Paste: https://github.com/Kerim09/clickpaste (GitHub CLI accessible; local `make_clickpaste_gui_installer.sh`, `build_universal_release.sh`, tray script reviewed read-only). Borrowed lifecycle concepts only; no third-party code copied.
- UFW framework/order: https://manpages.ubuntu.com/manpages/noble/man8/ufw-framework.8.html
- Netfilter base-chain verdict/priority semantics: https://wiki.netfilter.org/wiki-nftables/index.php/Configuring_chains
- nft syntax and JSON: https://www.netfilter.org/projects/nftables/manpage.html
- Namespace and resolv.conf bind mounts: https://man7.org/linux/man-pages/man8/ip-netns.8.html
- PBR terminal rules: https://www.man7.org/linux/man-pages/man8/ip-rule.8.html
- Credential drop and no-new-privileges: https://man7.org/linux/man-pages/man1/setpriv.1.html
- NM discovery/events: https://networkmanager.dev/docs/api/latest/nmcli.html and https://www.networkmanager.dev/docs/api/latest/NetworkManager-dispatcher.html
- Polkit unique bus subject: https://www.freedesktop.org/software/polkit/docs/latest/eggdbus-interface-org.freedesktop.PolicyKit1.Authority.html
- XDG Exec grammar: https://specifications.freedesktop.org/desktop-entry/latest/exec-variables.html
- Qt tray/singleton: https://doc.qt.io/qtforpython-6/PySide6/QtWidgets/QSystemTrayIcon.html and https://doc.qt.io/qtforpython-6/PySide6/QtNetwork/QLocalServer.html
- Flatpak permissions (requires its own integration): https://docs.flatpak.org/en/latest/sandbox-permissions.html
- systemd KillMode lifecycle caveat: https://www.freedesktop.org/software/systemd/man/latest/systemd.kill.html
- Ubuntu Qt package availability: https://packages.ubuntu.com/search?keywords=pyside&searchon=names&suite=all&section=all (24.04 lacks the 26.04 PySide6 distro modules; binary packages bundle pinned upstream wheels instead).

These sources inform the design; none substitutes for project kernel/system acceptance tests.

Additional primary references for the 0.1.1 regression lab:
- Namespace inode/descriptor identity: https://man7.org/linux/man-pages/man7/namespaces.7.html
- Actual packet sockets and CAP_NET_RAW scope: https://man7.org/linux/man-pages/man7/packet.7.html
- IPv6 per-network-namespace sysctls: https://docs.kernel.org/networking/ip-sysctl.html
- Dynamic version metadata: https://setuptools.pypa.io/en/latest/userguide/pyproject_config.html#dynamic-metadata

- DNS response format used only by private test responders: https://www.rfc-editor.org/rfc/rfc1035#section-4.1
- glibc resolver-file semantics: https://man7.org/linux/man-pages/man5/resolv.conf.5.html
