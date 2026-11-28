#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $# -le 1 ]] || { echo "Too many arguments" >&2; exit 2; }
vai_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
vai_mode=${1:-install}
case "$vai_mode" in
    --help|-h)
        echo 'Usage: ./install.sh [--help|--check|--dry-run]'
        echo 'Experimental Ubuntu 24.04/26.04 amd64 package. Use sudo only for actual install.'
        exit 0 ;;
    --check|--dry-run|install) ;;
    *) echo 'Unknown option' >&2; exit 2 ;;
esac
vai_version_file="$vai_root/VERSION"
if [[ ! -f "$vai_version_file" ]]; then vai_version_file="$vai_root/src/vpn_app_isolation/VERSION"; fi
vai_version=$(cat -- "$vai_version_file")
[[ "$vai_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'Invalid package version' >&2; exit 1; }
. /etc/os-release
if [[ "$ID" != ubuntu || ! "$VERSION_ID" =~ ^(24\.04|26\.04)$ || "$(dpkg --print-architecture)" != amd64 ]]; then
    echo 'Supported: Ubuntu 24.04/26.04 amd64 only' >&2; exit 1
fi
echo "VPN App Isolation $vai_version. Ubuntu $VERSION_ID amd64. Target user: ${SUDO_USER:-$(id -un)}."
echo 'Plan: install root-owned Python/Qt application, system service, Polkit, XDG tray autostart.'
echo 'Preserve config, launcher backups and registry. No UFW reset, VPN change or MAX migration.'
echo 'Networking remains unconfigured until explicit app enrollment. IPv4 forwarding must be reviewed separately.'
vai_deb="$vai_root/vpn-app-isolation_${vai_version}_amd64.deb"
if [[ ! -f "$vai_deb" ]]; then vai_deb="$vai_root/dist/vpn-app-isolation_${vai_version}_amd64.deb"; fi
vai_missing=0
vai_dependencies=(python3-dbus python3-gi iproute2 nftables ufw network-manager policykit-1 desktop-file-utils)
if [[ -f "$vai_deb" ]]; then
    if ! vai_dependency_metadata=$(dpkg-deb --field "$vai_deb" Depends) || [[ -z "$vai_dependency_metadata" ]]; then
        echo 'Invalid package dependency metadata' >&2; exit 1
    fi
    mapfile -t vai_dependencies < <(printf '%s\n' "$vai_dependency_metadata" | tr ',' '\n' | sed 's/^[[:space:]]*//;s/[[:space:]].*$//')
else
    echo 'Current DEB missing: full dependency verification BLOCKED'
    vai_missing=1
fi
for vai_package in "${vai_dependencies[@]}"; do
    [[ "$vai_package" =~ ^[a-z0-9][a-z0-9+.-]*$ ]] || { echo 'Invalid dependency metadata' >&2; exit 1; }
    if ! dpkg-query -W -f='${Architecture} ${db:Status-Status}\n' "$vai_package" 2>/dev/null | /usr/bin/grep -Ex '(amd64|all) installed' >/dev/null; then
        echo "Missing dependency (apt will resolve): $vai_package"
        vai_missing=1
    fi
done
if [[ "$vai_mode" == --dry-run ]]; then exit 0; fi
if [[ "$vai_mode" == --check ]]; then exit "$vai_missing"; fi
if [[ "$EUID" != 0 ]]; then echo 'Run sudo ./install.sh for installation; --check/--dry-run do not need root.' >&2; exit 1; fi
if [[ ! -f "$vai_deb" ]]; then echo 'Build first: python3 scripts/build.py' >&2; exit 1; fi
vai_backup="/var/lib/vpn-app-isolation/backups/$(date -u +%Y%m%dT%H%M%SZ)-$$"
install -d -m 0700 "$vai_backup"
# Back up only this project's files, never unrelated firewall/VPN files.
for vai_path in /etc/vpn-app-isolation /usr/lib/vpn-app-isolation /var/lib/vpn-app-isolation/applications.json /var/lib/vpn-app-isolation/network.json; do
    if [[ -e "$vai_path" ]]; then cp -a --parents -- "$vai_path" "$vai_backup/"; fi
done
if [[ -f /var/lib/vpn-app-isolation/previous.deb ]]; then
    cp -a /var/lib/vpn-app-isolation/previous.deb "$vai_backup/rollback.deb"
fi
if ! apt-get -o Dpkg::Options::=--force-confold install --yes "$vai_deb"; then
    if [[ -x /usr/lib/vpn-app-isolation/block.sh ]]; then /usr/lib/vpn-app-isolation/block.sh; fi
    echo "Installation failed. Guard kept blocked. Backup: $vai_backup" >&2
    echo 'Rollback: sudo ./update.sh --rollback /var/lib/vpn-app-isolation/backups/<stamp>' >&2
    exit 1
fi
install -m 0600 "$vai_deb" /var/lib/vpn-app-isolation/previous.deb
echo 'Installed. Start vpn-app-isolation as your desktop user. Review docs/TESTING.md before enrolling MAX.'
