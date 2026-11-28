#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
case "${1:-}" in
    --help|-h) echo 'Usage: sudo ./uninstall.sh; close isolated applications first. --check / --dry-run are read-only.'; exit 0 ;;
    --check|--dry-run)
        echo 'Removal stops and blocks the service, refuses running namespace processes, restores recorded user launchers, removes only owned resources/package.'
        echo 'Configuration and private backups are retained. UFW/VPN/Docker packages and foreign rules are preserved.'
        exit 0 ;;
    '') ;;
    *) echo 'Unknown option' >&2; exit 2 ;;
esac
[[ "$EUID" == 0 ]] || { echo 'Use sudo ./uninstall.sh' >&2; exit 1; }
apt-get remove --yes vpn-app-isolation
