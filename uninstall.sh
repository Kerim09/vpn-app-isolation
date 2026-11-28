#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $# -le 1 ]] || { echo "Too many arguments" >&2; exit 2; }
case "${1:-}" in
    --help|-h) echo 'Usage: sudo ./uninstall.sh [--purge]; close isolated applications first. --check / --dry-run are read-only.'; exit 0 ;;
    --check|--dry-run)
        echo 'Removal stops and blocks the service, refuses running namespace processes, restores recorded user launchers, removes only owned resources/package.'
        echo 'Configuration and private backups are retained. UFW/VPN/Docker packages and foreign rules are preserved.'
        exit 0 ;;
    ''|--purge) ;;
    *) echo 'Unknown option' >&2; exit 2 ;;
esac
[[ "$EUID" == 0 ]] || { echo 'Use sudo ./uninstall.sh' >&2; exit 1; }
if [[ "${1:-}" == --purge ]]; then
    apt-get purge --yes vpn-app-isolation
else
    apt-get remove --yes vpn-app-isolation
fi
