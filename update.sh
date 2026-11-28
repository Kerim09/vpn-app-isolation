#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
vai_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if [[ "${1:-}" == --rollback ]]; then
    [[ $# == 2 ]] || { echo "Rollback requires exactly one backup directory" >&2; exit 2; }
    [[ "$EUID" == 0 ]] || { echo 'Rollback requires root' >&2; exit 1; }
    vai_backup=$(realpath -e -- "${2:?Backup directory required}")
    case "$vai_backup" in /var/lib/vpn-app-isolation/backups/*) ;; *) echo 'Invalid backup location' >&2; exit 1 ;; esac
    [[ "$(stat -c %u "$vai_backup")" == 0 && ! -L "$vai_backup/rollback.deb" ]] || exit 1
    for vai_protected in /var/lib/vpn-app-isolation /var/lib/vpn-app-isolation/backups "$vai_backup" "$vai_backup/rollback.deb"; do
        [[ -e "$vai_protected" && ! -L "$vai_protected" && "$(stat -c %u "$vai_protected")" == 0 ]] || { echo 'Untrusted rollback ownership' >&2; exit 1; }
        vai_permissions=$(stat -c %a "$vai_protected")
        (( (8#$vai_permissions & 8#022) == 0 )) || { echo 'Writable rollback path refused' >&2; exit 1; }
    done
    [[ -f "$vai_backup/rollback.deb" ]] || { echo 'No previous package in this backup; first installation cannot roll back to a prior version.' >&2; exit 1; }
    /usr/lib/vpn-app-isolation/block.sh
    systemctl stop vpn-app-isolation.service
    apt-get -o Dpkg::Options::=--force-confold install --yes --allow-downgrades "$vai_backup/rollback.deb"
    install -m 0600 "$vai_backup/rollback.deb" /var/lib/vpn-app-isolation/previous.deb
    echo 'Previous package restored, settings preserved. Recheck isolation before use.'
else
    exec "$vai_root/install.sh" "$@"
fi
