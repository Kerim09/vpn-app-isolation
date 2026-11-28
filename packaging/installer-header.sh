#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
case "${1:-}" in
    --help|-h) echo 'VPN App Isolation @VERSION@ experimental installer. Options: --check --dry-run --help'; exit 0 ;;
esac
vai_tmp=$(mktemp -d)
trap 'rm -rf -- "$vai_tmp"' EXIT
vai_line=$(awk '/^__VAI_PAYLOAD_BELOW__$/ {print NR + 1; exit}' "$0")
tail -n +"$vai_line" "$0" > "$vai_tmp/payload.tar.gz"
printf '%s  %s\n' '@PAYLOAD_SHA256@' "$vai_tmp/payload.tar.gz" | sha256sum -c - >/dev/null
# Extract only a build-generated, verified archive; no network fetching.
tar --no-same-owner -xzf "$vai_tmp/payload.tar.gz" -C "$vai_tmp"
"$vai_tmp/install.sh" "$@"
exit 0
__VAI_PAYLOAD_BELOW__
