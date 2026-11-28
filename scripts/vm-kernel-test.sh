#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
if [[ "${1:-}" != --disposable-vm ]]; then
    echo 'Usage: sudo ./scripts/vm-kernel-test.sh --disposable-vm'
    echo 'Review source first. Requires root only inside a disposable VM; no internet or host routes are needed.'
    exit 2
fi
[[ "$EUID" == 0 ]] || { echo 'BLOCKED: root required' >&2; exit 1; }
vai_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# New mount, network and PID namespaces. The lab masks /run with tmpfs before
# creating named namespaces. All routes/firewall/link changes are private.
exec unshare --mount --net --pid --fork --mount-proc /usr/bin/python3 -I "$vai_root/scripts/kernel_lab.py" "$vai_root"
