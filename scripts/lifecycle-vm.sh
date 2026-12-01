#!/bin/bash
# Actual booted systemd container, only on the separate ephemeral CI VM.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ "${1:-}" == --ephemeral-ci && "${GITHUB_ACTIONS:-}" == true && "$EUID" == 0 ]] || { echo 'BLOCKED: --ephemeral-ci on disposable GitHub VM only'; exit 2; }
vai_suite=${2:-noble}
[[ "$vai_suite" == noble || "$vai_suite" == resolute ]] || exit 2
vai_source=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
vai_lab=$(mktemp -d /var/tmp/vai-lifecycle.XXXXXXXX)
# Never use/remove a caller-specified rootfs. Namespace/container exit severs all
# networking; this temporary tree contains no host configuration bind mounts.
trap 'rm -rf -- "$vai_lab"' EXIT
mkdir -m 0700 "$vai_lab/root" "$vai_lab/report"
debootstrap --variant=minbase --include=systemd-sysv,dbus,ca-certificates "$vai_suite" "$vai_lab/root" https://archive.ubuntu.com/ubuntu > "$vai_lab/bootstrap.log" 2>&1 || { tail -20 "$vai_lab/bootstrap.log"; exit 1; }
# The private host parent stays 0700, but the guest filesystem root must
# be traversable by messagebus/polkitd and ordinary desktop users.
chmod 0755 "$vai_lab/root"
printf '#!/bin/sh\nexit 101\n' > "$vai_lab/root/usr/sbin/policy-rc.d"
chmod 755 "$vai_lab/root/usr/sbin/policy-rc.d"
printf 'deb https://archive.ubuntu.com/ubuntu %s main universe\ndeb https://archive.ubuntu.com/ubuntu %s-updates main universe\n' "$vai_suite" "$vai_suite" > "$vai_lab/root/etc/apt/sources.list"
mapfile -t vai_gui_dependencies < "$vai_source/packaging/gui-dependencies.txt"
for vai_dependency in "${vai_gui_dependencies[@]}"; do
    [[ "$vai_dependency" =~ ^[a-z0-9][a-z0-9+.-]*$ ]] || exit 1
done
# The historic installers need the transitional package in the offline noble guest.
if [[ "$vai_suite" == noble ]]; then
    vai_gui_dependencies+=(policykit-1)
fi
systemd-nspawn --quiet --register=no -D "$vai_lab/root" /bin/sh -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 python3-dbus python3-gi iproute2 nftables ufw network-manager polkitd util-linux desktop-file-utils "$@"' sh "${vai_gui_dependencies[@]}" > "$vai_lab/apt.log" 2>&1 || { tail -30 "$vai_lab/apt.log"; exit 1; }
# Dependency staging above uses the ephemeral runner's network; the booted test
# container below has its own network and receives no host network devices.
rm "$vai_lab/root/usr/sbin/policy-rc.d"
printf 'vai-lab\n' > "$vai_lab/root/etc/hostname"
cat > "$vai_lab/root/etc/systemd/system/vai-acceptance.service" <<'UNIT'
[Unit]
DefaultDependencies=no
After=multi-user.target
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /opt/source/scripts/installed_lab.py
TimeoutStartSec=2600
UNIT
cat > "$vai_lab/root/etc/systemd/system/vai-acceptance.timer" <<'TIMER'
[Timer]
OnBootSec=3s
Unit=vai-acceptance.service
[Install]
WantedBy=timers.target
TIMER
mkdir -p "$vai_lab/root/etc/systemd/system/timers.target.wants"
ln -s ../vai-acceptance.timer "$vai_lab/root/etc/systemd/system/timers.target.wants/vai-acceptance.timer"
# --private-network gives CAP_NET_ADMIN only inside the new network namespace.
# Do not mount the owner's /etc, /run, /var/lib or service sockets into it.
timeout 2700 systemd-nspawn --quiet --boot --register=no --private-network --machine=vai-acceptance -D "$vai_lab/root" --bind-ro="$vai_source:/opt/source" --bind-ro="$vai_source/.local/lifecycle-artifacts:/opt/artifacts" --bind="$vai_lab/report:/report" > "$vai_lab/boot.log" 2>&1 || { tail -50 "$vai_lab/boot.log"; exit 1; }
[[ -f "$vai_lab/report/result.json" ]] || { tail -60 "$vai_lab/boot.log"; exit 1; }
cat "$vai_lab/report/result.json"
if /usr/bin/grep -q '"status": "FAIL"' "$vai_lab/report/result.json"; then cat "$vai_lab/report/debug.txt"; fi
/usr/bin/python3 -c 'import json,sys; d=json.load(open(sys.argv[1]));sys.exit(0 if d["checks"] and all(c["status"]=="PASS" for c in d["checks"]) else 1)' "$vai_lab/report/result.json"
