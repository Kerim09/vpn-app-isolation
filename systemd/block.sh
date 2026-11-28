#!/bin/sh
# Never flush a preexisting/foreign table just because its name is reserved.
# The independent path survives a broken package helper. Legacy ownership can
# sever the exact journaled veth instead of guessing a foreign table identity.
vai_state=/var/lib/vpn-app-isolation/network.json
vai_token=
vai_boot=
vai_index=
vai_inode=
if [ -f "$vai_state" ] && [ ! -L "$vai_state" ] && [ "$(/usr/bin/stat -c %u "$vai_state")" = 0 ]; then
    vai_mode=$(/usr/bin/stat -c %a "$vai_state")
    if [ "$((0$vai_mode & 022))" = 0 ]; then
        vai_boot=$(/usr/bin/sed -n 's/.*"boot":[[:space:]]*"\([a-f0-9-]*\)".*/\1/p' "$vai_state")
        vai_token=$(/usr/bin/sed -n 's/.*"token":[[:space:]]*"\([a-f0-9]*\)".*/\1/p' "$vai_state")
        vai_index=$(/usr/bin/sed -n 's/.*"veth_index":[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$vai_state")
        vai_inode=$(/usr/bin/sed -n 's/.*"namespace_inode":[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$vai_state")
    fi
fi
if [ -n "$vai_boot" ] && [ "$vai_boot" = "$(/bin/cat /proc/sys/kernel/random/boot_id)" ] && [ "${#vai_token}" = 32 ]; then
    vai_owner=$(/usr/sbin/nft list table inet vai_guard 2>/dev/null | /usr/bin/sed -n 's/^\tcomment "\([^"]*\)".*/\1/p')
    if [ "$vai_owner" = "vpn-app-isolation:$vai_token" ]; then
        /usr/sbin/nft flush set inet vai_guard physical
    fi
fi
if [ -x /usr/bin/vai-maintenance ]; then
    /usr/bin/vai-maintenance block && exit 0
    vai_result=$?
else
    vai_result=0
fi
# Fixed helper absent/broken or ownership refused. Only stop the exact owned
# legacy/ready link; leave any unproven firewall untouched.
if [ -n "$vai_boot" ] && [ "$vai_boot" = "$(/bin/cat /proc/sys/kernel/random/boot_id)" ] && [ -n "$vai_index" ] && [ -n "$vai_inode" ]; then
    vai_live_index=$(/usr/sbin/ip -o link show dev vai-host 2>/dev/null | /usr/bin/cut -d: -f1)
    vai_live_inode=$(/usr/bin/stat -Lc %i /run/netns/vai-direct 2>/dev/null)
    if [ "$vai_index" = "$vai_live_index" ] && [ "$vai_inode" = "$vai_live_inode" ]; then
        /usr/sbin/ip link set vai-host down
    fi
fi
exit "$vai_result"
