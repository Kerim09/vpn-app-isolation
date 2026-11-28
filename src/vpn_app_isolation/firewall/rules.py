"""Narrow persistent drop guard; UFW remains the forwarding permission owner."""
from __future__ import annotations

from ..common import APP, NFT_TABLE, SUBNET, VETH, interface_name
from ..networking.discovery import Uplink

BLOCKED_DESTINATIONS = "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/4, 240.0.0.0/4"


def guard_create(owner: str | None = None) -> str:
    declaration = f' {{ comment "{owner}"; }}' if owner else ''
    return f'''create table inet {NFT_TABLE}{declaration}
add set inet {NFT_TABLE} physical {{ type iface_index; }}
add chain inet {NFT_TABLE} input {{ type filter hook input priority -50; policy accept; }}
add rule inet {NFT_TABLE} input iifname "{VETH}" counter drop
add chain inet {NFT_TABLE} forward {{ type filter hook forward priority -50; policy accept; }}
add rule inet {NFT_TABLE} forward ip daddr {APP} oifname != "{VETH}" counter drop
add rule inet {NFT_TABLE} forward iifname "{VETH}" meta nfproto ipv6 counter drop
add rule inet {NFT_TABLE} forward oifname "{VETH}" meta nfproto ipv6 counter drop
add rule inet {NFT_TABLE} forward iifname "{VETH}" ip saddr != {APP} counter drop
add rule inet {NFT_TABLE} forward iifname "{VETH}" ip daddr {{ {BLOCKED_DESTINATIONS} }} counter drop
add rule inet {NFT_TABLE} forward iifname "{VETH}" meta oif @physical counter accept
add rule inet {NFT_TABLE} forward iifname "{VETH}" counter drop
add rule inet {NFT_TABLE} forward oifname "{VETH}" meta iif @physical ct state established,related counter accept
add rule inet {NFT_TABLE} forward oifname "{VETH}" counter drop
add chain inet {NFT_TABLE} nat {{ type nat hook postrouting priority 95; policy accept; }}
add rule inet {NFT_TABLE} nat iifname "{VETH}" ip saddr {APP} meta oif @physical counter masquerade
'''


def guard_update(uplink: Uplink | None) -> str:
    result = f"flush set inet {NFT_TABLE} physical\n"
    if uplink:
        if uplink.index <= 0:
            raise ValueError("Invalid ifindex")
        result += f"add element inet {NFT_TABLE} physical {{ {int(uplink.index)} }}\n"
    return result


def ufw_permission(name: str, *, delete: bool = False) -> list[str]:
    interface_name(name)
    return ["/usr/sbin/ufw", *( ["--force"] if delete else []),
            "route", *( ["delete"] if delete else []), "allow", "in", "on", VETH, "out", "on", name,
            "from", SUBNET, "comment", "vpn-app-isolation"]
