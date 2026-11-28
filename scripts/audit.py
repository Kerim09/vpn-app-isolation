#!/usr/bin/python3
"""Read-only audit. Raw results are sensitive; never attach or commit them."""
import argparse
import datetime
import json
import os
from pathlib import Path
import subprocess

COMMANDS = {
    "os": ["cat", "/etc/os-release"],
    "kernel": ["uname", "-r"],
    "plasma": ["plasmashell", "--version"],
    "nm_version": ["nmcli", "--version"],
    "links": ["ip", "-j", "-d", "link", "show"],
    "addresses": ["ip", "-j", "address", "show"],
    "routes4": ["ip", "-j", "-4", "route", "show", "table", "all"],
    "routes6": ["ip", "-j", "-6", "route", "show", "table", "all"],
    "rules4": ["ip", "-j", "-4", "rule", "show"],
    "rules6": ["ip", "-j", "-6", "rule", "show"],
    "namespaces": ["ip", "netns", "list"],
    "ufw": ["ufw", "status", "verbose"],
    "nft": ["nft", "list", "ruleset"],
    "iptables": ["iptables-save"],
    "ip6tables": ["ip6tables-save"],
    "nm_devices": ["nmcli", "-t", "-f", "DEVICE,TYPE,STATE", "device"],
    "nm_active": ["nmcli", "-t", "-f", "NAME,TYPE,DEVICE", "connection", "show", "--active"],
    "resolved": ["resolvectl", "status"],
    "services": ["systemctl", "list-units", "--type=service", "--all", "--no-pager"],
    "unit_files": ["systemctl", "list-unit-files", "--no-pager"],
    "sockets": ["ss", "-tupn"],
    "processes": ["ps", "-eo", "pid,ppid,uid,comm"],
    "packages": ["dpkg-query", "-W", "-f=${binary:Package} ${Version}\n"],
    "flatpak": ["flatpak", "list", "--app"],
    "snap": ["snap", "list"],
    "docker": ["docker", "network", "ls"],
    "lxc": ["lxc", "network", "list"],
    "forwarding": ["sysctl", "net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"],
}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    result = {"time": datetime.datetime.now(datetime.timezone.utc).isoformat(), "checks": {}}
    for label, command in COMMANDS.items():
        try:
            proc = subprocess.run(command, capture_output=True, text=True, timeout=20, check=False)
            result["checks"][label] = {"status": "PASS" if proc.returncode == 0 else "BLOCKED", "exit": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}
        except (OSError, subprocess.TimeoutExpired) as exc:
            result["checks"][label] = {"status": "BLOCKED", "error": str(exc)}
    roots = [Path("/usr/share/applications"), Path("/usr/local/share/applications"), Path.home()/".local/share/applications"]
    result["desktop_entries"] = {str(p): p.read_text(errors="replace") for root in roots for p in root.glob("*.desktop") if "max" in p.name.lower() or "max" in p.read_text(errors="replace").lower()}
    result["legacy_files"] = []
    for root in [Path("/etc/systemd/system"), Path("/usr/local/bin"), Path("/usr/local/sbin"), Path("/etc/NetworkManager/dispatcher.d")]:
        result["legacy_files"] += [str(p) for p in root.glob("*") if any(x in p.name.lower() for x in ("msi", "isola", "max", "amnez", "vpn"))]
    result["legacy_script_checks"] = {}
    roots = ["/etc/systemd/system", "/usr/local/bin", "/usr/local/sbin", str(Path.home()/"bin"), str(Path.home()/".local/bin"), str(Path.home()/".config/systemd/user")]
    for root in roots:
        if not Path(root).exists():
            continue
        try:
            found = subprocess.run(["rg", "-l", "msi-wan|msi-vpn|MSI.Split|netns.*max|ip.netns", root], capture_output=True, text=True, timeout=10)
            result["legacy_script_checks"][root] = found.stdout.splitlines()
        except (OSError, subprocess.TimeoutExpired):
            result["legacy_script_checks"][root] = "BLOCKED"
    result["proxy_configuration_flags"] = {}
    for candidate in [Path("/etc/environment"), Path.home()/".config/kioslaverc", Path.home()/".config/kdeglobals"]:
        try:
            lines = candidate.read_text().splitlines()
            result["proxy_configuration_flags"][str(candidate)] = {
                "proxy_keys_present": [line.split("=", 1)[0].strip() for line in lines if "proxy" in line.lower() and "=" in line],
                "kde_proxy_type": next((line.partition("=")[2].strip() for line in lines if line.startswith("ProxyType=")), "UNKNOWN")}
        except OSError:
            pass
    result["proxy_variables_present"] = sorted(k for k in os.environ if "proxy" in k.lower())
    result["proxy_config_files_present"] = [str(p) for p in [Path("/etc/environment"), Path.home()/".config/kioslaverc"] if p.exists()]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x") as stream:
        json.dump(result, stream, indent=2, ensure_ascii=False)
    args.output.chmod(0o600)
    print("Private audit saved; do not upload raw report.")

if __name__ == "__main__":
    main()
