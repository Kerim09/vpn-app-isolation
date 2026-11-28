# Project status

Version: 0.1.0 (experimental; not stable).
Stage: 0 complete for unprivileged checks, stage 1 next.
Completed: audit collector; private audit saved under .local/audit (ignored); installed MAX discovered in system and user XDG entries; existing namespace/Amnezia/Docker identified without alteration; Click&Paste local installer/tray/autostart reviewed read-only; gh identity Kerim09 confirmed; target repo absent.
Changed: scripts/audit.py, persistent context.
Tests: audit read-only collection PASS; privileged firewall inspection BLOCKED.
Known issues: no root integration/system tests available, no implementation deployed, no existing MAX launcher changed. Original user MAX entry includes env assignment and D-Bus activation; launcher must handle these explicitly.
Next step: implement network policy, scoped guard and UFW integration with negative tests.
Continue: `PYTHONPATH=src python3 -m unittest discover -s tests -v`.
Git: local main initialized, existing local identity preserved. GitHub: not yet created. Last verified commit: none (initial stage).

Implementation checkpoint: src package now contains guarded network engine, positive sysfs+NM discovery, UFW permissions, IPv4 NAT, blocked IPv6, sender-bound daemon API, Polkit actions, launcher, XDG discovery/overrides and real /proc membership diagnostics. 17 unit tests PASS. Runtime execution remains BLOCKED by missing privileges; GUI/packaging next. Last verified baseline commit: d3ffe63.
