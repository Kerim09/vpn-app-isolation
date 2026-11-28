# Roadmap 0.1.0

P0 = safety, P1 = usable release, P2 = polish. A stage is accepted only with its evidence; implementing code alone does not complete system acceptance.

| Stage | Tasks / acceptance | Depends | State |
|---|---|---|---|
| 0 P0 | Read-only audit, Click&Paste review, requirements, GitHub identity, local evidence excluded | — | PASS; privileged audit BLOCKED |
| 1 P0 | netns/veth, direct table, terminal rules; negative routing tests | 0 | IN PROGRESS |
| 2 P0 | positive physical discovery, UFW/NAT, independent drop guard, DNS, NM events | 1 | NOT RUN |
| 3 P0 | sender-bound Polkit, typed D-Bus, protected root install | 2 | NOT RUN |
| 4 P1 | XDG discovery, supported launch, reversible overrides, MAX | 3 | NOT RUN |
| 5 P1 | Qt GUI, real status, singleton/tray/autostart, translations/theme | 4 | NOT RUN |
| 6 P0 | diagnostics, process membership, sanitized export, monitor | 3–5 | NOT RUN |
| 7 P1 | idempotent install/update/rollback/remove, run/DEB/SHA256 | 6 | NOT RUN |
| 8 P0 | security review, unit/integration + mandatory VM matrix incl transitions | 1–7 | NOT RUN |
| 9 P1 | scan, main push, Actions, clearly labelled prerelease artifacts | 8 | NOT RUN |

Next: implement pure planning and guarded runtime before exposing privileged launch.
