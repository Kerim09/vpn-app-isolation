# Roadmap 0.1.0 experimental

P0 = safety; P1 = usable release; P2 = polish. Implemented code and system acceptance are separate.

| Stage | Tasks / acceptance criteria | Depends | Implementation / evidence |
|---|---|---|---|
| 0 P0 | Read-only audit, Click&Paste review, full specification, GitHub identity | — | PASS; raw evidence private, privileged firewall audit BLOCKED |
| 1 P0 | namespace/veth, direct table, unreachable termination, failure revocation | 0 | Implemented; unit PASS; kernel integration pending hosted CI |
| 2 P0 | hardware/NM allowlist, UFW grants, nft guard/NAT, DNS/NSS, events | 1 | Implemented; unit PASS; real UFW/NM/physical transition acceptance BLOCKED |
| 3 P0 | narrow system bus, sender Polkit, protected code, permanent user drop | 2 | Implemented; input/command checks PASS; live authorization/mount/capability acceptance BLOCKED |
| 4 P1 | XDG/MAX discovery, fail-closed launcher, reversible overrides/field codes | 3 | Implemented native backend; unit PASS; actual MAX/menu/single-instance tests BLOCKED |
| 5 P1 | Qt GUI/tray/singleton/autostart, RU/EN/theme/settings | 4 | Four pages/offscreen PASS; Plasma tray/login/Wayland/X11 acceptance NOT RUN |
| 6 P0 | real route/guard/process checks, local journal/connections, safe export | 3–5 | Implemented; allowlist export unit PASS; capture/leak monitoring acceptance BLOCKED |
| 7 P1 | install/update/remove/rollback, run/DEB/SHA256, dependencies/licenses | 6 | Artifacts built; protected payload/dry-run PASS; live dpkg/rollback/remove NOT RUN |
| 8 P0 | tests/security review/transition timing/required VM matrix | 1–7 | 23 local tests PASS; read-only source/security review done; mandatory system tests BLOCKED/NOT RUN |
| 9 P1 | sensitive review, main push, Actions, experimental GitHub Release | 8 | IN PROGRESS; only prerelease permitted |

## Explicit remaining product work

- P0: run and record complete docs/TESTING.md matrix on both Ubuntu versions and physical Wi-Fi/Ethernet, with packet capture and real MAX.
- P0: validate root child broker masks, capability drop, native Chromium sandbox and Polkit denial/race cases.
- P0: automated safe recovery of interrupted same-boot namespace creation (currently refuses, requiring ownership review).
- P1: validate service-autostart GUI control and pidfd restart on real Plasma; complete detached-descendant controls and pinned launcher migration and desktop update detection.
- P1: complete uninstall cleanup of user preferences/autostart overrides after backup restoration.
- P2: dedicated verified Flatpak/Snap/AppImage backends, per-app namespaces, multiple users, stronger IPC/AppArmor enforcement.

Next: publish checked source, run independent hosted CI and fix demonstrated failures; then create clearly marked prerelease. Stable release is blocked by real system acceptance.
