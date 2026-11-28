# Test report

Statuses: PASS / FAIL / BLOCKED / NOT RUN. Code existence is not evidence of isolation.

Real: read-only host audit PASS for OS/kernel/Plasma/NM/links/addresses/routes/rules/netns/resolved/services/packages/process listing; no host mutation. Ubuntu 26.04, Plasma 6.6.7, NetworkManager 1.54.3. MAX system + user desktop entries found.
BLOCKED: UFW/nft/iptables inspection requires privileges; LXC network query unavailable in sandbox. PySide6 not installed at initial inspection.
Simulated/unit: NOT RUN (stage 0).
Mandatory system matrix: all NOT RUN / BLOCKED pending disposable privileged VM; see PROJECT_SPEC §15. No product stability claim.
Private raw evidence: .local/audit/initial.json (excluded from Git). Do not upload.

Stage 1–4 implementation checkpoint: 17 real unprivileged unit tests PASS (`PYTHONPATH=src python3 -m unittest discover -s tests -v`). These exercise validation, failure revocation, ordering, physical classification, field codes, reversible overrides, sandbox-flag refusal, credential-drop command construction, guard fingerprint, and safe export. Engine command execution is mocked; no kernel/firewall success is inferred. D-Bus/Polkit and privileged launch are NOT RUN.
