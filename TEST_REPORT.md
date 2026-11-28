# 0.1.2 development verification

PASS: 45 local tests (3 artifact cases skipped pending current build), 39 Python/source checks. NOT RUN: new real SIGKILL/recovery/private-UFW cases until hosted CI. Historical v0.1.1 evidence remains docs/ci-evidence-0.1.1.json and docs/release-evidence-0.1.1.json (41 tests / 62 kernel cases). Actual owner network/MAX/physical/Plasma remain BLOCKED/NOT RUN. No working isolation changed. Results will be updated after real hosted execution.

FAIL, corrected fixture and recheck pending: runs 46151874705 / 46152066967 reject recovery at veth ownership validation. Original 62-case paths still pass until the new recovery assertion; full new recovery is not certified. Investigating actual kernel metadata. Booted systemd-container installation/Polkit/NM/package lifecycle added; execution NOT RUN yet.
