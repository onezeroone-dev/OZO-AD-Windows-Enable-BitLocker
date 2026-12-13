# Session log

Newest first. Use 3–6 lines per session.

## 2026-12-12 (Contesta, test audit of 1.2.0)

- Official run at `83d4419` (script unchanged at `58bf2c5`): 182 passed, 0 failed, 0 skipped, exit 0, 248 s (5.1.26100, Pester 6.2.0, unelevated). Verdict: **green with gaps**.
- Old-code check against `v1.1.0`: 59 of 67 failed, exit 59, failures read and real (P10 doesn't apply to 1.1.0).
- Mutants M1-M11, X1-X21: 24 killed, 8 survived (M1 locked row, X1 backup failure on the Encrypt path, X2 restart failure, X15 no OS volume, X16 declined restart, X19-X21 failure paths). Code defect F1: `-WhatIf` exits 1 on an OS volume with only a stray TPM protector.
- Gaps F2-F9 are for Pshelly; re-audit after the D6 fixes. Details: `reviews/contesta-audit-2026-12-12.md`.

## 2026-12-04

- Agents: consultant, Pshelly
- Onboarding: Pshelly read the README, GUIDE, CHANGELOG and script; ran PSScriptAnalyzer (5 Information, 1 Warning for `Get-WmiObject`) and the parser (clean).
- Created `agents-documentation/` and the onboarding plan; added the agent-documentation pointer to the repo-root `CLAUDE.md`.
- No code or project docs changed. Main findings: no test suite (critical), Secure Boot check likely ineffective, `-WhatIf` not honoured, data volumes left decrypted after a protector fix, unbounded decryption waits, exit code always 0.
