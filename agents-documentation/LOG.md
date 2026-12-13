# Session log

Newest first. Use 3–6 lines per session.

## 2026-12-13 (consultant, Gallery check)

The human published 1.2.0 and unlisted 1.0.0/1.1.0; the consultant verified
both (VerifyOnly, independent nupkg check, Published 1900-01-01) and, at the
human's word, published advisory GHSA-86m5-xp98-45mc.

## 2026-12-13 (consultant, release and handoff)

Agents: consultant, Contesta, Pshelly, Commela, Lawra, PaulBlart, Linny.
Audit 4 and confirming run green and sound (370); J1/J3/J4, S12; M3 docs with
Lawra's texts; Linny's delegation lab test into GUIDE; screenshot redacted.
Released v1.2.0 (PR #3, `63b100e`); advisory drafted (GHSA-86m5-xp98-45mc).
Next: the human publishes and unlists; the consultant verifies.

## 2026-12-13 (Commela, GUIDE delegation from the lab test)

- GUIDE.md step 6 onward replaced with Linny's lab-verified text (`reviews/linny-delegation-lab-2026-12-13.md`): step 6 Read shows entries, not passwords; new step 8 grants Control Access on msFVE-RecoveryPassword with the tested dsacls command; one-command alternative, Full Control / Domain Admins warning without "may", key-package note, undo command.
- New H3 *Auditing Who Reads Recovery Passwords* (and Contents entry): SACL for **Everyone** (the human's decision), one 4662 per password read; checkbox worded as "the _Read_ box for msFVE-RecoveryPassword" since the exact label is inferred. Step 3 now says screenshot 02's group isn't a dedicated one (D2).
- Docs only: H2 anchor unchanged, README/SECURITY links resolve; ASCII, CRLF, no control characters or trailing white space. No test run (no test reads GUIDE.md). CHANGELOG 1.2.0 date left for release.

## 2026-12-13 (Pshelly, HelpMessage wording)

- The four `HelpMessage` strings in the script's `Param` block now match Commela's `.PARAMETER` texts in short form ("Specifies...", "Indicates that..."). No behaviour change.
- New Structure test S12 (4 rows): each script parameter has one non-empty `HelpMessage` in that form; all 4 failed on `04b5606`. Suite 366 -> **370 passed**, 0 failed, 5.1, 230 s; PSSA 0 on 5.1 and 7.

## 2026-12-13 (Pshelly, Contesta's audit-4 gaps)

- Tests and fake only. J1: N7d (whole script, D: with only an external key, protection off, auto-unlock on: RP added and backed up, protection on, no second external key, new event, exit 0). J3: K1 rows (null and empty `VolumeKeyProtectorID`). J4: fake `Enable-BitLocker` now refuses only a second Tpm, like the CIM fake; 4 rows pin both. J5 left.
- Suite 359 -> **366 passed**, 0 failed, 5.1, 244 s; PSSA 0. Mutants L1b and K1 killed, plus both fake TPM-rule reversions.

## 2026-12-13 (Commela, M3 documentation pass)

- Lawra's texts 1-5 applied; SECURITY.md added (D12, no "Proposed" markers); README rebuilt in Support-Doctor's shape (title fixed, examples without -SkipSecureBootCheck, -RetryHardwareTest, advisory, What the script records, License, Trademarks, credits); CHANGELOG 1.2.0 row (L1-L3, D9, advisory); GUIDE.md delegation per PaulBlart (L2) and alt text on every screenshot.
- Script: help block rewritten (.DESCRIPTION 2420 characters, 4 examples) and comments brought to house style; comments and help only, code tokens identical to f9c6257. Unit suite 366 passed, 0 failed (with Pshelly's in-progress test edits).
- Open: GUIDE step 6 (Read) and event 4662 still need Linny on the lab DC; HelpMessage strings left as they were (code).

## 2026-12-13 (consultant, handoff)

Agents: consultant, Pshelly (four jobs), Contesta, Lawra.
G2-G6, Contesta audit 3 (green and sound, small gaps; mutants B1-B12: 7
killed, B1/B3/B7/B8/B9 survived, then killed by H1-H4), H6 fix (D10), Lawra's
texts, lab run (21 real runs, N1 clean, L1-L3 fixed, D11): 359. The human
approved D4-D9 (D12). Next: Contesta audits D11 tests.

## 2026-12-13 (Pshelly, first lab run on the AD lab client)

- 21 real runs on `WIN-4AEOJJVTM8K` (admin and SYSTEM, -WhatIf, -Confirm on a real console, activate, encrypt, failed hardware test, retry, data volume, resume). Facts in KNOWLEDGE.md "Lab run, 2026-12-13"; D8, D9, D10 and the CIM hypotheses hold. No checkpoint (the human's lab rule).
- Found and fixed, test first (D11, for the human to review): L1 an interrupted activation was taken for a suspension forever (new event text "C: is encrypted with a clear key and is missing its protectors; activating BitLocker protection."); L2 12 "Set Alias" What-if lines (CimCmdlets now imported with -WhatIf off); L3 -Confirm asked about every module alias on a real console (confirmation off for the imports). Fake: empty `String[]` from GetKeyProtectors, one protector per TPM type.
- N1 (PaulBlart): **not found** in events 800/4103/4104, transcripts or output after all runs; positive control: one `Get-BitLockerVolume` call logged the real password. Lawra's rotation steps work in cmd.exe.
- Suite 350 -> **359 passed**, 0 failed, 5.1; PSSA 0. Next: Commela (texts below in the report), Contesta's audit before the merge.

## 2026-12-13 (Pshelly, Contesta's H1-H8 and D10)

- D10 (consultant, for the human to review): a refused, declined, failed or simulated `-RetryHardwareTest` keeps the marker; it is replaced when `EncryptAfterHardwareTest` succeeds, removed when the OS volume is found encrypted. The early `Remove-OZOHardwareTestMarker` for a retry is gone.
- Retry event (1000) now reads: "Retrying the BitLocker hardware test, as asked; ignoring the record of the earlier test, which is replaced once the test starts again." (was "...; clearing the record of the earlier test."). The warning "Unable to clear the record of the earlier BitLocker hardware test; retrying anyway." no longer exists. Help for `-RetryHardwareTest` updated.
- Tests: H1 (H15, H16), H2 (UTC), H3 (empty value), H4 (in-process backup branch, kept), H5/H6 (H8b-H8e), H7 (H17), H8 (answer-order comments). Suite 338 -> **350 passed**, 0 failed, 5.1, 236 s; PSSA 0. Mutants B1, B3, B7, B8, B9: 5/5 killed.
- Next: lab run (Linny with Pshelly); Commela gets the new retry texts.

## 2026-12-13 (Contesta, third test audit: G1/D8 and G2-G6)

- Official run at `31375f3`: 338 passed, 0 failed, 0 skipped, exit 0, 241 s (5.1.26100.9818, Pester 6.2.0, unelevated); PSSA 0. Verdict: **green and sound, with small gaps**.
- A1-A6, A10 rerun: 7/7 killed, counts match Pshelly's. D8 mutants B1-B12: 7 killed; B1, B3 (marker for another drive), B7 (UTC), B8 (backup branch the fake can't reach), B9 (empty value) survived.
- Gaps H1-H5 for Pshelly; H6 design note for D8 (a refused retry still clears the marker). Lab list in `reviews/contesta-audit-3-2026-12-13.md`.

## 2026-12-13 (Pshelly, Contesta's G2-G6)

- G2: real `-Confirm` declines in child processes (each change wrapper returns Declined; whole-script C1-C4); N3 table rows for the FixProtectors TPM and auto-unlock steps. G3/G4: the fake refuses wrong CIM namespaces and undocumented or missing argument names. G5: S_FALSE from the AD backup names the GPO (D9, for the human to review). G6: renamed the leak tests and added positive controls (fake prints the password on request).
- Suite 294 -> **338 passed**, 0 failed, 5.1, 366 s; PSSA 0. Mutants A1-A6, A10: 7/7 survived the old suite, 7/7 killed by the new.
- Next: Contesta's third audit (G1/D8 and G2-G6); Commela gets the new D9 text.

## 2026-12-13 (consultant, independent cycle continued)

- Agents: consultant, Pshelly (F1, F2-F9, D6 N1-N4; then G1/D8), Contesta (re-audit).
- Pshelly: suite 182 -> 263, 17/17 mutants killed (Contesta's 9 survivors M1, X1, X2, X14-X16, X19-X21; her F1, P1-P6).
- Contesta's re-audit: 263/263 but G1 broken (N2 premise contradicts Microsoft's docs); her mutants A1-A10: A7, A8, A9 killed; A1-A6, A10 survived (G2-G5).
- D8 decided; Pshelly fixed G1: 294/294, G1 mutants M1-M4 (marker check off, Failed only with protectors, marker never removed, Retry ignored) all killed.
- Next: Pshelly G2-G6; Contesta third audit; Lawra then Commela; lab run on the rebuilt AD lab.

## 2026-12-12 (consultant, independent cycle)

- Agents: consultant, Pshelly (M1/M2 review, then fixes and suite), PaulBlart (security reviews 1 and 2), Linny (policy answers), Contesta (audit, entry above).
- Fix scope D3-D6 decided by the consultant on the human's behalf (D2); version 1.2.0 on development, 182 unit tests, 0 PSScriptAnalyzer findings, 59 of 67 whole-script tests fail on 1.1.0.
- Next: Pshelly fixes F1, Contesta's gaps and D6 N1-N4; Contesta re-audits; Commela and Lawra; merge-release.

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
