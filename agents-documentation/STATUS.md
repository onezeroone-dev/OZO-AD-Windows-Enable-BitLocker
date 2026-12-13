# Status: resume here

Last handoff: 2026-12-12

**Mid-cycle on 1.2.0, not released.** The human asked the consultant
(2026-12-12) to bring this script up to standard independently, deciding
questions and flagging them for review (D2). Done this session: M1 answers,
Pshelly's M2 review, PaulBlart's security review and Linny's policy answers
(`reviews/`); fix scope D3-D5; Pshelly's rewrite to plain functions and a
182-test unit suite (version 1.2.0: never decrypts, fixes protectors in
place, recovery passwords in no output stream, exit codes 0/1/3010, fixed
32-bit relaunch); PaulBlart's second read (D6: N1-N4 to fix); Contesta's
audit: **green with gaps**, 24 of 32 mutants killed, one code defect F1
(`reviews/contesta-audit-2026-12-12.md`).

## Blocker

None.

## Next steps

1. **Pshelly, one job:** fix Contesta's F1 (`-WhatIf` exits 1 on an OS volume
   with only a stray TPM protector; the "only protector" check runs before
   `ShouldProcess`, script around :805-813), write her missing tests F2-F9
   (F2 first: a D4 rule), then the D6 fixes N1-N4, each test first
   (`reviews/security-review-2-2026-12-12.md` has the tests). N1 is the big
   one: reach recovery passwords only through `Win32_EncryptableVolume` CIM.
   Unit command and counts: KNOWLEDGE.md.
2. **Contesta** re-audits after step 1 (her verdict covers 1.2.0 before D6).
3. **Commela** (M3): help block (`.SYNOPSIS`, `.OUTPUTS`, WhatIf/Confirm),
   README (title "OZ AD", example without `-SkipSecureBootCheck`), GUIDE.md
   delegation section with PaulBlart's exact wording in his second review
   (L2), alt text on every screenshot, README credits from the Contributors
   list. **Lawra:** `.COPYRIGHT` line (GPL-2.0-only, holder and years),
   `SECURITY.md` (house template, PaulBlart's three accepted-risk bullets),
   and the recovery-password advisory replacing the CHANGELOG placeholder
   (draft in PaulBlart's second review).
4. Then `merge-release` (public repo: tag v1.2.0), the human publishes with
   OZO-Publish-PowerShell 2.0.0, the consultant verifies
   (`claude/knowledge/powershell-gallery-publishing.md`). Ask the human first
   whether a lab run comes before release (step 5).
5. **Lab (only when the human asks):** the fakes' assumptions in KNOWLEDGE.md
   "Lab questions still open" (above all `-TpmProtector` on a TpmPin volume,
   `Encrypt`/`ResumeConversion`, `GetHardwareTestStatus`, real gpresult XML
   for a WMI-filtered GPO), N1 with module logging on, and the GUIDE.md
   delegation right on the lab DC (Linny). The lab client probably already
   has a vTPM and Secure Boot (Linny's policy review, item 6).

## Done but unverified

- Every behaviour rests on mocked BitLocker, TPM and Secure Boot cmdlets; no
  real run anywhere yet.

## Open questions (for the human to review)

Every DECISIONS.md entry marked "For the human to review" (D4-D6), above
all: no more decryption; TPM+PIN kept; suspended volumes left alone (Linny
would resume count-0 suspensions); exit codes 0/1/3010 (Intune platform
scripts treat 3010 as failure); 30-second `Restart-Computer` kept; version
1.2.0 versus 2.0.0; whether to tell 1.0.0/1.1.0 operators to rotate recovery
passwords.
