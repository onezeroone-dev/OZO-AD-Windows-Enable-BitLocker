# Status: resume here

Last handoff: 2026-12-13

**Mid-cycle on 1.2.0, not released.** The human asked the consultant to work
independently (D2), deciding questions and flagging them for review, favouring
fixing now. On 2026-12-13: Pshelly fixed Contesta's F1, wrote her gaps F2-F9
and made PaulBlart's D6 fixes N1-N4 (every BitLocker read and change now goes
through `Win32_EncryptableVolume` CIM; D7 lists what operators see).
Contesta's re-audit (`reviews/contesta-audit-2-2026-12-13.md`) found **G1,
broken**: after a failed hardware test Windows removes every protector, so the
N2 fix still restarted and re-added recovery passwords on every run. Fixed the
same day (D8): the status is read first, a registry marker remembers a started
test across the restart, and `-RetryHardwareTest` opts back in. Unit suite
**294 passed, 0 failed** on 5.1 (Pshelly, 2026-12-13, 187 s; PSSA 0; 4 of 4
G1 mutants killed). Contesta hasn't audited the G1 change yet. Later the
same day Pshelly closed Contesta's G2-G6 (step 1 below): suite **338 passed,
0 failed** on 5.1 (366 s; PSSA 0); her A1-A6 and A10 all survived the old
suite and are all killed now. G5 changed the S_FALSE backup error (D9, for
the human to review). Contesta's third audit (step 2, done): **green and sound,
with small gaps** (H1-H8; 5 of her 12 D8 mutants survived). Pshelly closed
them the same day: suite **350 passed, 0 failed** on 5.1 (236 s; PSSA 0),
B1, B3, B7, B8, B9 all killed, and D10 (for the human to review): a refused
or declined `-RetryHardwareTest` keeps the hardware-test marker. **First lab
run done (Pshelly, 2026-12-13):** 21 real runs on the AD lab client; D8, D9,
D10 and the CIM assumptions hold; N1 not found; three bugs found and fixed
(D11, for the human to review); suite **359 passed, 0 failed** on 5.1, PSSA 0.

## Blocker

None.

## Next steps

1. **Done (2026-12-13, Pshelly):** 44 new tests (Functions 163 -> 201,
   Script 91 -> 97), suite 338/338, mutants A1-A6 and A10 7 of 7 killed (all
   7 survived the old suite); D9 for the S_FALSE message. Was: Contesta's G2-G6 from
   `reviews/contesta-audit-2-2026-12-13.md`, each test first: G2 wrapper and
   FixProtectors decline tests (her mutants A1, A2, A3, A10 survived); G3 fake
   refuses a wrong CIM namespace (A4); G4 fake checks argument names (A5); G5
   AD backup returning S_FALSE (1) gives exit 1 with a message naming the GPO
   as the likely cause (A6); G6 rename or give a real positive control to
   `Functions.Tests.ps1` ~:274-283 and `Script.Tests.ps1` ~:366-377. Re-check
   A1-A6 and A10 in temp copies. Unit command: KNOWLEDGE.md.
2. **Done (2026-12-13):** Contesta's third audit (`reviews/contesta-audit-3-2026-12-13.md`):
   green and sound, with small gaps, 338/338. Pshelly then closed H1-H8 (H9
   needs nothing): 12 new tests, suite 350/350, B1, B3, B7, B8, B9 killed; H6
   became D10. These tests aren't audited by Contesta yet; her next official
   run (before the merge) covers them.
3. **Commela** (M3): help block (`.SYNOPSIS`, `.OUTPUTS`, WhatIf/Confirm,
   `.PARAMETER RetryHardwareTest` (reworded for D10), the retry event (D10,
   LOG.md), the two HardwareTestFailed messages, the
   long CHANGELOG 1.2.0 row), README (title "OZ AD", example without
   `-SkipSecureBootCheck`, `-RetryHardwareTest`, hardware-test exit 1, "no
   BitLocker module commands"), GUIDE.md delegation section with PaulBlart's
   wording (second review, L2), screenshot alt text, credits from
   Contributors. **Lawra first** (exact texts for Commela, as done for
   OZO-Windows-Support-Doctor on 2026-12-13): `.COPYRIGHT` and `.NOTES` GPL
   notice, README License and Trademarks sections, `SECURITY.md` (PaulBlart's
   accepted-risk bullets; he says the third can go now N1 is fixed), and the
   recovery-password advisory replacing the CHANGELOG placeholder.
4. **Done (2026-12-13, Pshelly):** the lab run (KNOWLEDGE.md "Lab run,
   2026-12-13", D11). Still open: the GUIDE.md delegation right on the DC,
   gpresult XML for a WMI-filtered and an invalid GPO, a real `-Restart` run.
   Commela's step 3 now also has the D11 texts (event text, help lines) and
   N1's outcome (the R1 claim can stay). Was: **Lab run (the human allowed the AD lab, 2026-12-13).** The AD lab was being
   rebuilt from 2026-12-13 by the OZO Lab session; the new client has Secure
   Boot and a vTPM. Check `claude/global-projects/ozo-lab/STATUS.md` or ask
   that session it's usable before starting. **Next.** Linny with Pshelly:
   Contesta's third audit, "For the lab run" items 1-6 (supersedes and
   includes her second audit's list), and the second audit's ("For a lab run": real post-failure state and after
   one more restart, GetKeyProtectors on a never-encrypted volume,
   ProtectKeyWithTPM next to TpmPin, EncryptAfterHardwareTest without
   PrepareVolumeEx, S_FALSE backup, unknown CIM argument names,
   Encrypt/ResumeConversion), the marker key written and removed as SYSTEM,
   KNOWLEDGE.md "Lab questions still open", and PaulBlart's N1 check (module
   logging on, search the logs for the real recovery password). Then the
   GUIDE.md delegation right on the DC.
5. Then ask the human, and `merge-release` (public: tag v1.2.0); the human
   publishes with OZO-Publish-PowerShell 2.0.0; the consultant verifies
   (`claude/knowledge/powershell-gallery-publishing.md`).

## Done but unverified

- The lab run (2026-12-13) covered activation, encryption, a failed hardware
  test and retry, data volumes, -WhatIf, -Confirm and SYSTEM. Not run for
  real: `-Restart`, TPM+PIN through the whole script, the 32-bit relaunch,
  WMI-filtered or invalid GPOs. The D11 tests aren't audited by Contesta yet.

## Open questions (for the human to review)

DECISIONS.md D4-D10 ("For the human to review"), above all: no more
decryption; TPM+PIN kept; suspended volumes left alone; exit codes 0/1/3010
(Intune treats 3010 as failure); 30-second restart kept; 1.2.0 versus 2.0.0;
telling 1.0.0/1.1.0 operators to rotate recovery passwords; D7 (a declined
step stops that volume; error texts now quote CIM return codes); D8 (a failed
hardware test stops for good until `-RetryHardwareTest`; a registry marker
under `HKLM:\SOFTWARE\OneZeroOne\`); D9 (the S_FALSE backup error names the
GPO); D10 (a refused or declined retry keeps the marker); D11 (lab fixes: an
interrupted activation is activated, not left as suspended; no alias prompts
or What-if lines from module imports).
