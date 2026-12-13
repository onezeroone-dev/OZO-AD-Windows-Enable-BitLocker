# Plan

## Goal

The script is understood, reviewed (with server-administration and security input, since it encrypts, decrypts and restarts endpoints), fixed where needed, documented to the One Zero One (OZO) house style, and covered by a Pester suite that runs on a workstation with every BitLocker, TPM, Secure Boot and event-log call mocked, plus lab-only tests on a disposable VM, so it can be released with confidence and without breaking existing deployment commands.

## Milestones

Legend: `[x]` done · `[~]` in progress · `[ ]` pending · `[-]` dropped

- [x] **M1: Understand the project**: behaviour per volume state recorded in KNOWLEDGE.md ("M1 answers", state tables). Done 2026-12-12. Plan: [plans/ozo-ad-windows-enable-bitlocker-onboarding-plan-1.md](plans/ozo-ad-windows-enable-bitlocker-onboarding-plan-1.md), section 1.
- [x] **M2: Initial code review**: done 2026-12-12: [reviews/m2-code-review-2026-12-12.md](reviews/m2-code-review-2026-12-12.md) (Pshelly), [reviews/security-review-2026-12-12.md](reviews/security-review-2026-12-12.md) (PaulBlart), [reviews/linny-policy-2026-12-12.md](reviews/linny-policy-2026-12-12.md) (Linny). Fix scope and behaviour: DECISIONS.md D4. Fixes landed in version 1.2.0 (2026-12-12, Pshelly) with the tests below.
- [ ] **M3: Comments and documentation pass with Commela**: plan section 3.
- [~] **M4: Automated test suite**: unit suite written with the 1.2.0 fixes (2026-12-12, Pshelly): `Tests/Invoke-UnitTests.ps1`, counts in KNOWLEDGE.md. Contesta audited twice (2026-12-12 green with gaps; 2026-12-13 G1 broken, fixed in D8; suite 294). Still to do: G2-G6, a third audit; a lab (Integration) test set on the lab client, with Linny's checks (KNOWLEDGE.md "Lab questions still open"). Plan section 4.

## Plan variants

| Plan file | Status | Notes |
|---|---|---|
| `plans/ozo-ad-windows-enable-bitlocker-onboarding-plan-1.md` | Selected | Written by Pshelly 2026-12-04; approved by the human 2026-12-12 (DECISIONS.md D2). |
