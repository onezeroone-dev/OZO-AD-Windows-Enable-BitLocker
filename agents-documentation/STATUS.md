# Status: resume here

Last handoff: 2026-12-04

The project is in **onboarding**: agents have read it for the first time and set up this folder. No code or project docs have been changed. This script **encrypts and decrypts disks and can force a restart**, so mistakes cost data access or leave machines unprotected. A first read found that the Secure Boot check likely passes when Secure Boot is off, that `-WhatIf` is accepted but not honoured, that some volumes are decrypted and left decrypted until a later run, and that there is **no automated test suite** (critical under the global testing standard).

## Blocker

None.

## Next steps

1. Read [plans/ozo-ad-windows-enable-bitlocker-onboarding-plan-1.md](plans/ozo-ad-windows-enable-bitlocker-onboarding-plan-1.md) and confirm its scope with the human.
2. M1: answer the plan's section 1 questions, starting with what `Confirm-SecureBootUEFI` returns versus throws (Microsoft docs), and record them in KNOWLEDGE.md.
3. M2: Pshelly's code review (plan section 2). Then ask Linny about the decrypt-and-re-encrypt policy and PaulBlart about the security posture (plan "Teammates").
4. M4 alongside M2: the Pester suite (plan section 4), with every BitLocker, TPM and Secure Boot cmdlet mocked. Live tests only on the lab client VM, never the workstation.
5. M3: Commela's documentation pass, including alt text on GUIDE.md's screenshots.

## Done but unverified

- Nothing changed in code. The defects in the plan were found by reading only; none has been reproduced.

## Open questions

- Is decrypting a volume protected by other protectors (for example TPM+PIN) the intended behaviour, or should the script stop and report?
- Which deployment tool runs it in practice, and what timeout does it apply? (Decryption waits can last hours.)
- The README's release link points at `OZO-Windows-Enable-BitLocker`, not this repo's name. Was the repo renamed?
