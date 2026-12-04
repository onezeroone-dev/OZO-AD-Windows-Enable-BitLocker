# OZO AD Windows Enable BitLocker: onboarding plan (variant 1)

Author: Pshelly, 2026-12-04. Status: draft, awaiting the human's approval.

The script runs on endpoints, as SYSTEM through a deployment tool or by an
administrator, and can encrypt, decrypt and restart. That raises the bar:
every behaviour change must be proven by a mocked test first, and live runs
happen only on the lab client VM. Existing deployment command lines
(`-GPOName`, `-Restart`, `-SkipSecureBootCheck`) must keep working.

## 1. Read and understand the project (M1)

Read in this order:

1. `README.md`, then `GUIDE.md`: the operator's view.
2. `ozo-ad-windows-enable-bitlocker.ps1`: the main block at the bottom (32-bit
   re-launch), then `OZOMain` (validation chain and the two volume switches),
   then `OZOBLVolume` (enable, disable, protector add/remove/backup).
3. Microsoft's references for `Confirm-SecureBootUEFI`, `Get-Tpm`,
   `Get-BitLockerVolume`, `Enable-BitLocker`, `Disable-BitLocker`,
   `Add-/Remove-/Backup-BitLockerKeyProtector`, `Enable-BitLockerAutoUnlock`,
   and the BitLocker GPO settings linked from GUIDE.md.

Questions to answer and record in KNOWLEDGE.md:

- Build a state table: for each (VolumeType, VolumeStatus, ProtectionStatus,
  protectors) combination, what does the script do? Include
  `EncryptionInProgress`, `DecryptionInProgress` and `EncryptionPaused`,
  which currently fall to "meets no criteria". This table is the test plan.
- Does `Confirm-SecureBootUEFI` return `$false` or throw when Secure Boot is
  off on UEFI hardware? On legacy BIOS?
- Does the BitLocker GPO "store recovery information in AD before enabling"
  setting make `Backup-BitLockerKeyProtector` redundant or required?
- What timeouts do Intune and Tanium apply to scripts, given decryption waits
  with no limit?
- What does a TPM+PIN or TPM+startup-key machine look like to this script, and
  is decrypting it intended?

## 2. Initial code review by Pshelly (M2)

Scope: the script, its help and `PSScriptInfo`. GUIDE.md only for accuracy.

What I'll run: `Invoke-ScriptAnalyzer -Path . -Recurse` (baseline 2026-12-04:
5 Information, 1 Warning), the parser on 5.1 and 7, `Test-ScriptFileInfo`.
Manual checks: `ShouldProcess` and `ConfirmImpact`, error handling on every
destructive call, return values that hide partial failure, exit codes for
deployment tools, unbounded loops, the 32-bit re-launch (argument quoting,
exit code), 5.1 versus 7, and what happens when the machine is mid-encryption.

Findings from the first read, to confirm:

**Must fix**

- `ozo-ad-windows-enable-bitlocker.ps1:264`: the Secure Boot check catches
  exceptions but ignores a `$false` return, so it likely passes with Secure
  Boot off. Fix: test the returned value as well.
- `:39`: `SupportsShouldProcess` without any `ShouldProcess`. A script that
  decrypts disks and calls `Restart-Computer -Force` must honour `-WhatIf` and
  `-Confirm` (`ConfirmImpact = 'High'`, with `-Confirm:$false` the documented
  way to run unattended, keeping existing command lines working).
- `:95-101` and `:106-112`: fixing the OS volume's protectors decrypts every
  data volume and leaves them decrypted; the OS volume is fully decrypted
  first, leaving the machine unprotected for hours. At minimum, protectors
  can usually be changed without decrypting (add the new protector, back it
  up, then remove the old). Needs Linny's view before redesign.
- `:409-412`: decryption wait loop has no timeout.
- `:458`: `Remove-BitLockerKeyProtector` without error handling; the method
  always reports success.
- `:492-503`: backup result reflects only the last protector.
- Exit code always 0 (and the 32-bit re-launch drops the child's code), so
  Intune reports success on failure.

**Should fix**

- `:285`: `Get-WmiObject` to `Get-CimInstance` (works on 5.1 and 7).
- `:385`: `$_` used outside `Catch`.
- `:213`: `gpresult` exit code unchecked.
- `:65`: the drive-letter test works by accident of operator precedence
  (`-Split(":")[0]`); rewrite clearly.
- `:576`: the event-log fallback can itself throw unhandled.
- No `.SYNOPSIS`; no `Set-StrictMode`.

**Consider**

- A `-Restart` grace period that warns logged-on users, instead of a silent
  30-second sleep and `-Force`.

## 3. Comments and documentation pass with Commela (M3)

Commela should look at:

- Comments against the OZO house style; the empty `# METHODS:` label on
  line 343; "automagic".
- Help: add `.SYNOPSIS`; describe the destructive cases (decryption, restart)
  plainly in `.DESCRIPTION` and the README.
- README: title typo "OZ AD"; release link to `OZO-Windows-Enable-BitLocker`
  (old or wrong repo name); "if `off`" wording; exit-code documentation once
  exit codes exist; a credits section.
- GUIDE.md accessibility: every `<img>` lacks `alt` text, and the `.\` image
  paths use Windows separators; also check heading structure.

## 4. Automated test suite (M4)

**CRITICAL finding: there is no automated test suite.** Per the global
testing standard this stays with the critical findings until fixed.

Proposed Pester 5+ suite (Pester 6.2.0 is on the workstation):

- `tests/Unit/`: runs anywhere, **no real BitLocker call ever**. Mock
  `Get-BitLockerVolume`, `Get-Volume`, `Enable-BitLocker`, `Disable-BitLocker`,
  the key-protector cmdlets, `Enable-BitLockerAutoUnlock`, `Get-Tpm`,
  `Get-CimInstance`/`Get-WmiObject`, `Confirm-SecureBootUEFI`, `Start-Process`
  (gpresult), `Get-Content` (RSoP XML fixtures), `Restart-Computer`,
  `Start-Sleep` and `New-WinEvent`. Cases come from the M1 state table:
  - each volume state leads to the expected calls and no others;
  - Secure Boot off (returns `$false`), not UEFI (throws), skipped;
  - TPM 1.2 and 2.0, not ready, missing;
  - GPO applied, missing, access denied, gpresult failure;
  - backup to AD fails, so the data volume is decrypted again;
  - `-WhatIf` performs no changes; `-Restart` calls `Restart-Computer` once;
  - the 32-bit re-launch builds the right argument list (pure function, easy
    to test: `Get-OZOPSArgumentList`).
- Each must-fix bug gets a test that fails on the current code first.
- `tests/Lab/` tagged `Lab`: run on the lab's Windows 11 client VM
  (`~/Git/Orchestrator/claude/labs/ozo-ad-lab.md`) with a test GPO on the lab
  DC; check the recovery password reaches the computer object. First confirm
  the VM has a virtual TPM and Secure Boot. Excluded by default. Not started
  for this onboarding.

## Teammates

- **Linny**: the policy questions: should the script ever decrypt a working,
  differently-protected machine; protector changes without decryption; how
  the BitLocker GPO and AD backup should be set; deployment-tool timeouts and
  restart etiquette. Also enabling a virtual TPM on the lab client VM.
- **PaulBlart**: the security posture: Secure Boot bypass, windows of
  unencrypted disks, recovery-information delegation advice in GUIDE.md, and
  `-ExecutionPolicy Bypass` in the documented deployment command.
- **Commela**: M3, including accessibility of GUIDE.md.
- **Contesta**: runs and audits the suite once it's meant to be complete.
