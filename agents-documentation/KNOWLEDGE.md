# Knowledge

Labels: **Verified** (observed or tested, with evidence) · **Inferred**
(reasoned, not tested) · **Hypothesis** (to be tested)

## Environment and commands

- There is **no test suite** and no test command yet. Proposed: `Invoke-Pester -Path ./tests -ExcludeTagFilter Lab` from the repo root. **Verified** (2026-12-04): no tests in the repo.
- Lint: `Invoke-ScriptAnalyzer -Path . -Recurse`. On 2026-12-04 (PSScriptAnalyzer 1.25.0, PowerShell 7.6.10): 6 findings, 5 `PSAvoidTrailingWhitespace` (Information) and 1 `PSAvoidUsingWMICmdlet` (Warning, `Get-WmiObject` on line 285). **Verified**.
- Parses cleanly in PowerShell 7.6.10. **Verified** (2026-12-04).
- **Never run this script for real on the human's workstation.** It can decrypt volumes and force a restart. Live tests belong on the lab's Windows 11 client VM (`~/Git/Orchestrator/claude/labs/ozo-ad-lab.md`); whether a Hyper-V VM has a usable virtual TPM and Secure Boot there is a **Hypothesis** to check.

## Architecture and key facts

- One file, version 1.1.0, `#Requires -Version 5.1 -RunAsAdministrator`. Does **not** use the OZO modules: it carries its own `Write-OZOProvider` (event log: "One Zero One" provider, falling back to Microsoft-Windows-PowerShell event 4100) and `Get-OZOPSArgumentList`. **Verified** (read 2026-12-04).
- Flow: if running 32-bit on 64-bit Windows, re-launch in 64-bit PowerShell via `SysNative`; otherwise `OZOMain` validates (imports BitLocker and TrustedPlatformModule modules, runs `gpresult /scope computer /X` to a temp file, checks the named GPO is applied and not access-denied, Secure Boot unless `-SkipSecureBootCheck`, TPM ready), then handles the OS volume, then data volumes only if the OS volume is `FullyEncrypted`, then restarts if `-Restart`. **Verified**.
- OS volume target state: TPM protector plus a recovery password backed up to AD. Data volume target: recovery password plus auto-unlock, backed up to AD. **Verified**.
- Volume decisions use a `Switch -Wildcard` on the string "<DriveType> <VolumeType> <VolumeStatus> <ProtectionStatus>". **Verified**.
- If the OS volume is encrypted with other protectors, the script decrypts **all data volumes and the OS volume**, waiting in 60-second loops with no time limit, then re-encrypts only the OS volume; data volumes stay decrypted until a later run. **Verified** by reading (lines 95-101, 409-412).
- Recovery passwords are never written to the log. **Verified** by reading (only key protector IDs and mount points are logged).

## Pitfalls and fixes

- Secure Boot check (line 264) relies on `Confirm-SecureBootUEFI` throwing. **Hypothesis** (strong): on a UEFI machine with Secure Boot off it returns `$false` without throwing, so the check passes. Confirm in Microsoft's docs, then test with a mock returning `$false`.
- `SupportsShouldProcess` declared (line 39), `ShouldProcess` never called. **Verified**.
- `RemoveRecoveryPasswordProtector` (line 458) has no `Try` or `-ErrorAction Stop` and always returns `$true`. **Verified**.
- `BackupKeyProtector` returns the result of the **last** protector only (lines 492-503). **Verified**.
- Line 385 logs `$_` outside a `Catch`, so the "error message" is empty or unrelated. **Verified**.
- `Get-WmiObject` (line 285) doesn't exist in PowerShell 7; `#Requires -Version 5.1` allows 7. **Verified** (rule finding); whether the script is ever run on 7 is unknown.
- `gpresult` exit code isn't checked (line 213), and a failed XML read only warns. **Verified**.
- The script always exits 0; a deployment tool can't tell success from failure. The 32-bit re-launch also discards the child's exit code. **Verified**.

## Developed expertise

- `Enable-BitLocker -TpmProtector` on the OS volume only takes effect after a restart (hardware test), which is why the script treats "FullyDecrypted, Off, with TPM and RecoveryPassword protectors" as "pending reboot". **Inferred** from the code's own comments and BitLocker behaviour.

## Hypotheses to test

- The Secure Boot hypothesis above; whether `-WhatIf` reaches `Enable-BitLocker`/`Disable-BitLocker` from inside class methods; the lab VM's TPM and Secure Boot support.
- Noticed by Pshelly during the OZOLogger review (2026-12-07): the script
  defines its own `Write-OZOProvider` (around line 548), which shadows the
  OZOLogger module's function of the same name. Check whether that's
  intended; OZOLogger 1.2.0 will restore the module function's caller-name
  behaviour (OZOLogger F1).
