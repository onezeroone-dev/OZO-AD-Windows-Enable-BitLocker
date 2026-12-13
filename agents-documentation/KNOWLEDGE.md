# Knowledge

Labels: **Verified** (observed or tested, with evidence) · **Inferred**
(reasoned, not tested) · **Hypothesis** (to be tested)

## Environment and commands

- There is **no test suite** and no test command yet. Proposed: `Invoke-Pester -Path ./tests -ExcludeTagFilter Lab` from the repo root. **Verified** (2026-12-04): no tests in the repo.
- Lint: `Invoke-ScriptAnalyzer -Path . -Recurse`. On 2026-12-04 (PSScriptAnalyzer 1.25.0, PowerShell 7.6.10): 6 findings, 5 `PSAvoidTrailingWhitespace` (Information) and 1 `PSAvoidUsingWMICmdlet` (Warning, `Get-WmiObject` on line 285). **Verified**; same result 2026-12-12 (PSScriptAnalyzer 1.25.0, PowerShell 7.6.11).
- Parses cleanly in PowerShell 7.6.11 and Windows PowerShell 5.1.26100. `Test-ScriptFileInfo` passes on 5.1. **Verified** (2026-12-12).
- **Never run this script for real on the human's workstation.** It can decrypt volumes and force a restart. Live tests belong on the lab's Windows 11 client VM (`~/Git/Orchestrator/claude/labs/ozo-ad-lab.md`); Linny found the lab script creates that VM with a vTPM and Secure Boot (`reviews/linny-policy-2026-12-12.md` section 6), but whether the current VM has them is still a **Hypothesis** to check.

## Architecture and key facts

- One file, version 1.1.0, `#Requires -Version 5.1 -RunAsAdministrator`. Does **not** use the OZO modules: it carries its own `Write-OZOProvider` (event log: "One Zero One" provider, falling back to Microsoft-Windows-PowerShell event 4100) and `Get-OZOPSArgumentList`. **Verified** (read 2026-12-04).
- Flow: if running 32-bit on 64-bit Windows, re-launch in 64-bit PowerShell via `SysNative`; otherwise `OZOMain` validates (imports BitLocker and TrustedPlatformModule modules, runs `gpresult /scope computer /X` to a temp file, checks the named GPO is applied and not access-denied, Secure Boot unless `-SkipSecureBootCheck`, TPM ready), then handles the OS volume, then data volumes only if the OS volume is `FullyEncrypted`, then restarts if `-Restart`. **Verified**.
- OS volume target state: TPM protector plus a recovery password backed up to AD. Data volume target: recovery password plus auto-unlock, backed up to AD. **Verified**.
- Volume decisions use a `Switch -Wildcard` on the string "<DriveType> <VolumeType> <VolumeStatus> <ProtectionStatus>". **Verified**.
- If the OS volume is encrypted with other protectors, the script decrypts **all data volumes and the OS volume**, waiting in 60-second loops with no time limit, then re-encrypts only the OS volume; data volumes stay decrypted until a later run. **Verified** by reading (lines 95-101, 409-412) and by a stubbed run (2026-12-12, `reviews/m2-code-review-2026-12-12.md` R6).
- **Correction (2026-12-12):** the script never writes a recovery password to the event log, but Microsoft's BitLocker module does write it to the **warning stream** from `Add-BitLockerKeyProtector -RecoveryPasswordProtector` and `Enable-BitLocker`, which reaches stdout under `-File`. **Verified** by reading `BitLocker.psm1` (PaulBlart's H1 in `reviews/security-review-2026-12-12.md`; confirmed by Pshelly: `Show-BitLockerRequiredActionsInternal` calls `Write-Warning` with the password).
- Microsoft's BitLocker module is a **script module** (`C:\Windows\System32\WindowsPowerShell\v1.0\Modules\BitLocker\BitLocker.psm1`), not compiled cmdlets. Every value `Get-BitLockerVolume` returns (VolumeStatus, ProtectionStatus, KeyProtector, LockStatus) comes from `Invoke-CimMethod` on `Win32_EncryptableVolume`. **Verified** by reading (2026-12-12).
- Enum values (from `Microsoft.BitLocker.Structures.dll`): VolumeStatus `FullyDecrypted, FullyEncrypted, EncryptionInProgress, DecryptionInProgress, EncryptionSuspended, DecryptionSuspended, FullyEncryptedWipeInProgress, FullyEncryptedWipeSuspended`; ProtectionStatus `Off, On, Unknown`; VolumeType `OperatingSystem, Data`; KeyProtectorType `Unknown, Tpm, ExternalKey, RecoveryPassword, TpmPin, TpmStartupKey, TpmPinStartupKey, PublicKey, Password, TpmNetworkKey, AdAccountOrGroup`. There is no `EncryptionPaused`; it's `EncryptionSuspended`. **Verified** (2026-12-12).

## M1 answers (2026-12-12, Pshelly)

### Confirm-SecureBootUEFI

- Secure Boot **off** on a UEFI computer: returns `$false`, no error. Microsoft: "If the computer supports Secure Boot and Secure Boot is disabled, this cmdlet returns $False." https://learn.microsoft.com/powershell/module/secureboot/confirm-securebootuefi. **Verified** (docs). So the script's check (line 264), which only catches errors, passes with Secure Boot off: **Verified** by calling `EvaluateSecureBoot($false)` with a stub returning `$false` (returns True).
- Legacy BIOS or no Secure Boot support: the docs say it reports "Cmdlet not supported on this platform." **Verified** (docs). That it does so as a terminating error (`PlatformNotSupportedException`) rather than a plain message is **Inferred**; the fix must treat anything other than `$true` as "not on", and catch errors.
- Not elevated: "Unable to set proper privileges. Access was denied." It's an error of type `System.UnauthorizedAccessException`, FullyQualifiedErrorId `SetPrivilegeFailed,Microsoft.SecureBoot.Commands.ConfirmSecureBootUefiCommand`. **Verified** on this workstation, 5.1, unelevated.

### Changing protectors without decrypting

- Protectors can be added to and removed from an encrypted volume without decrypting. Microsoft's operations guide adds protectors to "a previously encrypted volume" and resets the OS drive's recovery password in place (`manage-bde -protectors -delete C: -type RecoveryPassword`, then `-add C: -RecoveryPassword`). https://learn.microsoft.com/windows/security/operating-system-security/data-protection/bitlocker/operations-guide. **Verified** (docs).
- Add-BitLockerKeyProtector documents add-new-then-remove-old: "add a protector that uses TPM, PIN, and startup key and then remove the TPM and PIN protector by using the Remove-BitLockerKeyProtector cmdlet." https://learn.microsoft.com/powershell/module/bitlocker/add-bitlockerkeyprotector. **Verified** (docs).
- **Only one TPM-type protector per volume:** "At most one key protector of type "TPM" can exist for a volume at any time"; adding another fails with `FVE_E_PROTECTOR_EXISTS` (0x80310031). https://learn.microsoft.com/windows/win32/secprov/protectkeywithtpm-win32-encryptablevolume. **Verified** (docs, WMI method). Whether the cmdlet's `-TpmProtector` on a `TpmPin` volume fails or replaces is a **Hypothesis** (lab test). Safe order for TpmPin to Tpm: make sure a recovery password exists and is backed up, remove `TpmPin`, add `Tpm` (the recovery password protects the volume between the two calls).
- Deleting the last protector of an encrypted volume fails with `FVE_E_KEY_REQUIRED` unless protectors are disabled first; Microsoft's `Remove-BitLockerKeyProtector` does exactly that (calls `DisableKeyProtectors`, leaving a clear key) when it hits that error. https://learn.microsoft.com/windows/win32/secprov/deletekeyprotector-win32-encryptablevolume; module source lines 2169-2297. **Verified** (docs and source). So the fix must never remove the last protector of an encrypted volume.
- A protector used for auto-unlock can't be deleted (`FVE_E_VOLUME_BOUND_ALREADY`), and the OS volume can't be decrypted while it holds auto-unlock keys for data volumes ("the cmdlet does not proceed"; `Clear-BitLockerAutoUnlock`). https://learn.microsoft.com/powershell/module/bitlocker/disable-bitlocker. **Verified** (docs). Whether decrypting the data volumes first (as the script does) clears those keys is a **Hypothesis**; if it doesn't, the script's OS decrypt fails and it carries on regardless (review MF2).
- A suspended volume and a device-encryption volume awaiting activation both look like `FullyEncrypted` with `ProtectionStatus Off`: suspension "makes the encryption key available in the clear" (https://learn.microsoft.com/powershell/module/bitlocker/suspend-bitlocker), and device encryption starts "with a clear key that is the equivalent of standard BitLocker suspended state" (https://learn.microsoft.com/windows/security/operating-system-security/data-protection/bitlocker/). **Verified** (docs). The script decrypts both: **Verified** by a stubbed run (review R6).

### State table (now and proposed)

The test plan for the rewrite. "Proposed" is Pshelly's recommendation in `reviews/m2-code-review-2026-12-12.md`; rows marked (Q) wait for the consultant's or the human's decision. All "now" rows are **Verified** by reading lines 83-173; R6 and R7 also by stubbed runs.

OS volume (DriveType `Fixed`):

| VolumeStatus | Protection | Protectors | Now | Proposed |
|---|---|---|---|---|
| FullyDecrypted | Off | none, RP only, or anything without Tpm+RP | Remove Tpm and RP protectors, add RP, back up, `Enable-BitLocker -TpmProtector`; failures logged, exit 0 | Same steps, each checked; restart needed: exit 3010, or restart when `-Restart` |
| FullyDecrypted | Off | Tpm + RP | "pending reboot", skip; exit 0 | Same; exit 3010, or restart when `-Restart` |
| FullyEncrypted | On | Tpm + RP | skip; exit 0 | skip, optionally back up the RPs again (Q); exit 0 |
| FullyEncrypted | On | other (TpmPin+RP, RP only, Tpm only, ...) | decrypt every data volume and the OS volume, unbounded waits, re-encrypt OS only | fix in place: add RP if missing, back up all RPs, swap the TPM-type protector for Tpm, remove extras; never decrypt (Q) |
| FullyEncrypted | Off | protectors present (suspended) | decrypt everything | leave alone, warn; exit 0 (Q) |
| FullyEncrypted | Off | none (clear key, device encryption) | decrypt everything | activate: add RP, back up, add Tpm, `Resume-BitLocker`; exit 0 |
| EncryptionInProgress | any | any | "meets no criteria (likely already encrypted...)"; data volumes skipped | log progress; fix protectors in place if wrong; exit 0 |
| EncryptionSuspended | any | any | as above | resume encryption (method to confirm in the lab); exit 0 |
| DecryptionInProgress, DecryptionSuspended | any | any | as above | warn, change nothing; exit 1 |
| FullyEncryptedWipe* | any | any | as above | treat as FullyEncrypted |
| any | Unknown, or locked | any | default or a failed call | skip; exit 1 |

Data volume (only when the OS volume is `FullyEncrypted`, now and proposed):

| VolumeStatus | Protection | Protectors | Now | Proposed |
|---|---|---|---|---|
| FullyDecrypted | Off | any | remove RPs, `Enable-BitLocker -RecoveryPasswordProtector`, auto-unlock, back up; backup failure: decrypt again | same, each checked; exit 0 or 1 |
| FullyEncrypted | On | has RP | skip | ensure auto-unlock, back up again (Q) |
| FullyEncrypted | On | no RP | decrypt (unbounded wait), re-encrypt | add RP in place, back up, auto-unlock |
| FullyEncrypted | Off | any | decrypt, re-encrypt | as the OS rows for Off |
| in progress, suspended, wipe, locked | | | default | as the OS rows |
| Removable DriveType | | | skip | skip |

Deployment tools: Intune platform scripts time out after 30 minutes, retry three times on failure, and run **32-bit by default**, so the relaunch is the usual Intune path. **Verified** (https://learn.microsoft.com/intune/intune-service/apps/powershell-scripts). Other tools: Linny's review, section 3.

## Pitfalls and fixes

- Secure Boot check (line 264) passes with Secure Boot off. **Verified** (see M1 answers).
- `SupportsShouldProcess` declared (line 39), `ShouldProcess` never called. **Verified**. `-WhatIf` from `& script -WhatIf` (or the installed script name at a prompt) does **not** reach the BitLocker module's functions, so they really run; from `powershell.exe -File script -WhatIf` it does (5.1 sets a global `$WhatIfPreference`), and then the module's internal `Invoke-CimMethod` reads return nothing too. **Verified** on 5.1 with a fake script module (2026-12-12); that real `Get-BitLockerVolume` then goes blind is **Inferred** from its source.
- `RemoveRecoveryPasswordProtector` (line 458) has no `Try` or `-ErrorAction Stop` and always returns `$true`, logging "Removed" after a failure. **Verified** (stubbed repro R3).
- `BackupKeyProtector` returns the result of the **last** protector only (lines 492-503). **Verified** (stubbed repro R2).
- Line 385 logs `$_` outside a `Catch`, so the "error message" is empty or unrelated. **Verified**.
- `Get-WmiObject` (line 285) doesn't exist in PowerShell 7. Moot now: the target is 5.1 only (consultant, 2026-12-12), but use `Get-CimInstance` anyway. **Verified** (rule finding).
- `gpresult` exit code isn't checked (line 213), and a failed XML read only warns. **Verified**.
- The script always exits 0; a deployment tool can't tell success from failure. The 32-bit re-launch also discards the child's exit code. **Verified** (stubbed run R5: GPO not applied, exit 0).
- The relaunch quotes `-GPOName` naively: a value ending in `\` swallows the switches after it, and embedded quotes are dropped. **Verified** on 5.1 (review R8).
- `-Restart` restarts even when nothing was changed. **Verified** (stubbed run R7).
- The script's own `Write-OZOProvider` wins over OZOLogger's function of the same name, in the script body and in class methods, and leaves the module's function untouched afterwards. **Verified** on 5.1 (2026-12-12). No conflict; keep a local copy (a SYSTEM deployment script shouldn't depend on a module install), modelled on OZO-Windows-Event-Log-Provider-Setup's.

## Developed expertise

- `Enable-BitLocker -TpmProtector` on the OS volume only takes effect after a restart (hardware test), which is why the script treats "FullyDecrypted, Off, with TPM and RecoveryPassword protectors" as "pending reboot". **Inferred** from the code's own comments and BitLocker behaviour; the Enable-BitLocker page confirms a hardware test runs unless `-SkipHardwareTest`, but doesn't describe the states.

## Hypotheses to test

- Lab: whether `-TpmProtector` on a `TpmPin` volume fails or replaces; whether decrypting data volumes clears the OS volume's auto-unlock keys; the lab VM's TPM and Secure Boot support; what `Get-BitLockerVolume` returns under a global `$WhatIfPreference`; whether a repeat `Backup-BitLockerKeyProtector` of the same protector adds another AD object.
