# Knowledge

Labels: **Verified** (observed or tested, with evidence) · **Inferred**
(reasoned, not tested) · **Hypothesis** (to be tested)

## Environment and commands

- **Unit tests** (Windows PowerShell 5.1, Pester 5.5+, unelevated; the runner refuses elevation and PowerShell 7):
  `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Tests\Invoke-UnitTests.ps1`
  From an agent's Bash tool: `env -u PSModulePath powershell.exe -NoProfile -ExecutionPolicy Bypass -File '.\Tests\Invoke-UnitTests.ps1'`.
  Result 2026-12-12 (version 1.2.0, Pester 6.2.0, 5.1.26100): see "Verified runs" below. Takes about 7 minutes (most tests start a child `powershell.exe`). The runner refuses PowerShell 7, so there is no 7 run; `File.Tests.ps1` checks that the script parses in 7.
- **Old-code check:** `... -File .\Tests\Invoke-UnitTests.ps1 -ScriptPath <copy of 1.1.0>` runs only `Script.Tests.ps1` and `Structure.Tests.ps1` against that copy. Get the copy with `git show 61b4947:ozo-ad-windows-enable-bitlocker.ps1 > %TEMP%\ozo-bl-110\ozo-ad-windows-enable-bitlocker.ps1` (keep the file name). Expect failures.
- **Lint:** `Invoke-ScriptAnalyzer -Path . -Recurse -Settings .\PSScriptAnalyzerSettings.psd1` (Warning and Error only); Information separately with `-Severity Information`. `File.Tests.ps1` also runs it on the script.
- **Test layout:** `Tests/Unit/File.Tests.ps1` (file, contract, help, lint, fake coverage), `Structure.Tests.ps1` (AST: no `Disable-BitLocker`/`Suspend-BitLocker`/`Clear-BitLockerAutoUnlock`, no While/Do/For loop, every BitLocker change behind `ShouldProcess` with `-WhatIf:$false -Confirm:$false -WarningAction SilentlyContinue -ErrorAction Stop` in a `Try`), `Functions.Tests.ps1` (functions loaded by AST, in-process), `Script.Tests.ps1` (stubbed sandbox copy in a child `powershell.exe`, exit codes, `-WhatIf` both ways, recovery passwords in no stream, W64 relaunch from SysWOW64). `Tests/Support/FakeBitLocker/FakeBitLocker.psm1` fakes every BitLocker, Storage, TPM, Secure Boot, CIM, event-log, sleep and restart command, including `Win32_EncryptableVolume` and `Win32_Volume` with Windows' numbers (changing methods recorded as `Invoke-CimMethod C: Method [ID]`; `Fail["Invoke-CimMethod-<Method>"]` makes one return 0x80310000), and records in `SecretReads` every time a recovery password would enter PowerShell (the BitLocker cmdlet fakes, `GetKeyProtectorNumericalPassword`), for the N1 tests; it is a **script module** like Microsoft's BitLocker module, so `-WhatIf` reaches it the same way. The fake machine is a CliXml file named by `OZO_BL_MACHINE` (must be under TEMP), shared by the test and its child process; every change is appended to `Calls`, every event to `Events`. No Integration (lab) test file yet.
- Version 1.1.0 parsed cleanly in PowerShell 7.6.11 and Windows PowerShell 5.1.26100, and `Test-ScriptFileInfo` passed on 5.1. **Verified** (2026-12-12).
- **Never run this script for real on the human's workstation.** It can decrypt volumes and force a restart. Live tests belong on the lab's Windows 11 client VM (`~/Git/Orchestrator/claude/labs/ozo-ad-lab.md`); Linny found the lab script creates that VM with a vTPM and Secure Boot (`reviews/linny-policy-2026-12-12.md` section 6), but whether the current VM has them is still a **Hypothesis** to check.

### Verified runs (2026-12-12, Pshelly, workstation, unelevated)

| Run | Command | Result |
|---|---|---|
| Unit suite, 1.2.0 before D6 | `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Tests\Invoke-UnitTests.ps1` (5.1.26100, Pester 6.2.0) | 182 passed, 0 failed, 0 skipped, exit 0 (about 4.7 minutes) |
| Unit suite, 1.2.0 with F1, F2-F9 and D6 N1-N4 (2026-12-13) | same (5.1.26100.9818, Pester 6.2.0) | **263 passed**, 0 failed, 0 skipped, exit 0 (File 10, Functions 145, Script 79, Structure 29; 406 s) |
| Old-code check, 1.1.0, D6 cycle (2026-12-13) | same with `-ScriptPath %TEMP%\ozo-bl-110\...` | 108 run: **94 failed**, 14 passed, runner exit 94. The 14 that pass aren't bug proofs: the 8 listed above, plus S1b x4 (1.1.0 had no WMI route to decrypting either) and S6b Resume-BitLocker, S6c (1.1.0 never called them) |
| Mutants, D6 cycle (2026-12-13) | copies under `%TEMP%\pshelly-bl\mut\<ID>`, filtered runs | 17 of 17 killed: Contesta's M1, X1, X2, X14, X15, X16, X19, X20, X21 (all survived her audit) and new F1, P1-P6 (hardware test failed/none, Declined not stopping, `GetKeyProtectorNumericalPassword` allowed, strays removed with a recovery password, modules by name) |
| Pre-D6 check (2026-12-13) | Script, Structure and Functions tests against the script after F1, before D6 | the N1 tests (K1-K8, S5b, S5c, S6b x7, the wrapper and snapshot tests), N2 (H1-H4, table rows), N3 (8 declined cases), N4 and F8 (S5: `Restart-Computer` without `-WhatIf:$false`) fail; H4 only on the call names |
| Old-code check, 1.1.0 | same with `-ScriptPath %TEMP%\ozo-bl-110\ozo-ad-windows-enable-bitlocker.ps1` | 67 run: **59 failed**, 8 passed, runner exit 59. The 8 that pass on 1.1.0 aren't bug proofs: S1 for Suspend-BitLocker, Clear-BitLockerAutoUnlock, Disable-BitLockerAutoUnlock and Lock-BitLocker (1.1.0 never called them either), E2 (`-Restart` after enabling, 1.1.0's behaviour kept), P2 (`-SkipSecureBootCheck`), O6 (removable volume skipped), W64d with a plain GPO name. |
| Lint, 7.6.11 and 5.1.26100, PSScriptAnalyzer 1.25.0 | `Invoke-ScriptAnalyzer -Path . -Recurse -Settings .\PSScriptAnalyzerSettings.psd1` | 0 findings at Warning or Error, on both |
| Lint, Information | `Invoke-ScriptAnalyzer -Path . -Recurse -Severity Information` (7.6.11) | 0 in the script; 22 `PSProvideCommentHelp` on test helpers |
| `Test-ScriptFileInfo`, 5.1 | | passes, version 1.2.0 |

## Architecture and key facts

- **Version 1.2.0 (2026-12-12, Pshelly; D3, D4):** one file, plain functions, no classes; `#Requires -RunAsAdministrator` (line 1), `-Version 5.1`, `-PSEdition Desktop`; `Set-StrictMode -Version Latest`. Same parameters; default `ConfirmImpact` (Medium), so nothing prompts unless `-Confirm` is given. Main block: `Try { relaunch or Invoke-OZOEnableBitLocker } Catch { 1 }; exit $ExitCode`. Order: import modules, RSoP (`gpresult /scope computer /x`, exit code checked), GPO applied (not access denied, not filtered out, valid), Secure Boot (`$true` only), TPM, then volumes. Every BitLocker change is in its own wrapper (`Add-OZORecoveryPassword`, `Backup-OZORecoveryPassword`, `Add-OZOTpmProtector`, `Remove-OZOKeyProtector`, `Enable-OZOBitLocker`, `Start-OZOConversion`, `Resume-OZOBitLocker`, `Enable-OZOAutoUnlock`, `Restart-OZOComputer`) that returns `Done`, `Skipped` (`-WhatIf` or not confirmed) or `Failed`. Reads (`Get-OZOBitLockerVolume`, the module import) turn the global `$WhatIfPreference` off and restore it. Snapshots never hold a recovery password. System paths come from `[Environment]::SystemDirectory` and `GetFolderPath('Windows')`. **Verified** by the suite.
- **D6 (2026-12-12, Pshelly): no BitLocker module command at all (N1).** Every read and change goes through `Win32_EncryptableVolume` CIM methods, so no recovery password ever enters PowerShell, where module logging (event 800/4103) would record it. Reads go through `Get-OZOVolumeProperty` (ValidateSet: `GetLockStatus`, `GetConversionStatus`, `GetProtectionStatus`, `GetKeyProtectors`, `GetKeyProtectorType`, `IsAutoUnlockEnabled`, `GetHardwareTestStatus`; never `GetKeyProtectorNumericalPassword`), changes through `Invoke-OZOVolumeMethod` (called only behind `ShouldProcess`). Mapping, copied from Microsoft's `BitLocker.psm1`: add recovery password = `ProtectKeyWithNumericalPassword` with `NumericalPassword = $null` (Windows generates it, returns only the ID; psm1 :1294); backup = `BackupRecoveryInformationToActiveDirectory` (:2341); TPM = `ProtectKeyWithTPM` with null profile (:1461); remove = `DeleteKeyProtector`; OS enable = `ProtectKeyWithTPM` if no TPM-type protector, then `EncryptAfterHardwareTest` with method 0, flags 0 (what `Enable-BitLocker -TpmProtector` does, :3240; the psm1 also calls `PrepareVolumeEx` first, which the script skips because adding the recovery password already initialises the volume: **Hypothesis** for the lab); resume protection = `EnableKeyProtectors` (:867); auto-unlock = `ProtectKeyWithExternalKey` then `EnableAutoUnlock`, deleting the new key if that fails (:2600-2615). VolumeStatus is named as the psm1 names it (ConversionStatus 0-5, FullyEncrypted with WipingStatus 2/3 = `FullyEncryptedWipeInProgress`/`Suspended`); the OS volume is the System32 drive, as the psm1 decides it (it uses `$env:SystemDrive`; the script uses `[Environment]::SystemDirectory`). Protector type numbers 0-10 = the KeyProtectorType enum order below. Hardware test: `GetHardwareTestStatus.TestStatus` 0 none, 1 failed, 2 pending (psm1 :21-23). **Verified** by reading the psm1 on this workstation; nothing run against real WMI.
- **N2:** an unencrypted OS volume with its protectors is `PendingRestart` only when the hardware test is pending (or its status can't be read, as before); failed = `HardwareTestFailed` (error, back up, exit 1, no restart); none pending = `Encrypt`, which keeps the existing TPM-type protector (a PIN stays) and only calls `EncryptAfterHardwareTest`. Stray TPM-type protectors are removed only when the volume had no recovery password (D5). **N3:** wrappers use the `ShouldProcess(desc, warn, caption, [ref]$Reason)` overload; `-WhatIf` gives `Skipped` (later steps still run, to report), a No at `-Confirm` gives `Declined` (later steps for that volume stop, warning "Stopped changing X:, because a step was declined.", volume counts as Done). **N4:** BitLocker, TrustedPlatformModule, SecureBoot and Storage are imported by full path from `System32\WindowsPowerShell\v1.0\Modules`. **F1:** `Remove-OZOKeyProtector` asks `ShouldProcess` before its "only protector" check, so `-WhatIf` exits 0.
- Data volumes start encrypting through `Win32_EncryptableVolume.Encrypt`, and paused encryption resumes through `ResumeConversion` (both via `Start-OZOConversion`), so no second recovery password is added after the backup; the OS volume uses `Enable-BitLocker -TpmProtector`, which schedules the hardware test. Docs: Encrypt "begins encryption of a fully decrypted volume, or resumes encryption of a partially encrypted volume ... When decryption is paused or in-progress, this method stops the decryption and begins encryption" (so never call it on a decrypting volume; the script refuses those); ResumeConversion "resumes the encryption or decryption of a volume". https://learn.microsoft.com/windows/win32/secprov/encrypt-win32-encryptablevolume, https://learn.microsoft.com/windows/win32/secprov/resumeconversion-win32-encryptablevolume. **Verified** (docs, 2026-12-12).
- Microsoft's `Add-BitLockerKeyProtector -TpmProtector` calls `ProtectKeyWithTPM`, then **deletes** any TpmPin, TpmStartupKey and TpmPinStartupKey protector (`Add-TpmProtectorInternal`, BitLocker.psm1 lines 1448-1513). So the cmdlet replaces a TPM+PIN protector rather than failing, unless WMI itself refuses the add (the WMI page says at most one TPM-type protector). **Verified** by reading the source; the WMI behaviour is still a **Hypothesis** for the lab. 1.2.0 adds a TPM protector only when there is no TPM-type protector, so it never relies on this.
- Version 1.1.0 (for reference): one file, `#Requires -Version 5.1 -RunAsAdministrator`. Does **not** use the OZO modules: it carries its own `Write-OZOProvider` (event log: "One Zero One" provider, falling back to Microsoft-Windows-PowerShell event 4100) and `Get-OZOPSArgumentList`. **Verified** (read 2026-12-04).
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

### State table as implemented in 1.2.0 (`Get-OZOVolumeAction`, `Invoke-OZOVolumeAction`)

**Verified** by `Functions.Tests.ps1` ("the state table", one row each) and `Script.Tests.ps1` (whole runs). "Has protectors" means a recovery password and, for the OS volume, any TPM-type protector (Tpm, TpmPin, TpmStartupKey, TpmPinStartupKey). Checked in this order:

| Condition | Action | What happens | Result |
|---|---|---|---|
| DriveType not `Fixed` | Skip | warning | 0 |
| LockStatus `Locked`, or ProtectionStatus `Unknown` | Refuse | error, no change | 1 |
| FullyDecrypted, OS, has protectors | PendingRestart | back up every RP | 3010, or restart with `-Restart` (exit 0) |
| FullyDecrypted, otherwise | Encrypt | OS: add RP if none, back up, remove any TPM-type protector left from an earlier attempt (volume not encrypted), `Enable-BitLocker -TpmProtector`. Data: add RP if none, back up, `Encrypt`, auto-unlock | OS 3010 (or restart); data 0 |
| FullyEncrypted or FullyEncryptedWipe*, protection Off, no protectors | Activate | add RP, back up, OS: add Tpm; `Resume-BitLocker`; data: auto-unlock | 0 |
| same, protection Off, protectors present | Suspended | warning, no change, no backup | 0 |
| same, protection On, has protectors | Compliant | back up every RP | 0 |
| same, protection On, protectors missing | FixProtectors | add RP if none, back up (stop on failure), OS: add Tpm if no TPM-type; data: auto-unlock if off. Nothing removed | 0 |
| EncryptionInProgress, has protectors | InProgress | log percentage, back up | 0 |
| EncryptionInProgress, protectors missing | FixProtectors | as above | 0 |
| EncryptionSuspended (paused) | ResumeEncryption | add missing protectors, back up, `ResumeConversion` | 0 |
| DecryptionInProgress, DecryptionSuspended, anything else | Refuse | error, no change | 1 |

Data volumes are processed only when the OS volume is FullyEncrypted (or wipe) and its step didn't fail; otherwise "OS volume is not encrypted; skipping encrypting fixed volumes." (warning, not a failure). Any `Failed` wins (exit 1); then any restart needed: under `-WhatIf` exit 0, with `-Restart` `Restart-OZOComputer` (30-second warning, `Restart-Computer -Force`; exit 0, or 1 if it fails; declined at `-Confirm` gives 3010), otherwise 3010. No OS volume found: exit 1. Folder mount points are skipped with a warning; volumes without a drive letter are skipped quietly.

Deployment tools: Intune platform scripts time out after 30 minutes, retry three times on failure, and run **32-bit by default**, so the relaunch is the usual Intune path. **Verified** (https://learn.microsoft.com/intune/intune-service/apps/powershell-scripts). Other tools: Linny's review, section 3.

## Pitfalls and fixes

The entries below describe version 1.1.0 (line numbers are 1.1.0's); all are fixed in 1.2.0, each with a test that fails on 1.1.0 (see "Verified runs"). General pitfalls are in `~/Git/Orchestrator/claude/knowledge/powershell-pitfalls.md`.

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

- **Lab questions still open for 1.2.0** (none of these was run; the fakes encode the assumptions):
  - (D6) The CIM route end to end on a real volume: `ProtectKeyWithNumericalPassword` with a null password, `ProtectKeyWithTPM` with a null profile, `EncryptAfterHardwareTest` without `PrepareVolumeEx`, `GetHardwareTestStatus` values before and after the restart and after a failed test, `IsAutoUnlockEnabled` on the OS volume (the fake returns an error, as the psm1 comment says), and an elevated run with module logging `*` searched for the real recovery password (PaulBlart's N1 lab test).
  - What real `Get-BitLockerVolume` returns under a global `$WhatIfPreference` (the fake returns nothing; 1.2.0 turns the preference off either way).
  - `ProtectionStatus` while the OS volume is `EncryptionInProgress` (the table doesn't depend on it, but logs show it).
  - Whether `Enable-BitLocker -TpmProtector` on a FullyDecrypted OS volume really leaves it FullyDecrypted with Tpm + RP until the restart (the PendingRestart row), and what a failed hardware test leaves behind.
  - Whether `Win32_EncryptableVolume.Encrypt` on a FullyDecrypted data volume with only a backed-up RP starts encryption under the lab GPO (it may require the GPO's AD backup first; the script backs up first).
  - Whether `ResumeConversion` resumes encryption paused with `manage-bde -pause`.
  - The real gpresult XML for a WMI-filtered and an invalid GPO (`FilterAllowed`, `IsValid` element names and values; the fake writes lowercase `true`/`false` like the real user-scope XML on this workstation).
  - `Resume-BitLocker` on a clear-key device-encryption volume after adding RP and Tpm (the Activate row).
- Lab: whether `-TpmProtector` on a `TpmPin` volume fails or replaces; whether decrypting data volumes clears the OS volume's auto-unlock keys; the lab VM's TPM and Secure Boot support; what `Get-BitLockerVolume` returns under a global `$WhatIfPreference`; whether a repeat `Backup-BitLockerKeyProtector` of the same protector adds another AD object.
