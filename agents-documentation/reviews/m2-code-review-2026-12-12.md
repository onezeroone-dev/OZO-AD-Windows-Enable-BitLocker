# M2 code review: ozo-ad-windows-enable-bitlocker.ps1 (2026-12-12)

Reviewer: Pshelly. Scope: plan sections 1 and 2 of
[../plans/ozo-ad-windows-enable-bitlocker-onboarding-plan-1.md](../plans/ozo-ad-windows-enable-bitlocker-onboarding-plan-1.md),
against version 1.1.0 on `development` (592 lines). Line numbers are those of
`ozo-ad-windows-enable-bitlocker.ps1`. No code was changed. M1 answers (state
table, Secure Boot, protectors in place) are in
[../KNOWLEDGE.md](../KNOWLEDGE.md), "M1 answers".

Decisions taken into account (consultant, 2026-12-12): Windows PowerShell 5.1
only with `#Requires -PSEdition Desktop`; plain functions like
OZO-Windows-Event-Log-Provider-Setup; same file name and parameters
(`-GPOName`, `-Restart`, `-SkipSecureBootCheck`); existing unattended command
lines keep working, with no new switches and no prompts (no
`ConfirmImpact = 'High'`); honour `-WhatIf`; exit codes 0, 1, 3010.

Read alongside: Linny's [linny-policy-2026-12-12.md](linny-policy-2026-12-12.md)
(policy, timeouts, restart etiquette) and PaulBlart's
[security-review-2026-12-12.md](security-review-2026-12-12.md). Where they
cover a point, this review gives the code fix and test and cites them.

## Summary

| Severity | Count |
|---|---|
| Must fix | 9 |
| Should fix | 9 |
| Consider | 7 |

Plan's preliminary findings: all 13 **confirmed** (seven by stubbed repro),
two **reworded**: the `ConfirmImpact = 'High'` fix is dropped by the
consultant's decision (MF4 keeps `-WhatIf` and an explicit `-Confirm`), and
`Get-WmiObject` (SF1) is no longer a 5.1/7 problem, only a lint and idiom
one. Promoted from nothing to must fix: the suspended-volume decrypt (MF1,
found by Linny at the same time), `-WhatIf` doing real work (MF4, worse than
the plan said), the recovery password on stdout (MF7, PaulBlart's H1),
`-Restart` on compliant machines (MF9).

## How the findings were checked

All repro code is outside the repo, in
`C:\Users\aliev\AppData\Local\Temp\ozo-bl-m2\`. Nothing ran elevated, nothing
called a real BitLocker, TPM or Secure Boot command that changes anything.

| Check | Command | Result |
|---|---|---|
| PSScriptAnalyzer 1.25.0, pwsh 7.6.11 | `Invoke-ScriptAnalyzer -Path . -Recurse` | 1 Warning `PSAvoidUsingWMICmdlet` (:285); 5 Information `PSAvoidTrailingWhitespace` (:9, :12, :14, :15, :20) |
| Same, model's settings | `-Settings ..\OZO-Windows-Event-Log-Provider-Setup\PSScriptAnalyzerSettings.psd1` | 1 Warning (:285) |
| Parse, 5.1.26100 | `env -u PSModulePath powershell.exe -NoProfile -File parse.ps1 <script>` | 0 errors, exit 0 |
| Parse, 7.6.11 | `pwsh -NoProfile -File parse.ps1 <script>` | 0 errors, exit 0 |
| `Test-ScriptFileInfo`, 5.1 | | passes (1.1.0) |
| R1-R4, method level | `methods.ps1`: classes loaded by AST, cmdlets stubbed, methods called on uninitialised objects, 5.1 | see MF3, MF8 |
| R5-R7, whole script | `mk.ps1` makes a copy without line 1 and with stubs before `# MAIN` (`stub.txt`); run with `powershell.exe -NonInteractive -File`, 5.1 | see MF1, MF5, MF9 |
| R8, relaunch arguments | `args.ps1`: real `Get-OZOPSArgumentList`, real child `powershell.exe -File echoargs.ps1` | see MF6 |
| R9, `-WhatIf` reach | `s.ps1`, `s2.ps1` with a fake script module `FakeBL`, 5.1 | see MF4 |
| R10, `Write-OZOProvider` shadowing | `s3.ps1` with a fake module exporting the same name | no problem (SF5) |

## Must fix

### MF1: suspended and device-encryption volumes are fully decrypted

- **Where:** `:104-113` (OS), `:153-158` (data).
- **What:** `FullyEncrypted Off` is treated as "encrypted but has no
  protectors": the script decrypts every data volume, then the OS volume,
  then re-encrypts only the OS volume.
- **Why:** that string is exactly a **suspended** volume (Windows Update,
  firmware updates, `Suspend-BitLocker`: key in the clear, protectors kept)
  and a fresh **device-encryption** volume (clear key, "the equivalent of
  standard BitLocker suspended state"). Ordinary fleet events trigger hours
  of unprotected disk and data volumes left decrypted. Docs in KNOWLEDGE.md
  "Changing protectors without decrypting". **Verified** by R6: OS
  `FullyEncrypted Off` with `Tpm` + `RecoveryPassword` led to
  `Disable-BitLocker D:` then `Disable-BitLocker C:`, exit 0. (R6's fake
  didn't add protectors, so the re-encrypt step stopped at the backup; that
  part is an artefact.) Same finding as Linny's "new finding" and
  PaulBlart's H2.
- **Fix:** classify by protectors as well as status (pure function, see
  "Proposed design"):

  ```powershell
  # Determine if protection is off on an encrypted volume
  If ($Volume.VolumeStatus -eq "FullyEncrypted" -and $Volume.ProtectionStatus -eq "Off") {
      # Protection is off; determine if there are no protectors (clear key, device encryption awaiting activation)
      If ($Volume.ProtectorTypes.Count -eq 0) { return "Activate" }
      # Protectors present; the volume is suspended, which Windows or an administrator chose
      return "Suspended"
  }
  ```

  `Activate`: add RP, back up, add Tpm, `Resume-BitLocker`. `Suspended`:
  warn, change nothing, exit 0 (Q3).
- **Test:** `Get-OZOVolumeAction` returns `Suspended` for
  `FullyEncrypted/Off/{Tpm,RecoveryPassword}` and `Activate` for
  `FullyEncrypted/Off/{}`; whole-script child run with the same fake
  machine asserts `Disable-BitLocker` is never called. Fails on old code:
  the child-run test with `-ScriptPath` of 1.1.0 logs
  `CALL Disable-BitLocker` (as R6 did).

### MF2: wrong protectors mean decrypt everything, with unbounded waits

- **Where:** `:88-102` (OS), `:141-152` (data), `:402-424` (wait loop
  `:409-412`), returns ignored at `:97`, `:99`, `:108`, `:110`, `:149`,
  `:156`.
- **What:** any OS protector set other than `Tpm` + `RecoveryPassword`
  (TpmPin, RP only, Tpm only) decrypts all volumes; a data volume without an
  RP is decrypted. Each `DisableBitLocker()` loops `Start-Sleep 60` until
  `FullyDecrypted`, with no limit. If the OS decrypt fails, its `$false` is
  ignored and `EnableBitLocker()` runs on a still-encrypted volume.
- **Why:**
  - No change the script makes needs decryption: protectors can be added
    and removed on an encrypted volume (Microsoft's operations guide and
    Add-BitLockerKeyProtector page; KNOWLEDGE.md M1). Linny agrees
    (section 1).
  - Intune kills platform scripts after 30 minutes; a decrypt takes hours,
    so the re-encrypt step never runs in the same run.
  - Microsoft: `Disable-BitLocker` on an OS volume holding auto-unlock keys
    "does not proceed". Whether decrypting the data volumes first clears
    them is a **Hypothesis**. If not, the OS decrypt throws, the failure is
    ignored, and `EnableBitLocker()` removes the TPM and RP protectors of an
    **encrypted** volume (`:348`); Microsoft's `Remove-BitLockerKeyProtector`
    disables key protectors (clear key) when it hits the last one
    (BitLocker.psm1, `DeleteKeyProtector` / `DisableKeyProtectors`). Worst
    case, **Inferred**: OS volume on a clear key, data volumes decrypted,
    exit 0.
  - With a GPO that requires a startup PIN, `Enable-BitLocker -TpmProtector`
    is refused after the decrypt, leaving the machine decrypted
    (**Inferred**; Linny section 1).
  - Wait loop never ending: **Verified** by R4 (stub kept the volume
    `FullyEncrypted`; only the repro's own throw after 5 sleeps stopped it,
    and the method then logged "Decryption ... failed").
- **Fix:** remove decryption and the wait loop. Fix protectors in place,
  never leaving a volume without a backed-up recovery password:

  ```powershell
  # Make sure a recovery password exists and every one is in AD before touching anything else
  If ((Add-OZORecoveryPassword -Volume $Volume) -eq $false) { return "Failed" }
  If ((Backup-OZORecoveryPassword -MountPoint $Volume.MountPoint) -eq $false) { return "Failed" }
  # Remove any other TPM-type protector, then add Tpm (at most one TPM-type protector may exist)
  ForEach ($Id in (Get-OZOProtectorId -MountPoint $Volume.MountPoint -Type @("TpmPin","TpmStartupKey","TpmPinStartupKey"))) {
      If ((Remove-OZOKeyProtector -MountPoint $Volume.MountPoint -KeyProtectorId $Id) -eq $false) { return "Failed" }
  }
  If ((Add-OZOTpmProtector -MountPoint $Volume.MountPoint) -eq $false) { return "Failed" }
  ```

  Remove-OZOKeyProtector refuses to remove the last protector of an
  encrypted volume. Q1 for the policy (PIN-required GPOs).
- **Test:** for each "wrong protector" row of the state table, assert the
  calls in order (`Add-BitLockerKeyProtector -RecoveryPasswordProtector` if
  missing, `Backup-BitLockerKeyProtector` per RP, `Remove-...` for the
  TPM-type, `Add-... -TpmProtector`) and `Should -Invoke Disable-BitLocker
  -Times 0`; a backup failure stops before any removal and returns 1; a
  structural test that the script contains no `Disable-BitLocker` call and
  no `Do`/`While` loop without a bound. Fails on old code: child-run test
  with 1.1.0 logs `CALL Disable-BitLocker` for `FullyEncrypted/On/{TpmPin,
  RecoveryPassword}`.

### MF3: the Secure Boot check passes with Secure Boot off

- **Where:** `:263-270`.
- **What/why:** `Confirm-SecureBootUEFI` returns `$false` (no error) when
  Secure Boot is off on UEFI; the return value is discarded (and a class
  method drops output anyway). **Verified**: Microsoft docs (KNOWLEDGE.md
  M1) and R1: `EvaluateSecureBoot($false)` with a stub returning `$false`
  returns `True`. PaulBlart M1.
- **Fix:**

  ```powershell
  # Try to read the Secure Boot state; anything but $true means it's off or not supported
  Try {
      [Object] $State = Confirm-SecureBootUEFI -ErrorAction Stop
  } Catch {
      Write-OZOProvider -Message ("Unable to read the Secure Boot state; this computer may not support UEFI Secure Boot. " + $_.Exception.Message) -Level "Error"
      return $false
  }
  # Determine if Secure Boot is off
  If ($State -ne $true) {
      Write-OZOProvider -Message "UEFI Secure Boot is off." -Level "Error"
      return $false
  }
  return $true
  ```

- **Test:** `Test-OZOSecureBoot` with mocks returning `$true` (pass),
  `$false` (fail, "is off" logged), throwing
  `PlatformNotSupportedException` (fail), and `-Skip` (pass, mock not
  called). Fails on old code: child run with stub returning `$false` and
  GPO/TPM fine reaches the volume step (logs "Found 1 OperatingSystem
  volumes") instead of exiting 1.

### MF4: `-WhatIf` is accepted and not honoured; real changes, or a hang

- **Where:** `:39`; every BitLocker change in `:344-509`; `:315-317`.
- **What:** no `ShouldProcess` anywhere. The BitLocker module is a
  **script module**, so the caller's `-WhatIf` reaches it only through a
  global `$WhatIfPreference`:
  - `& .\ozo-ad-windows-enable-bitlocker.ps1 -WhatIf`, or the installed
    script name at a prompt (README Example 2): the module's functions
    **run for real**. **Verified** (R9: fake SupportsShouldProcess module
    function called from a class method printed `DID WORK`, module saw
    `WhatIfPreference=False`).
  - `powershell.exe -File ... -WhatIf` (the deployment form, and every
    relaunch): changes are skipped, but every `Invoke-CimMethod` inside the
    module is skipped too, including the read-only ones
    `Get-BitLockerVolume` is built from. **Verified** for the mechanism (R9:
    `GetOwner` returned nothing under `-File -WhatIf`); that the real
    `Get-BitLockerVolume` then returns empty status and protectors is
    **Inferred** from its source. A skipped `Disable-BitLocker` followed by
    the wait loop `:409-412` would never end (**Inferred**).
  - `Start-Sleep 30` before `Restart-Computer` runs under `-WhatIf`.
- **Fix:** own `ShouldProcess` in each change wrapper; call the BitLocker
  function with `-WhatIf:$false -Confirm:$false`; turn the global
  preference off around reads.

  ```powershell
  Function Add-OZOTpmProtector {
      [CmdletBinding(SupportsShouldProcess = $true)]
      [OutputType([Boolean])]
      Param ([Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][String] $MountPoint)
      # Determine if the operator agrees (honours -WhatIf and -Confirm)
      If ($PSCmdlet.ShouldProcess($MountPoint, "Add a TPM key protector")) {
          Try {
              # BitLocker's functions are script functions; pass the decision explicitly and silence its warnings (MF7)
              $null = Add-BitLockerKeyProtector -MountPoint $MountPoint -TpmProtector -WhatIf:$false -Confirm:$false -WarningAction SilentlyContinue -ErrorAction Stop
          } Catch {
              Write-OZOProvider -Message ("Unable to add a TPM protector to " + $MountPoint + ". " + $_.Exception.Message) -Level "Error"
              return $false
          }
      }
      return $true
  }

  Function Get-OZOBitLockerVolume {
      # Reads must work under -WhatIf: the module's Invoke-CimMethod calls follow the global preference
      [Boolean] $Saved = $global:WhatIfPreference
      Try {
          $global:WhatIfPreference = $false
          return @(Get-BitLockerVolume -ErrorAction Stop | ConvertTo-OZOVolumeSnapshot)
      } Finally {
          $global:WhatIfPreference = $Saved
      }
  }
  ```

  Under `-WhatIf`, a wrapper returns `$true` without acting; the caller must
  not then expect the state to have changed (no re-read loops). Exit 0.
  `ConfirmImpact` stays the default (Medium), so nothing prompts unless the
  operator passes `-Confirm`.
- **Test:** whole-script child runs with stubs defined in a **stub script
  module** (so they sit where BitLocker's functions sit), both
  `powershell.exe -File ... -WhatIf` and `-Command "& '<copy>' -WhatIf"`:
  no `CALL Add-/Remove-/Backup-/Enable-/Disable-...`, no `Restart-Computer`,
  no `Start-Sleep`, exit 0, and the volume state is read (log shows "Found 1
  OperatingSystem volume"). Fails on old code: the `&` form prints `CALL
  Disable-BitLocker` for the R6 machine.

### MF5: always exits 0; no 3010

- **Where:** whole script; `:591`; `:61`.
- **What:** no `exit` anywhere; validation failures, failed protector
  changes and failed encryption all end with exit 0. An exception escaping
  `[OZOMain]::new()` is statement-terminating and also exits 0 (pitfall,
  "An exception that escapes a class constructor"). A pending restart isn't
  reported. **Verified** by R5: GPO not applied, `EVENT 1002 Some Other GPO
  not found.`, exit 0. PaulBlart M3.
- **Fix:** model's main block: functions return an exit code; one `Try`
  around everything; `exit $ExitCode`. Mapping in "Proposed design".
- **Test:** child runs (model's `ExitCode.Tests.ps1` pattern): each failed
  precondition exits 1; a pending hardware-test restart without `-Restart`
  exits 3010; a compliant machine exits 0; an unexpected throw (stubbed)
  exits 1. Fails on old code: R5 exits 0.

### MF6: the 32-bit relaunch loses the exit code and mangles arguments

- **Where:** `:513-546`, `:582-586`.
- **What, each confirmed:**
  1. `Start-Process -Wait` without `-PassThru`: the child's code is lost;
     the parent exits 0. **Verified** by reading and the shared pitfall;
     it matters most here because Intune runs platform scripts **32-bit by
     default** (Microsoft, Intune PowerShell scripts page), so this is the
     normal Intune path.
  2. `$Env:Windir` builds the `powershell.exe` path; unelevated code can
     redirect it when an admin runs the script (PaulBlart L1). **Verified**
     by reading.
  3. `-NonInteractive` always passed (`:525`): an explicit `-Confirm` can
     never prompt. **Verified** by reading.
  4. No `-NoProfile`: SYSTEM's or the admin's profile runs in the child.
     **Verified** by reading (new).
  5. `-WindowStyle Hidden` with `-NoNewWindow` probably hides the shared
     console. **Inferred** (as found in the model).
  6. String quoting (`:533`): **Verified** by R8. `-GPOName 'Share\Policies\'`
     reached the child as `Share\Policies" -SkipSecureBootCheck -Restart `
     with both switches lost; `'Say "hi" policy'` arrived as `Say hi policy`
     (GPO "not found").
  7. No guard against a relaunch loop. **Verified** by reading.
- **Fix:** copy the model's `Test-OZOWow64Process`, `Invoke-OZOProcess`,
  `Invoke-OZO64BitRelaunch` (marker variable `OZO_BL_RELAUNCHED`) and
  `Get-OZORelaunchArgument`, extended to pass `-GPOName` with Windows
  command-line quoting and the three switches plus `-WhatIf`, `-Confirm`,
  `-Verbose`, `-Debug`:

  ```powershell
  Function ConvertTo-OZOQuotedArgument {
      # Quotes one argument the way CommandLineToArgvW reads it back: backslashes before a quote are doubled, quotes escaped
      Param ([Parameter(Mandatory = $true)][AllowEmptyString()][String] $Value)
      [String] $Escaped = [Regex]::Replace($Value, '(\\*)"', { Param ($Match) $Match.Groups[1].Value * 2 + '\"' })
      $Escaped = [Regex]::Replace($Escaped, '(\\+)$', { Param ($Match) $Match.Groups[1].Value * 2 })
      return ('"' + $Escaped + '"')
  }
  ```

- **Test:** model's R1-R5 (argument building, no `-NonInteractive` unless
  the host had it, loop guard, missing script path, start failure) and
  W64a-c (real runs from SysWOW64's `powershell.exe`, child exit code 1 and
  3010 passed through), plus a round-trip test: `-GPOName` values
  `OZO BitLocker`, `Share\Policies\`, `Say "hi" policy`, `a\"b` reach a real
  child unchanged with `-Restart` and `-SkipSecureBootCheck` intact. Fails
  on old code: R8.

### MF7: the recovery password reaches stdout

- **Where:** `:472`, `:351`, `:366` (and via `:490`).
- **What/why:** PaulBlart's H1. Confirmed by reading BitLocker.psm1:
  `Enable-BitLocker` calls `Show-BitLockerRequiredActionsInternal`
  (psm1 :3839), which does `Write-Warning` with
  `$RecoveryKeyProtector.RecoveryPassword`; `Add-BitLockerKeyProtector`
  does the same through `Add-RecoveryPasswordProtectorInternal`. Warnings
  from a class method reach stdout under `-File` (PaulBlart tested).
  Deployment tools keep stdout. **Verified** by reading; I didn't rerun it.
- **Fix:** `-WarningAction SilentlyContinue` on every BitLocker change call
  (wrappers above), discard their output with `$null =`, and log the useful
  part ("restart needed") as the script's own message. Correct the old
  KNOWLEDGE.md line (done in this review).
- **Test:** stubs for `Add-BitLockerKeyProtector` and `Enable-BitLocker`
  that `Write-Warning "111111-222222-..."` and return an object with that
  password; run the wrapper and the whole child; assert the fake password is
  in no stream (`*>&1`, child stdout and stderr) and no `New-WinEvent`
  payload. Fails on old code: the child run prints it.

### MF8: failures are reported as success

- **Where:** `:458-459`, `:488-503`, `:490`, `:344` (`[Void]`), `:97-101`,
  `:108-112`, `:226`.
- **What:**
  - `RemoveRecoveryPasswordProtector`: no `-ErrorAction Stop`, no `Try`;
    logs "Removed" and returns `$true` after a failure. **Verified** (R3:
    both removals failed, both logged "Removed ...", returned True).
  - `BackupKeyProtector`: the result of the **last** RP only. **Verified**
    (R2: RP1 failed, RP2 succeeded, returned True). Also ignores the result
    of `AddRecoveryPasswordProtector()` at `:490` and returns `$false` with
    no message when there is no RP to back up.
  - `EnableBitLocker()` is `[Void]`: the caller never knows whether
    encryption started; `DisableBitLocker()`'s result is ignored (MF2).
  - `GenerateRSoP` returns `$true` when the XML can't be read (`:224-227`),
    so the next step reports "GPO not found" instead of the real cause.
- **Fix:** every wrapper uses `-ErrorAction Stop` in a `Try` and returns a
  Boolean; backups require **all** to succeed:

  ```powershell
  # Back up every recovery password; all must succeed
  [Boolean] $Return = $true
  ForEach ($Id in $Ids) {
      If ((Backup-OZOKeyProtector -MountPoint $MountPoint -KeyProtectorId $Id) -eq $false) { $Return = $false }
  }
  # Determine if there was nothing to back up
  If ($Ids.Count -eq 0) { Write-OZOProvider -Message ("No recovery password on " + $MountPoint + " to back up.") -Level "Error"; $Return = $false }
  return $Return
  ```

- **Test:** removal failure returns `$false` and logs an Error, not
  "Removed"; two RPs with the first backup failing returns `$false`; no RP
  returns `$false`; unreadable RSoP returns 1 with "Unable to read". Fails
  on old code: a child run where `Remove-BitLockerKeyProtector` writes a
  non-terminating error still logs "Removed recovery password protector".

### MF9: `-Restart` restarts compliant machines, silently, after 30 seconds

- **Where:** `:175`, `:309-319`.
- **What:** `RestartComputer()` runs whenever validation passes, whether or
  not anything changed; `Restart-Computer -Force` after a silent 30-second
  sleep. A recurring deployment with `-Restart` reboots every compliant
  machine on every run, and users can lose work. **Verified** by R7 (both
  volumes compliant: `CALL Start-Sleep 30`, `CALL Restart-Computer`).
  The help says "Restarts the computer after enabling BitLocker".
- **Fix:** restart only when the OS volume needs its hardware-test restart
  (just enabled, or `FullyDecrypted` with Tpm + RP pending); otherwise log
  "no restart needed". Restart through a `ShouldProcess` wrapper. How
  politely (Linny's `shutdown.exe /r /t 600 /c ...`) is C1.
- **Test:** compliant machine with `-Restart`: `Restart-Computer` and
  `Start-Sleep` not called, exit 0; pending machine with `-Restart`: called
  once; pending machine without: not called, exit 3010. Fails on old code:
  R7. Behaviour change for operators: Q4.

## Should fix

### SF1: `Get-WmiObject` (`:285`)

PSScriptAnalyzer Warning `PSAvoidUsingWMICmdlet`. Use
`Get-CimInstance -Namespace root\CIMV2\Security\MicrosoftTpm -ClassName Win32_Tpm -ErrorAction Stop`;
with 5.1 only it's idiom, not compatibility. Test: `Test-OZOTpm` mocks
`Get-CimInstance` with SpecVersion `2.0, 0, 1.59` and `1.2, 2, 3`, plus
`Get-Tpm` combinations (present/ready/enabled/activated each false), and a
`Get-Tpm` throw. Fails on old code: none behaviourally (lint test:
`Invoke-ScriptAnalyzer` reports no Warning).

### SF2: `$_` outside a `Catch` (`:385`)

Logs "Error message is: " with nothing useful. Fix falls out of the
wrappers (each logs its own exception). Test: a failing decrypt-after-
backup-failure path logs the stub's exception text. (The decrypt path goes
away with MF2; if any rollback stays, test it.)

### SF3: `gpresult` handling (`:206-255`)

- Exit code unchecked (`:213`); XML-read failure only warns (`:224-227`,
  MF8); `$Env:windir` for `gpresult.exe` and the temp folder (`:210`,
  `:213`, PaulBlart L1).
- The GPO test (`:241-247`) checks `AccessDenied` only; a GPO denied by a
  WMI filter or not valid also appears in the RSoP XML (`FilterAllowed`,
  `IsValid`). **Inferred**; check against a lab RSoP.
- The comment at `:60` says "the GPO is refreshed"; nothing runs
  `gpupdate`. Nit.
- **Fix:** `Invoke-OZOProcess -FilePath (Join-Path ([Environment]::SystemDirectory) "gpresult.exe")`,
  check the exit code; temp file under `[System.IO.Path]::GetTempPath()`
  with `-LiteralPath`; `Test-OZOGPOApplied` pure function over the XML that
  also requires `FilterAllowed` true. Test: XML fixtures for applied,
  missing, access denied, filtered out; gpresult exit code 1 returns 1.

### SF4: drive-letter test works by accident (`:65`) and folder mount points (`:341`)

`($blVolume.MountPoint -Split(":")[0])` parses as `MountPoint -split ":"`
(the `[0]` indexes the string `":"`), then `-CMatch` filters the array.
Works for `C:` and `\\?\Volume{...}\`. A volume mounted in a folder
(`D:\Mount\Data`) passes the test, and `Get-Volume -DriveLetter D` then reads
the host volume's DriveType (**Inferred**). Fix:
`If ($MountPoint -match '^[A-Za-z]:\\?$')`. Test: `\\?\Volume{...}\`,
`C:`, `D:\Mount\Data` (skipped with a warning).

### SF5: `Write-OZOProvider` (`:548-578`)

- **Shadowing question: not a problem.** The script's own function wins
  over OZOLogger's, in the body and in class methods, and the module's
  function is untouched afterwards. **Verified** (R10). Keep a local copy:
  a SYSTEM deployment script shouldn't need a module installed.
- Replace it with the model's version: `ValidateSet` on `-Level`, a
  fallback `New-WinEvent` in its own `Try` (`:576` can throw unhandled), a
  `Write-Warning` last resort, `Write-Verbose` copy, fixed script name when
  there is no path.
- Test: as the model's (`New-WinEvent` throwing twice gives a warning, no
  error).

### SF6: header and help

- No `.SYNOPSIS`, `.OUTPUTS` (exit codes), `.PARAMETER WhatIf/Confirm`; no
  `Set-StrictMode -Version Latest`; no `#Requires -PSEdition Desktop`
  (decision). `.DESCRIPTION` doesn't say what the script changes
  (encrypts, protector changes, restart). Commela's M3.
- `.COPYRIGHT` (`:8`) says "GNU General Public License ("GPL") version
  2.0" without "only" and without a copyright holder; OZO is GPL-2.0-only.
  Lawra or the consultant to confirm the wording (model's line 10).
- Test: help tests as in the model (`.SYNOPSIS` present; examples parse).

### SF7: states that fall to "meets no criteria"

- **Where:** `:125-128`, `:164-167`.
- `EncryptionInProgress`, `EncryptionSuspended`, `DecryptionInProgress`,
  `DecryptionSuspended`, `FullyEncryptedWipe*`, protection `Unknown`
  (locked) all log "likely already encrypted with correct protectors",
  which is misleading, and suspended encryption is never resumed. A failed
  hardware test leaves `FullyDecrypted` + Tpm + RP "pending reboot"
  forever (**Inferred**).
- **Fix:** the state table in KNOWLEDGE.md, as one pure
  `Get-OZOVolumeAction`. Test: one `-ForEach` row per state-table row.

### SF8: correct-protector volumes are never checked for AD escrow

`:88-92`, `:141-145` skip without backing up, so a machine encrypted before
the GPO (or by device encryption) is "compliant" with no recovery
information in AD. PaulBlart M4. Fix: back up existing RPs on those paths
(Q6). Test: compliant volume calls `Backup-BitLockerKeyProtector` once per
RP; a failure exits 1.

### SF9: repeated, uncached volume reads

`ReadVolume()` after every step (`:399`, `:421`, `:447`, `:462`, `:481`,
`:506`) and two full `Get-BitLockerVolume` scans (`:132`, `:361`). Each is
a dozen CIM calls per volume. Fix: read once per decision, re-read only
after a change. Measure before claiming a gain. Test: none needed beyond
the call-count assertions above.

## Consider

- **C1 restart etiquette:** Linny's `shutdown.exe /r /t 600 /d p:2:4 /c "..."`
  instead of `Start-Sleep 30; Restart-Computer -Force`; behaviour change,
  Q5.
- **C2 external USB disks:** `Get-Volume` reports USB hard disks as
  `Fixed` (**Inferred**), so the script encrypts them with auto-unlock
  bound to this machine. Policy question for Dinny or Linny; no change
  without the human.
- **C3 `-SkipHardwareTest`** opt-in to start encryption without a restart
  (Linny section 5). New switch; only if the human wants it.
- **C4 policy-derived target:** read the effective FVE policy (PIN
  required?) rather than hard-coding Tpm (Linny section 1). Ties to Q1.
- **C5 encryption method:** the script never checks the method against the
  GPO; changing it needs a decrypt, so report only.
- **C6 trailing whitespace** (`:9`, `:12`, `:14`, `:15`, `:20`):
  Information findings; remove in the rewrite.
- **C7 verify escrow:** BitLocker-API event 845 after a backup (Linny;
  event ID unconfirmed).

## Proposed design

Same file name, parameters and `[CmdletBinding(SupportsShouldProcess = $true)]`
(default `ConfirmImpact`, so nothing prompts unless `-Confirm` is given).
`#Requires -RunAsAdministrator` on line 1 (the test sandbox strips it, as in
the model), `#Requires -Version 5.1`, `#Requires -PSEdition Desktop`,
`Set-StrictMode -Version Latest`. Plain functions, no classes.

| Function | Role | Changes the machine |
|---|---|---|
| `Write-OZOProvider` | model copy | no |
| `Test-OZOWow64Process`, `Get-OZORelaunchArgument`, `ConvertTo-OZOQuotedArgument`, `Invoke-OZOProcess`, `Invoke-OZO64BitRelaunch` | model relaunch, extended for `-GPOName` (MF6) | no |
| `Import-OZOBitLockerModule` | imports BitLocker and TrustedPlatformModule with `$WhatIfPreference` off | no |
| `Get-OZORSoPXml` | runs gpresult via `Invoke-OZOProcess`, checks exit code, returns `[Xml]` or `$null` | temp file only |
| `Test-OZOGPOApplied` | pure, over the XML | no |
| `Test-OZOSecureBoot` | MF3 | no |
| `Test-OZOTpm` | `Get-Tpm` and `Get-CimInstance Win32_Tpm` | no |
| `Get-OZOBitLockerVolume` | read wrapper (global WhatIf off), keeps only drive-letter volumes, returns snapshots: MountPoint, VolumeType, VolumeStatus, ProtectionStatus, LockStatus, DriveType, ProtectorTypes, protector IDs by type, **never** the recovery passwords | no |
| `Get-OZOVolumeAction` | pure state table: `Compliant`, `Encrypt`, `PendingRestart`, `FixProtectors`, `Activate`, `Suspended`, `InProgress`, `ResumeEncryption`, `Refuse` | no |
| `Add-OZORecoveryPassword`, `Backup-OZORecoveryPassword`, `Add-OZOTpmProtector`, `Remove-OZOKeyProtector`, `Enable-OZOBitLocker`, `Enable-OZOAutoUnlock`, `Resume-OZOBitLocker` | one BitLocker change each: `ShouldProcess`, `-WhatIf:$false -Confirm:$false -WarningAction SilentlyContinue -ErrorAction Stop`, `$null =`, return Boolean | yes |
| `Invoke-OZOVolumeAction` | carries out one action; returns `Done`, `RestartNeeded`, `Skipped`, `Failed` | via the wrappers |
| `Restart-OZOComputer` | `ShouldProcess`; only when `RestartNeeded` (MF9) | yes |
| `Invoke-OZOEnableBitLocker` | orchestration; returns the exit code | via the above |
| MAIN | model's: `Try { relaunch or Invoke-OZOEnableBitLocker } Catch { 1 }`; `exit $ExitCode` | |

No `Disable-BitLocker`, no `Clear-BitLockerAutoUnlock`, no
`Suspend-BitLocker` and no unbounded loop anywhere (structural tests).

**Exit codes:**

| Code | When |
|---|---|
| 0 | every volume `Compliant`, `InProgress` or `Suspended` (warned); also under `-WhatIf`; also after `-Restart` started a needed restart (Q5) |
| 3010 | the OS volume needs its hardware-test restart and `-Restart` wasn't given |
| 1 | a precondition failed (module, RSoP, GPO, Secure Boot, TPM); any change failed; a volume is decrypting, locked or unknown; unexpected error; relaunch impossible |

After a relaunch: the child's code. With 1 and 3010 together, 1 wins.

**Mocking:** model layout (`Tests/Unit`, `Tests/Support/OZOTestSupport.ps1`,
`Tests/Invoke-UnitTests.ps1` refusing an elevated session and PowerShell 7;
Pester 5.5+ imported explicitly).

- Function tests: functions loaded by AST (`Get-OZOFunctionScriptBlock`),
  then `Mock` every command that touches BitLocker, the TPM, Secure Boot or
  the machine: `Get-BitLockerVolume`, `Get-Volume`, `Enable-BitLocker`,
  `Add-BitLockerKeyProtector`, `Remove-BitLockerKeyProtector`,
  `Backup-BitLockerKeyProtector`, `Enable-BitLockerAutoUnlock`,
  `Resume-BitLocker`, `Disable-BitLocker`, `Suspend-BitLocker`,
  `Clear-BitLockerAutoUnlock` (last three asserted `-Times 0`), `Get-Tpm`,
  `Get-CimInstance`, `Confirm-SecureBootUEFI`, `Import-Module` (filtered to
  BitLocker and TrustedPlatformModule), `Invoke-OZOProcess`,
  `Restart-Computer`, `Start-Sleep`, `New-WinEvent`. Where a module may be
  absent, define an empty wrapper before mocking (pitfall "add an empty
  wrapper before mocking"). The fakes return snapshots built from a
  state-table row.
- Whole-script tests: model's sandbox copy (line 1 stripped, stubs inserted
  before `# MAIN`) run with `powershell.exe -File`, fake machine from
  environment variables or a JSON fixture under TestDrive; stubs for the
  BitLocker commands live in a **stub script module** so `-WhatIf`
  reaches them as it reaches the real module (MF4). These tests take
  `-ScriptPath` so they also run against 1.1.0 and show which bugs they
  catch (R5-R7 are the prototypes; their harness is in the temp folder
  above).
- Safety: the runner refuses elevation, so a call that slips past a mock
  fails with access denied instead of touching BitLocker. Live tests are a
  separate `Lab` set on the lab client only.

## Questions for the consultant

Each changes what operators see. My recommendation first.

- **Q1: wrong protectors, decrypt or fix in place?** Recommend: **never
  decrypt.** Fix in place (MF2): same end state (Tpm + backed-up RP), no
  unprotected window, no restart. If a step fails (for example adding Tpm
  is refused because the GPO requires a PIN), keep the existing protectors,
  log it and exit 1. No opt-in decrypt switch unless the human asks for one
  (Linny would accept one with a time budget). The human should know it's a
  behaviour change: machines with TpmPin today get decrypted and come back
  as Tpm; after the fix they come back as Tpm without the decrypt, or stay
  TpmPin with exit 1 where policy forbids TPM-only.
- **Q2: the decrypt wait without timeout.** Recommend: removed with Q1.
  If any decrypt survives, bound it at 20 minutes (under Intune's 30) and
  exit 1, letting the next run continue.
- **Q3: suspended volumes with protectors.** Recommend: leave alone, log a
  warning, exit 0; Windows resumes after the reboot count, and an admin may
  have suspended it on purpose. Linny prefers resuming an indefinite
  (count 0) suspension; that's defensible but re-enables something a person
  turned off, so I'd want the human's word. The clear-key (device
  encryption) case is different: activate it (add RP, back up, add Tpm,
  `Resume-BitLocker`), because that's the script's job.
- **Q4: `-Restart` on a compliant machine.** Recommend: restart only when
  needed (MF9). Operators who rely on `-Restart` as "always reboot" lose
  that; the help never promised it.
- **Q5: exit code and politeness with `-Restart`.** Recommend: exit 0 once
  a needed restart is started, and keep `Restart-Computer` with the
  30-second delay for now (smallest change); Linny's `shutdown.exe /t 600`
  with a message is better for users, but it changes timing operators may
  depend on. Human's call.
- **Q6: back up recovery passwords on already-compliant volumes every
  run?** Recommend: yes (SF8, PaulBlart M4); it's the only proof of escrow.
  Whether a repeat backup of the same protector adds AD objects is a
  Hypothesis for the lab.
- **Q7: 3010 under Intune platform scripts.** Intune treats any non-zero
  exit from a platform script as a failure and retries it (Win32 apps map
  3010 to a soft reboot). Recommend: keep 3010 as decided and document it,
  so operators deploying as a platform script know a "failure" can mean
  "restart pending".
- **Q8: external USB disks reported as Fixed (C2).** Recommend: no change
  now; ask Dinny.

## For Linny

- Lab checks before the rewrite lands: whether `Add-BitLockerKeyProtector
  -TpmProtector` on a `TpmPin` volume fails (`FVE_E_PROTECTOR_EXISTS`) or
  replaces; whether decrypting data volumes clears the OS volume's
  auto-unlock keys; what `Get-BitLockerVolume` returns under
  `powershell.exe -File ... -WhatIf` (KNOWLEDGE.md hypotheses); whether a
  repeat backup duplicates AD objects; how `EncryptionSuspended` is resumed.
- Q3: we differ on indefinite suspensions; your view on who suspends with
  count 0 in practice would settle it.

## For Commela

M3 as planned, plus: `.SYNOPSIS`, `.OUTPUTS` with the exit codes, a plain
description of what the script changes (encryption, protector changes,
restart only when needed), `.PARAMETER WhatIf/Confirm`, README exit-code
table, README release link (`OZO-Windows-Enable-BitLocker` to this repo's
name), "if `off`" wording, title typo "OZ AD". Wait for the rewrite before
the help, so it describes the new behaviour.

## For Lawra

`.COPYRIGHT` (`:8`) lacks "only" and a copyright holder; the OZO standard is
GPL-2.0-only. Also PaulBlart's suggestion that release notes tell operators
to rotate recovery passwords already printed to tool logs (MF7): wording.

## Outside scope, noticed

- None in other repos.
