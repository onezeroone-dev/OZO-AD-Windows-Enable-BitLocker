# Test re-audit: OZO AD Windows Enable BitLocker 1.2.0 after F1-F9 and D6 (2026-12-13)

Auditor: Contesta. Branch `development`, commit `54af1ed` (version 1.2.0,
unreleased). Follows `contesta-audit-2026-12-12.md` (F1-F12).

## Verdict

**Green, but N2 is unsound against Windows' documented behaviour.** All 263
tests pass, lint is clean, and the N1 secret-read guard works: both leak
mutants were killed. But the fake models a failed hardware test the way
PaulBlart remembered it (protectors kept), while Microsoft documents that a
failed test **removes every key protector**. In the documented state the
script still restarts the machine on every run and exits 0, which is the
loop N2 was meant to stop (**G1**, broken, code and fake). Separately, 7 of my
10 mutants survived: per-step N3 handling (4), the fake ignoring the CIM
namespace and argument names (2), and `S_FALSE` from the AD backup (1).
Pshelly's figures check out: 263/263, lint 0, old-code 94 of 108 failing.

## The run

| | |
|---|---|
| Command | `env -u PSModulePath powershell.exe -NoProfile -ExecutionPolicy Bypass -File '.\Tests\Invoke-UnitTests.ps1'` (KNOWLEDGE.md, agent Bash form) |
| Directory | repo root |
| Environment | Windows 11 Pro 10.0.26300, Windows PowerShell 5.1.26100.9818 Desktop, Pester 6.2.0, PSScriptAnalyzer 1.25.0, pwsh present (7 parse test), unelevated |
| Exit code | 0 |
| Counts | 263 passed, 0 failed, 0 skipped, 0 inconclusive, 0 not run |
| Time | 512 s |

```
[+] ...\Tests\Unit\File.Tests.ps1 21.35s (10 tests)
[+] ...\Tests\Unit\Functions.Tests.ps1 22.51s (145 tests)
[+] ...\Tests\Unit\Script.Tests.ps1 466.71s (79 tests)
[+] ...\Tests\Unit\Structure.Tests.ps1 1.49s (29 tests)
Tests completed in 512.18s
Tests Passed: 263, Failed: 0, Skipped: 0, Inconclusive: 0, NotRun: 0
```

One official run, with no reruns. The 10 mutant runs below each ran the full
suite on a copy. Every test that a mutant didn't affect passed in all of them,
so I saw no flakiness. Lint: `Invoke-ScriptAnalyzer -Path . -Recurse -Settings
.\PSScriptAnalyzerSettings.psd1` on 5.1 gave 0 findings, exit 0.

## Old-code check (1.1.0)

I took the copy with `git show 61b4947:ozo-ad-windows-enable-bitlocker.ps1`
(byte-identical to `v1.1.0`) into `%TEMP%\contesta-bl2\old110\` and ran the
same command with `-ScriptPath <copy> -Output Detailed`. **108 ran: 94
failed, 14 passed, runner exit 94 (156 s)**, which matches Pshelly's record.
The 14 that pass are the ones she listed: E2, O6, P2, W64d (plain name),
S1 x4, S1b x4, S6b Resume-BitLocker and S6c. Those are behaviours 1.1.0 shared
or never had, so they aren't bug proofs. Caveat: H1 fails on 1.1.0, but on
1.2.0 it passes in a state Windows doesn't produce (G1), so as a proof of N2
it is weaker than it looks.

## Is the fake CIM layer faithful to Win32_EncryptableVolume?

I compared it with Microsoft's `BitLocker.psm1` (System32, 3,864 lines) and the
Learn pages for the 17 methods and the class (fetched 2026-12-13).

**Matches (Verified by reading):** every method name; every argument name
the script passes, which is the same as the psm1 calls (ProtectKeyWithNumericalPassword
`FriendlyName/NumericalPassword = $null` :1294; ProtectKeyWithTPM :1461;
EncryptAfterHardwareTest `EncryptionMethod/EncryptionFlags` :3240;
ProtectKeyWithExternalKey with no arguments and then EnableAutoUnlock :2600-2615;
EnableKeyProtectors :867; Backup :2341); the numbers for ConversionStatus 0-5,
WipingStatus 2/3, ProtectionStatus 0-2, LockStatus 0/1, KeyProtectorType 0-10
and TestStatus 0-2 (psm1 :21-23); the return codes 0x80310000, 0x80310031
(FVE_E_PROTECTOR_EXISTS) and 0x8031001D (FVE_E_KEY_REQUIRED); IsAutoUnlockEnabled
failing on the OS volume (Learn: FVE_E_NOT_DATA_VOLUME); GetConversionStatus
failing on a locked volume; -WhatIf skipping Invoke-CimMethod. The psm1 comment
at :3436 ("The volume may have been previously implicitly initialized through
adding protectors") supports skipping `PrepareVolumeEx`. That is still Inferred
and should be checked in the lab.

**Diverges:**

| # | Fake | Windows (documented) | Effect on the tests |
|---|---|---|---|
| D-a | Failed hardware test keeps the protectors (`OZOTestSupport.ps1:80`; H1 `Script.Tests.ps1:201` uses Tpm+RP) | TestStatus 1: "Volume encryption did not start. All key protectors were removed." Results also vanish "after any changes in conversion or after the next computer restart" (gethardwareteststatus-win32-encryptablevolume) | **G1**: N2 is tested only in a state Windows doesn't produce |
| D-b | `Get-CimInstance` ignores `-Namespace` (`FakeBitLocker.psm1:303-321`) | Win32_EncryptableVolume exists only in `Root\CIMV2\Security\MicrosoftVolumeEncryption` | A4 survived: a wrong namespace would pass every test and fail on every real machine |
| D-c | `Invoke-CimMethod` ignores argument names it doesn't use (`:338-348`) | CIM rejects unknown parameter names (Inferred) | A5 survived (`EncryptionMethd` typo) |
| D-d | Backup never returns `S_FALSE` (`:401-405`) | Returns 1 (S_FALSE) when Group Policy doesn't permit AD backup | A6 survived. The script treats 1 as a failure today (correct), but nothing pins it down |
| D-e | GetKeyProtectors always succeeds; with no protectors it returns `VolumeKeyProtectorID = $null` (`:361-367`) | Learn lists FVE_E_NOT_ACTIVATED 0x80310008 ("Add a key protector to enable BitLocker") and doesn't say what an empty volume returns | If a never-protected volume returns 0x80310008, `Get-OZOKeyProtector` throws on an unlocked volume and every fresh machine exits 1. Probably not, since the psm1 would break the same way and `Get-BitLockerVolume` works on decrypted volumes, but that is **Inferred**. Lab |
| D-f | ProtectKeyWithTPM refuses when *any* TPM-type protector exists (`:406-408`) | Learn: "A key protector of this type already exists"; psm1 `Add-TpmProtectorInternal` adds Tpm *then* deletes TpmPin etc. (:1461-1497), which suggests WMI allows Tpm next to TpmPin | The script never adds Tpm when a TPM-type protector exists, so this doesn't matter today. Lab |
| D-g | EncryptAfterHardwareTest: generic error without a TPM-type protector, allowed on data volumes (`:425-431`) | FVE_E_NO_PROTECTORS_TO_TEST 0x8031003B (External Key also qualifies); FVE_E_NOT_OS_VOLUME on data volumes | The script calls it only on the OS volume, after a TPM-type check. Note |
| D-h | Encrypt accepts a volume with no key (`:432-436`) | FVE_E_CANNOT_ENCRYPT_NO_KEY 0x8031002E | The backup-first order prevents this. Note |
| D-i | EnableAutoUnlock doesn't check the OS volume (`:450-455`) | FVE_E_OS_NOT_PROTECTED 0x80310020 unless the OS volume is protected or encrypting | Data volumes are processed only after the OS volume is FullyEncrypted. Note |
| D-j | TestError for a failure is 0x80280003 | Documented TestErrors are 0x8031003C/3D/3F/41/43 | Cosmetic |
| D-k | Locked volume returns the stored ProtectionStatus | GetProtectionStatus gives 2 (Unknown) when locked | The F3 row (Locked + On) is in-process only. Harmless |

Also a note on the code: psm1 `Test-TpmProtectorNeededInternal` counts
`TpmNetworkKey` (9) as a TPM-type protector, and the script's list
(`:878`, `:1215`, `:1388`, `:1531`) doesn't. That matters only for an OS
volume whose only TPM-type protector is TpmNetworkKey, which is unlikely
because Network Unlock sits beside a TPM protector.

## Would SecretReads catch a recovery-password leak?

Yes, for every route that goes through the faked commands. `SecretReads` is
written by the BitLocker cmdlet fakes, by `GetKeyProtectorNumericalPassword`
and by a non-null `NumericalPassword` passed in. It is asserted in K1-K8
(`Script.Tests.ps1:380-397`), in seven wrapper tests and in one read test
(`Functions.Tests.ps1:91-96`, `:285-298`).
- **A7** (killed, 31 failures): a hidden `GetKeyProtectorNumericalPassword`
  call, with its name built by concatenation so that S5b/S6c can't see it,
  inside `Invoke-OZOVolumeMethod` on every backup. The SecretReads tests and
  the exact call lists caught it.
- **A8** (killed, 6): a literal NumericalPassword passed in. Caught by K2-K6
  and the wrapper test.
- Routes the fake can't see: `manage-bde` (S1b forbids the text), a
  module-qualified `BitLocker\...` or `CimCmdlets\...` name ("Test safety"
  `File.Tests.ps1:72-83` flags any command that is neither faked, the script's
  own nor on the harmless list), and raw .NET CIM or `[wmiclass]`. These reach
  real WMI, which fails unelevated, and the unelevated runner refuses to start
  elevated, so they fail safe (red) rather than leak.
- Limit: SecretReads models "a password entered PowerShell", which is broader
  than what module logging records. That is the right direction for a guard.
  Only PaulBlart's lab test with real module logging proves N1 end to end.

## N2: the hardware-test branches

The table rows (`Functions.Tests.ps1:66-70`) and H1-H4 (`Script.Tests.ps1:200-225`)
pin down the branches as written: A9 (Failed check removed) was killed by the
table row and H1. The branches don't match Windows, though:

- **G1 probe** (unmodified code, child process, fake machine set to the
  documented post-failure state: C: FullyDecrypted, protectors none,
  HardwareTest Failed):
  - with `-Restart`: calls `ProtectKeyWithNumericalPassword`, `Backup {ADDED-1}`,
    `ProtectKeyWithTPM`, `EncryptAfterHardwareTest`, `Start-Sleep 30` and
    `Restart-Computer`, then **exits 0**, with no error event;
  - without it: the same four CIM calls and exit 3010.
  The cause is `Get-OZOVolumeAction` (`ozo-ad-windows-enable-bitlocker.ps1:893-905`),
  which reads `HardwareTest` only when the volume still has its protectors.
  Each failed cycle also adds another recovery password to AD.
- Even with the check moved, Learn says a failed result disappears after the
  next restart or conversion change. A loop with one extra restart is still
  possible. A sound fix may need something that persists, such as the System
  event log entry for the failed test. That is a design question for Pshelly
  and PaulBlart, and the lab must confirm the real post-failure state.

## N3: declined steps

- **End-to-end probe** (child process, `-File ... -Confirm`, answers piped
  to stdin, no `-NonInteractive`): "N" to adding the recovery password gave no
  calls, the warning "Stopped changing C:, because a step was declined." and
  exit 0. "Y" then "N" gave only `ProtectKeyWithNumericalPassword`, the warning
  and exit 0. "Y" three times gave the full chain and 3010. So real
  `ShouldProcess` declines map to Declined, and the chain stops. **Verified.**
- The suite's N3 tests (`Functions.Tests.ps1:394-415`) `Mock` the wrapper to
  return "Declined", so they test the chain but not the wrappers. My
  mutants show it:
  - A1 (`Add-OZORecoveryPassword` returns "Skipped" on any decline, `:1028`):
    **survived**;
  - A2 (`Backup-OZORecoveryPassword` ignores a declined backup, `:1101`):
    **survived**;
  - A3 (`Repair-OZOVolumeProtector` carries on after the TPM step is declined,
    `:1390-1394`): **survived**;
  - A10 (the same for the auto-unlock step, `:1400-1404`): **survived**.

## Mutation testing

One exact text change per mutant, applied to a copy under
`%TEMP%\contesta-bl2\mut\<ID>\`, with the full suite run there in a child
`powershell.exe` (unelevated, five in parallel). The project's files were
never changed.

| ID | Change | Result |
|---|---|---|
| A1 | `Add-OZORecoveryPassword`: on decline return "Skipped" instead of `Get-OZOSkipResult` (`:1028`) | **survived** |
| A2 | `Backup-OZORecoveryPassword`: `$Declined = $false` (`:1101`) | **survived** |
| A3 | `Repair-OZOVolumeProtector`: TPM step stops only on Failed (`:1392`) | **survived** |
| A4 | `Get-OZOEncryptableVolume`: namespace `root\CIMV2` (`:551`) | **survived** |
| A5 | `Enable-OZOBitLocker`: argument `EncryptionMethd` (`:1220`) | **survived** |
| A6 | `Invoke-OZOVolumeMethod`: error only when `ReturnValue -gt 1`, so S_FALSE counts as success (`:637`) | **survived** |
| A7 | `Invoke-OZOVolumeMethod`: hidden `GetKeyProtectorNumericalPassword` on every backup | killed (31) |
| A8 | literal `NumericalPassword` passed in (`:1031`) | killed (6: K2-K6, wrapper N1) |
| A9 | `Get-OZOVolumeAction`: Failed test check never matches (`:895`) | killed (2: table, H1) |
| A10 | `Repair-OZOVolumeProtector`: auto-unlock step stops only on Failed (`:1402`) | **survived** |

**3 killed, 7 survived.** I didn't rerun Pshelly's 17 mutants: they aren't
in the repo as patches, so I can't verify her "17/17" directly. My A9 covers
her P1 area and was killed.

## Findings

| # | Rating | Where | Finding | Who |
|---|---|---|---|---|
| G1 | **broken** (code and fake) | `ozo-ad-windows-enable-bitlocker.ps1:893-905`; `Tests/Support/OZOTestSupport.ps1:80`; `Script.Tests.ps1:201-207`; `Functions.Tests.ps1:66` | A failed hardware test removes all protectors (Learn). The fake keeps them, so H1 passes. In the documented state the script re-enables and restarts every run, exits 0 (probe). N2 is not fixed. Test to add first, and it fails today: machine with C: FullyDecrypted, `Protectors @()`, `HardwareTest Failed`, `-Restart` -> exit 1, no `Restart-Computer`, no `Start-Sleep`, no `ProtectKeyWithNumericalPassword`, event "failed the BitLocker hardware test". Change H1 and the table row to the protector-less state (or keep both). Decide what happens after the transient status clears | Pshelly (code, tests); PaulBlart (N2 premise, rating); Linny (lab) |
| G2 | **missing** | `Functions.Tests.ps1:394-415` (A1, A2, A3, A10 survived) | Wrappers' decline mapping and two Repair steps untested. Add (a) per wrapper: an in-process test that each change wrapper returns "Declined" when ShouldProcess declines. Feasible whole-script form: child `powershell.exe -File copy -GPOName X -Confirm` with stdin redirected and answers written (no `-NonInteractive`), as my probe did. Cases: "N" to add RP -> no calls, warning, exit 0; "Y","N" (backup declined) -> only the RP add, no `ProtectKeyWithTPM`/`EncryptAfterHardwareTest`; (b) `FixProtectors` OS volume with RP only, TPM step declined -> no later steps, warning; data volume FixProtectors with auto-unlock declined -> warning, Done | Pshelly |
| G3 | **missing** (fake) | `FakeBitLocker.psm1:303-321` (A4 survived) | The fake accepts any namespace. Make it refuse Win32_EncryptableVolume outside `root\CIMV2\Security\MicrosoftVolumeEncryption` (and Win32_Tpm outside `root\CIMV2\Security\MicrosoftTpm`, Win32_Volume outside root\cimv2 or with no namespace) with a FAKE GUARD throw. Then A4 is killed by every test | Pshelly |
| G4 | **missing** (fake) | `FakeBitLocker.psm1:334-348` (A5 survived) | The fake ignores argument names. Give it a table of each method's documented in-parameters (Learn) and throw on any unknown or missing name | Pshelly |
| G5 | **missing** | `:637`, `FakeBitLocker.psm1:401-405` (A6 survived) | `S_FALSE` (1) from Backup when Group Policy forbids AD backup. Test: `Fail` variant returning 1 for Backup; assert exit 1, event "returned 0x00000001", no later step. Consider clearer wording for this case (the operator needs to know it's the GPO) | Pshelly |
| G6 | **hollow** (name) | `Functions.Tests.ps1:274-283`, `Script.Tests.ps1:366-377` | "though the BitLocker command printed one" and "the run added a recovery password, so there was one to leak": with the CIM route the fake never prints a password, so no positive control shows one could leak. These tests now only guard against the BitLocker cmdlets coming back, which S6b and K1-K8 already cover. Rename them to say so, or add a positive control: the fake writing the generated password to the warning stream when asked (a test-only switch) | Pshelly |
| G7 | note | KNOWLEDGE.md "Environment and commands" | The run takes 512 s here, more than "about 7 minutes". KNOWLEDGE.md says the old-code copy needs the same file name. The copy I took from git has LF line endings and still ran | consultant |
| G8 | note | lab | The lab assumptions are below. The green unit run proves none of them | Linny, Pshelly |

## Lab questions the fake can't settle (for a real VM run)

1. **Post-failure state:** after a forced hardware-test failure (for example,
   clear the TPM or change PCR-relevant firmware settings between
   `EncryptAfterHardwareTest` and the restart), record ConversionStatus,
   GetKeyProtectors, TestStatus and TestError, then again after one more
   restart. This decides G1.
2. GetKeyProtectors on a fixed volume that has never had BitLocker: return
   value (0 or 0x80310008) and output shape (empty array or null) (D-e).
3. ProtectKeyWithTPM on a volume with TpmPin: 0x80310031 or success (D-f).
4. EncryptAfterHardwareTest without `PrepareVolumeEx`, after
   ProtectKeyWithNumericalPassword initialised the volume (Hypothesis in
   KNOWLEDGE).
5. Backup with the GPO not permitting AD backup: return value 1 (D-d).
6. Invoke-CimMethod with an unknown argument name: error or silently ignored (D-c).
7. Encrypt (data) and ResumeConversion (paused with `manage-bde -pause`),
   EnableKeyProtectors on a clear-key device-encryption volume, IsAutoUnlockEnabled
   on the OS volume, ProtectionStatus while EncryptionInProgress.
8. PaulBlart's N1 test: elevated run with module logging `*`, then search
   events 800/4103/4104 for the real recovery password.

## What I read

In full: the script (1,705 lines), `FakeBitLocker.psm1`, `OZOTestSupport.ps1`,
`Invoke-UnitTests.ps1`, `Structure.Tests.ps1` and `File.Tests.ps1`, plus
KNOWLEDGE.md and my first audit. Most of `Script.Tests.ps1` and
`Functions.Tests.ps1`: every N1, N2, N3, K, R, W, E, V and N test and the state
table. Sampled: the O/P/W64 tests. From BitLocker.psm1: the CIM call sites,
Enable-BitLocker, Add-TpmProtectorInternal, Set-BitLockerVolumeInternal and the
constants. From PaulBlart's second review and DECISIONS: N2 and N3 only (D6,
D7). Learn: the 17 method pages and the class page. I didn't run the lab or
PowerShell 7 beyond the parse test, and I didn't rerun Pshelly's mutants.

## Mutant and probe IDs for the record

A1-A10 (table above). Probes: G1 (`N2real`, with and without `-Restart`) and
Confirm-N3 (three stdin answer sets). Scratch files are in
`%TEMP%\contesta-bl2\`.
