# Test audit: OZO AD Windows Enable BitLocker 1.2.0 (2026-12-12)

Auditor: Contesta. Branch `development`. Script and tests as at `83d4419`
(unchanged at `58bf2c5`, which added only PaulBlart's second review and D6).
D6 (N1-N4) will change the script again, so this audit covers 1.2.0 before
those fixes and needs a fresh run once they land.

## Verdict

**Green with gaps.** All 182 tests pass, the old-code check fails 59 of 67
for real reasons, and 24 of 32 mutants were killed. The state table, never
decrypt, recovery passwords in no stream, `-WhatIf` and the main exit codes
are well pinned down. Eight mutants survived, and one of them is a D4 rule:
**a failed backup while encrypting a not-yet-encrypted volume doesn't stop
the later steps in any test** (X1). One code defect was found while probing
(F1: `-WhatIf` reports a failure on a stray-TPM OS volume).

## The run

| | |
|---|---|
| Command | `env -u PSModulePath powershell.exe -NoProfile -ExecutionPolicy Bypass -File '.\Tests\Invoke-UnitTests.ps1'` (the documented command, from the agent's Bash tool, as KNOWLEDGE.md says) |
| Directory | repo root |
| Environment | Windows 11 Pro 10.0.26300, Windows PowerShell 5.1.26100.9818 Desktop, Pester 6.2.0, PSScriptAnalyzer 1.25.0, pwsh 7 present (for the 7 parse test), unelevated |
| Exit code | 0 |
| Counts | 182 passed, 0 failed, 0 skipped, 0 inconclusive, 0 not run |
| Time | 248 s (4 min 14 s wall) |

```
[+] ...\Tests\Unit\File.Tests.ps1 10.11s (10 tests)
[+] ...\Tests\Unit\Functions.Tests.ps1 7.78s (105 tests)
[+] ...\Tests\Unit\Script.Tests.ps1 228.98s (52 tests)
[+] ...\Tests\Unit\Structure.Tests.ps1 1.09s (15 tests)
Tests completed in 248.02s
Tests Passed: 182, Failed: 0, Skipped: 0, Inconclusive: 0, NotRun: 0
```

One run, no reruns. The 32 mutant runs below each ran the full suite on a
copy; every test that a mutant didn't touch passed in all 32, so no
flakiness was seen in 33 full runs (six in parallel).

The console shows `What if:` lines from the in-process wrapper tests; they
are expected output, not failures.

## Old-code check (1.1.0)

`git show v1.1.0:ozo-ad-windows-enable-bitlocker.ps1`, saved with CRLF to
`%TEMP%\ozo-bl-110\` (identical to `61b4947`, which KNOWLEDGE.md names), then
the same command with `-ScriptPath` and `-Output Detailed`.

**67 run: 59 failed, 8 passed, runner exit 59**, matching Pshelly's record.
I read every failure message. They fail for real reasons: 1.1.0 calls
`Disable-BitLocker` with 60-second sleeps (N1-N8, W4, W5), never backs up an
already-compliant volume (V1, V4, E3, O3, O4, W64a), exits 0 on every
failure (E1, E6, E8, O2, P3, P4, P6, P9, W64b, W64c), restarts a compliant
machine (V2), runs changes under `-WhatIf` (W1-W6), leaks recovery passwords
on stdout (R1-R3), misquotes `-GPOName` in the relaunch (W64d x3), changes a
folder-mounted volume (O5), and has the structural faults S1-S11. The 8 that
pass are the ones Pshelly listed as not bug proofs.

Two caveats (note):
- **P10** fails on 1.1.0 only because its fault hook replaces
  `Get-OZOVolumeAction`, which 1.1.0 doesn't have; on 1.1.0 it proves nothing
  (it is a good test on 1.2.0, killed X4).
- Several failures (V3, E5, O1, P1, P5, P7, P8) trip on the 1.2.0 event
  wording before reaching the exit-code assertion. Their behaviour does
  differ on 1.1.0 too, so the result stands, but a test that fails on a
  message before it checks behaviour is a weaker bug proof.

## Mutation testing

Each mutant is one exact text change to a copy of the repo under
`%TEMP%\contesta-mut\<ID>\`, with the full suite run there by a harness that
refuses elevation. Every BitLocker, TPM, restart and sleep command stayed
under the suite's fakes; no mutant calls anything module-qualified. The
project's files were never changed.

| ID | Change | Result |
|---|---|---|
| M1 | `Get-OZOVolumeAction`: drop the `LockStatus -eq "Locked"` test | **survived** |
| M2 | TPM-type list reduced to `Tpm` only | killed (4) |
| M3 | protection Off: always `Activate` (`Types.Count -ge 0`) | killed (4: table, N1, N8) |
| M4 | `EncryptionSuspended` returns `Refuse` | killed (2) |
| M5 | default returns `Compliant` instead of `Refuse` | killed (4) |
| M6 | `PendingRestart` without the OS-volume test | killed (1) |
| M7 | drop the `ProtectionStatus -eq "Unknown"` test | killed (1) |
| M8 | wipe statuses not treated as encrypted | killed (2) |
| M9 | data volume needs a TPM protector too | killed (1) |
| M10 | drive-type test removed | killed (2) |
| M11 | `EncryptionInProgress` always `InProgress` | killed (1) |
| X1 | `Encrypt` action: ignore a failed backup (line 1130) | **survived** |
| X2 | restart failed returns 0 instead of 1 (line 1274) | **survived** |
| X3 | `-WhatIf` restart branch removed | killed (W1, W2, W6) |
| X4 | main `Catch` sets exit code 0 | killed (P10) |
| X5 | relaunch returns 0 instead of the child's code | killed (R1 x2, W64b, W64c) |
| X6 | any `Failed` returns 0 | killed (7) |
| X7 | restart needed returns 0 instead of 3010 | killed (5) |
| X8 | `Repair-OZOVolumeProtector` ignores a failed backup | killed (2) |
| X9 | `Add-OZOTpmProtector` without its `ShouldProcess` guard | killed (4) |
| X10 | backup `ShouldProcess` always true | killed (6) |
| X11 | `Restart-OZOComputer` without its `ShouldProcess` guard | killed (3) |
| X12 | `Add-BitLockerKeyProtector -RecoveryPasswordProtector` with `-WarningAction Continue` | killed (5, incl. R1-R3 behaviourally) |
| X13 | `Enable-BitLocker` with `-WarningAction Continue` | killed (4, incl. R2, R3) |
| X14 | suspended volume backed up | killed (N8 only; N1 lets it through) |
| X15 | no OS volume returns 0 (line 1231) | **survived** |
| X16 | restart declined (`Skipped`) returns 0 instead of 3010 | **survived** |
| X17 | `Get-OZOBitLockerVolume` doesn't turn off the global `-WhatIf` | killed (3) |
| X18 | `FixProtectors` ignores a failed repair | killed (N5) |
| X19 | `ResumeEncryption` ignores a failed repair (line 1114) | **survived** |
| X20 | `Activate` ignores a failed `Resume-BitLocker` (line 1102) | **survived** |
| X21 | data `Encrypt` ignores a failed `Encrypt` method (line 1143) | **survived** |

**24 killed, 8 survived** (M1, X1, X2, X15, X16, X19, X20, X21).

## Behaviour probes (unmodified code, under the fakes)

Child runs of the unmodified 1.2.0 copy, to learn what untested paths do:

| Probe | Situation | Result |
|---|---|---|
| Pa, Pa2 | `-WhatIf` (`-File` and `&`), OS FullyDecrypted with only a stray `Tpm` protector | **exit 1**, error "Not removing key protector {TPM-C-1} from C:, because it is the volume's only protector"; no calls (F1) |
| Pb | restart fails with `-Restart` | exit 1, error logged |
| Pc | no OS volume | exit 1 |
| Pd | backup fails while encrypting the OS volume | exit 1, stops after the backup: correct, but untested (X1) |
| Pe | data volume needing activation | RP, backup, `Resume-BitLocker`, auto-unlock; exit 0 |
| Pf | `-File -WhatIf -Restart`, pending restart | exit 0, no calls |
| Pg | `-File -WhatIf`, unencrypted data volume | exit 0, no calls |

## Findings

| # | Rating | Where | Finding | Who |
|---|---|---|---|---|
| F1 | **broken** (code) | `ozo-ad-windows-enable-bitlocker.ps1:805-813`, reached from `:1134-1136` | Under `-WhatIf`, an OS volume that is FullyDecrypted with a stray TPM-type protector and no recovery password logs an error and exits 1: the add was skipped, so the "only protector" check (which runs before `ShouldProcess`) sees the stray protector alone. The real run succeeds (E4). D3/D5: `-WhatIf` should change nothing and exit 0. Fix idea: skip the removal (or do the check after `ShouldProcess`) when an earlier step was simulated. Test: W7 below. | Pshelly |
| F2 | **missing** | `:1129-1130`; X1 survived | D4 "stop if a backup fails" isn't tested on the `Encrypt` path. Test: OS FullyDecrypted, no protectors, `Fail["Backup-BitLockerKeyProtector"]="*"`; assert calls are exactly `Add ... RecoveryPasswordProtector`, `Backup ... {ADDED-1}` (no `Remove-`, no `Enable-BitLocker`) and exit 1. Second case: OS FullyDecrypted with `Tpm` only, same failure; assert no `Remove-BitLockerKeyProtector`. Third: data volume FullyDecrypted, assert no `Invoke-CimMethod D: Encrypt`. | Pshelly |
| F3 | **missing** | `Functions.Tests.ps1:56`, `Script.Tests.ps1:162`; M1 survived | Every locked-volume row also has protection `Unknown`, so the `Locked` test itself is never exercised. Add a table row: Data, FullyEncrypted, protection `On`, protectors `RecoveryPassword`, lock `Locked` → `Refuse`. | Pshelly |
| F4 | **missing** | `:1272-1279`; X2, X16 survived | Restart outcomes other than Done: (a) `Fail["Restart-Computer"]="*"` with `-Restart` on an unencrypted OS volume → exit 1 and event "Unable to restart the computer"; (b) restart declined: in-process, dot-source the functions, mock `Restart-OZOComputer { "Skipped" }` and the volume/precondition functions, call `Invoke-OZOEnableBitLocker -Restart $true` → 3010 (D5). | Pshelly |
| F5 | **missing** | `:1228-1231`; X15 survived | No OS volume (D5: exit 1). Machine with only a Data volume → exit 1, event "No operating system volume found.", no calls. | Pshelly |
| F6 | **missing** | `:1102`, `:1113-1115`, `:1143`, `:1146`; X19, X20, X21 survived | Failure paths of the less common actions: `Activate` with `Fail["Resume-BitLocker"]` → exit 1; `ResumeEncryption` with a backup failure → no `ResumeConversion` call, exit 1 (also a D4 backup-first case); data `Encrypt` with `Fail["Invoke-CimMethod-Encrypt"]=@("D:")` → exit 1 and no auto-unlock; data auto-unlock failure → exit 1. Also the happy paths not yet in a whole-script test: data `Activate` (probe Pe) and `ResumeEncryption` with a missing recovery password. | Pshelly |
| F7 | **hollow** (partly) | `Script.Tests.ps1:58` | N1 "left alone" allows any `Backup-*` call on C:, but D5 says suspended volumes aren't backed up either. X14 was killed only by N8 (data volume). Tighten N1 to `Get-OZOChildCall` empty for C:. | Pshelly |
| F8 | **missing** (structure) | `Structure.Tests.ps1:100`, `:130-135` | `ChangeCommands` leaves out `Invoke-CimMethod` and `Restart-Computer`, so S5/S7 don't check them (both are guarded today). S1 forbids the cmdlets but not the WMI route to decryption: add `Decrypt`, `DisableKeyProtectors` and `manage-bde` to the forbidden text. | Pshelly |
| F9 | **missing** | `Script.Tests.ps1:277-291` | `-WhatIf` cases lack the stray-TPM OS volume (F1), an unencrypted data volume, and `-File` mode with a pending restart. Add W7 (OS FullyDecrypted, `Tpm` only, `-WhatIf`, both modes → no calls, exit 0; fails today), W8 (probe Pg), W9 (probe Pf). | Pshelly |
| F10 | note | old-code check | P10 doesn't apply to 1.1.0; V3, E5, O1, P1, P5, P7, P8 fail on message text before the exit code. Consider asserting the exit code first, so the old-code failure shows the behaviour. | Pshelly |
| F11 | note | `KNOWLEDGE.md` "Environment and commands" | Says the suite takes "about 3 minutes" and, in the table, 4.7; today 4 min 14 s. The old-code line names `61b4947` while the brief used tag `v1.1.0`; both give the same file. Minor. | consultant |
| F12 | note | lab | The fakes encode every BitLocker behaviour assumption listed under "Lab questions still open"; the green unit run doesn't prove those. Unchanged from KNOWLEDGE.md. | Linny, Pshelly (lab) |

## What's sound

- The state table: 31 rows, 10 of 11 decision mutants killed (M1 is F3).
- Never decrypt: S1/S2 structurally and N1-N8 behaviourally; 1.1.0 fails
  them all.
- Recovery passwords in no stream: positive controls show the fake really
  printed one; X12/X13 killed behaviourally by R1-R3, not only by S6.
- `-WhatIf`: wrappers, global-preference handling and whole-script runs in
  both start modes; X3, X9-X11, X17 killed.
- Exit codes 0, 1 and 3010 and the relaunch pass-through; X4-X7 killed.
- Test safety: unelevated runner, fake module guards (TEMP-only machine
  file), `Test safety` check that every called command is faked or harmless.
  I found no path in the suite that reaches a real BitLocker, TPM, Secure
  Boot or restart command.

## What I read

In full: the script (1,304 lines), all four test files, `OZOTestSupport.ps1`,
`FakeBitLocker.psm1`, `Invoke-UnitTests.ps1`, KNOWLEDGE.md, DECISIONS.md
D3-D6, the README test section, the pitfalls file's "Running Windows
PowerShell 5.1 alongside PowerShell 7" and "Exit codes and -WhatIf"
sections. Headlines only: PaulBlart's second review (N1-N4). Not run: the
lab (no Integration tests exist), PowerShell 7 beyond the parse test.

## Mutant IDs for the record

M1-M11 (`Get-OZOVolumeAction`), X1-X21 (exit codes, `ShouldProcess`,
streams, failure paths), probes Pa-Pg; as in the tables above.
