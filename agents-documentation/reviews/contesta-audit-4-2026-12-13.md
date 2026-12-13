# Test audit 4: OZO AD Windows Enable BitLocker 1.2.0 after H1-H8, D10 and the lab fixes L1-L3 (D11) (2026-12-13)

Auditor: Contesta. Branch `development`, commit `4971a71` (version 1.2.0,
unreleased). Scope: everything since `contesta-audit-3-2026-12-13.md`, so
commits `89ce600` (D10 and H1-H8) and `d3e3751` (lab fixes, D11).

## Verdict

**Green and sound.** All 359 tests pass and lint is clean. 15 of my 16
mutants were killed, including all four L1 mutants (two per condition), L3,
L2 and four D10 mutants. The one survivor (K1) was expected. It shows a
defensive filter that the fake no longer reaches, now that the fake returns
what Windows really returns. I found no hollow tests. Pshelly's claim that
B1, B3, B7, B8 and B9 are now killed is confirmed: I rebuilt all five
against the current code. The gaps that remain are low or notes. None of
them blocks a merge.

## The run (official)

| | |
|---|---|
| Command | `env -u PSModulePath powershell.exe -NoProfile -ExecutionPolicy Bypass -File '.\Tests\Invoke-UnitTests.ps1'` (KNOWLEDGE.md, agent Bash form; README's `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Tests\Invoke-UnitTests.ps1` is the same) |
| Directory | repo root, clean tree at `4971a71` |
| Environment | Windows 11 Pro 10.0.26300, Windows PowerShell 5.1.26100.9818 Desktop, Pester 6.2.0, PSScriptAnalyzer 1.25.0, unelevated, time zone Mountain Standard Time (UTC-7) |
| Exit code | 0 |
| Counts | 359 passed, 0 failed, 0 skipped, 0 inconclusive, 0 not run |
| Time | 247.2 s (4 min 11 s wall) |

```
[+] ...\Tests\Unit\File.Tests.ps1 7.97s (10 tests)
[+] ...\Tests\Unit\Functions.Tests.ps1 25.81s (213 tests)
[+] ...\Tests\Unit\Script.Tests.ps1 212.3s (106 tests)
[+] ...\Tests\Unit\Structure.Tests.ps1 1.06s (30 tests)
Tests completed in 247.19s
Tests Passed: 359, Failed: 0, Skipped: 0, Inconclusive: 0, NotRun: 0
```

There was one official run and no reruns. The counts per file match
Pshelly's recorded run (File 10, Functions 213, Script 106, Structure 30).
I ran the full suite once for each of the 16 mutants below. In every mutant
run, each test the mutant didn't touch passed, so I saw no flakiness.

- **Lint:** `Invoke-ScriptAnalyzer -Path . -Recurse -Settings
  .\PSScriptAnalyzerSettings.psd1` on 5.1: **0** findings. At Information
  level, the script has 0.
- **PowerShell 7:** there is no run. The README says the tests run in 5.1,
  and the runner refuses 7 by design (`#Requires -PSEdition Desktop`).
  `File.Tests.ps1` checks that the script parses in 7.
- **Files:** the script, both changed test files and the fake are CRLF in
  the working tree, with no control characters and no non-ASCII bytes.

## Mutants

Each mutant is one exact edit, matched exactly once, made on a full copy of
the repository under `%TEMP%\contesta-bl4\mut\<ID>`. Each ran the full suite
in its own `powershell.exe`, three at a time. The project's own files were
never edited. At the end, `git status` was clean and the script's blob hash
matched `HEAD` (`32b0f40`).

| ID | Change (`ozo-ad-windows-enable-bitlocker.ps1`) | Result | Killed by |
|---|---|---|---|
| L1a | OS condition back to the old rule: `$HasTpm -eq $false` -> `$Types.Count -eq 0` (:1013) | **killed** (3) | table rows OS Off RP and Password+RP -> Activate; N7b |
| L1b | data condition back to the old rule: `$HasRecoveryPassword -eq $false` -> `$Types.Count -eq 0` (:1013) | **killed** (1) | table row Data Off ExternalKey -> Activate |
| L1c | OS condition tests the wrong protector: `$HasTpm` -> `$HasRecoveryPassword` (:1013) | **killed** (5) | 3 table rows, N7b, N7c |
| L1d | data condition tests the wrong protector: `$HasRecoveryPassword` -> `$HasTpm` (:1013) | **killed** (3) | 2 data Suspended rows, N8 |
| L3 | `$ConfirmPreference = "None"` -> `$null = "None"` (:312) | **killed** (1) | L3 import test |
| L2 | `CimCmdlets` dropped from the import list (:316) | **killed** (3) | the N4/L2 name list, the -WhatIf import test, the L3 test |
| D10a | `$Started = $Recorded` (the retry no longer stops the marker counting) (:1777) | **killed** (4) | H8, H8c, H9, H14 |
| D10b | the early `Remove-OZOHardwareTestMarker` for a retry is put back (:1760) | **killed** (5) | H8, H8b, H8c, H8d, H14 |
| D10c | removal tests `$Started` instead of `$Recorded` (:1781) | **killed** (1) | H8e |
| D10d | the marker isn't read when retrying (:1764) | **killed** (1) | H8e |
| B1 | `$Recorded` ignores the marker's drive (:1776) | **killed** (2) | H15, H16 |
| B3 | removal ignores the marker's drive (:1781) | **killed** (1) | H16 |
| B7 | `[DateTime]::Now` instead of `UtcNow`, still with `Z` (:921) | **killed** (1) | H2 UTC test (this machine is UTC-7) |
| B8 | HardwareTestFailed never backs up a remaining recovery password (:1591) | **killed** (2) | both H4 rows |
| B9 | `Get-OZOHardwareTestMarker` accepts an empty `HardwareTestVolume` (:887) | **killed** (1) | H3 |
| K1 | the `IsNullOrEmpty` filter on `GetKeyProtectors` output removed (:677) | survived (expected) | none: see J3 |

**15 killed, 1 survived.** The B mutants are my audit-3 survivors, rebuilt
against the D10 code. Their counts match Pshelly's record.

## What the new tests prove

- **L1 (D11):** the 6 new state-table rows pin both halves of the new rule
  and its limits. OS without a TPM-type protector -> Activate (RP, and
  Password+RP). OS with Tpm only, or TpmPin+RP -> still Suspended, which
  shows that the TPM test covers every TPM type and that a missing recovery
  password doesn't trigger Activate. Data without RP (ExternalKey) ->
  Activate. Data with RP only -> Suspended, which is D11's documented limit,
  pinned. N7b is a whole-script run of the lab state: an exact call list
  (backup, TPM, EnableKeyProtectors), the new event text, the absence of
  the old text, and exit 0. N7c guards the other side. Each condition is
  killed separately, both by reverting it to the old rule and by swapping in
  the wrong variable.
- **L3:** the in-process test sets the caller's `$ConfirmPreference` to
  `Low`. It checks that every `Import-Module` sees `None` and that the
  caller's value is untouched. A real killer, though the only one (J2).
- **L2 and the 2 changed import tests:** the name list now starts with
  CimCmdlets by full path, and the -WhatIf test expects five imports. L2 is
  killed three times.
- **D10:** H8 asserts `Set C:` with no `Remove` first, and a new start time.
  H8b/H8c/H8d/H9 cover the refused, declined, failed and simulated retry,
  each asserting that the marker is kept with its original values. H8e
  covers removal on an encrypted volume with a retry. Every way I could
  find to break the `$Recorded`/`$Started` split went red.
- **Fake changes:** `GetKeyProtectors` with no protectors now returns 0 and
  an empty `String[]`, which matches the lab (KNOWLEDGE.md "CIM facts"). The
  CIM `ProtectKeyWithTPM` now refuses only a second Tpm, which also matches
  the lab. Neither change is pinned by a test of its own (J3, J4).

## Findings

Ranked by severity. Nothing is broken, hollow or fragile.

| # | Rating | Where | Finding | Who |
|---|---|---|---|---|
| J1 | missing (low) | `Tests/Unit/Functions.Tests.ps1:71`; script :1013 (L1b) | The data half of L1 rests on one table row. No whole-script run activates a data volume with partial protectors. Suggested child test: OS volume compliant; D: Data, FullyEncrypted, protection Off, protectors `@("ExternalKey")`, auto-unlock on. Expect exit 0, D: calls = add RP, back up the new ID, `EnableKeyProtectors` (and no second `ProtectKeyWithExternalKey` if auto-unlock is already on), and the event "D: is encrypted with a clear key and is missing its protectors". That pins what Activate does with the existing external key. | Pshelly |
| J2 | note | `Tests/Unit/Functions.Tests.ps1:692`; script :312 | L3 has one killer, in-process, and the fake replaces `Import-Module`. So the suite proves that the preference is set, not that a real console stops asking. The lab's console run verified the real behaviour (KNOWLEDGE.md L3). That's acceptable as is. Re-check on a real console if the import code changes. | none now; lab on change |
| J3 | note | script :677; `FakeBitLocker.psm1:400` (K1 survived) | Now that the fake returns an empty array, nothing feeds `GetKeyProtectors` a `$null` `VolumeKeyProtectorID`, so the `IsNullOrEmpty` filter is untested. The lab saw only the empty array, so this is defensive code. Optional in-process test: `Get-OZOVolumeProperty` mocked to return `VolumeKeyProtectorID = $null` -> the snapshot's `Protectors` is empty and no `GetKeyProtectorType` call is made. | Pshelly (optional) |
| J4 | note | `FakeBitLocker.psm1:448`, `:221` | No test pins the fake's new TPM rule (a second Tpm refused with 0x80310031, Tpm next to TpmPin allowed). The script never adds a Tpm beside any TPM-type protector, so the suite can't see the change either way. The exact call lists still catch a script that tried. Separately, the `Enable-BitLocker` cmdlet fake (:221) still refuses any TPM-type protector, unlike the CIM fake and the lab. The script no longer calls it, so it's harmless, but it's inconsistent. Optional: a fake self-test for the CIM rule, and align or comment :221. | Pshelly (optional) |
| J5 | note | `Tests/Unit/Script.Tests.ps1:289` | In H8b, the `Start-Sleep` assertion repeats the one before it: the fake records `Start-Sleep` in `Calls` (`FakeBitLocker.psm1:530`), which is already asserted empty. It isn't hollow, only redundant. Leave it or drop it. | none needed |

## For the record

- Mutants: L1a, L1b, L1c, L1d, L3, L2, D10a-D10d, B1, B3, B7, B8, B9 killed;
  K1 survived (expected, J3).
- Scratch: `%TEMP%\contesta-bl4\` (`official.txt`, `mut\<ID>` copies and
  logs, `mut-summary.txt`, `tools\`).
- Tooling note: my first L3 copy lost one indentation space when its line
  was removed (cause not found). I rebuilt it as `$null = "None"`, which
  keeps the layout, before any run. Only the rebuilt copy was run.

## What I read

- In full: the `31375f3..4971a71` diff of the script, the fake and both
  changed test files; STATUS.md; KNOWLEDGE.md; LOG.md entries of
  2026-12-13; DECISIONS D10 and D11; my third audit; the runner; the
  README's Testing section; the 5.1 run and mutation-safety sections of the
  pitfalls file, plus its headlines.
- Sampled: the test helpers (`Get-OZOMarkedMachine`, `Get-OZOChild*`), the
  fake's TPM, `EncryptAfterHardwareTest` and `Start-Sleep` fakes, and the
  script's marker helpers, decision function and HardwareTestFailed branch.
- Not reread: unchanged parts of the script and tests (audited before).
- Not done: no lab or live test (not asked), no PowerShell 7 run (by
  design), no old-code (1.1.0) rerun.
