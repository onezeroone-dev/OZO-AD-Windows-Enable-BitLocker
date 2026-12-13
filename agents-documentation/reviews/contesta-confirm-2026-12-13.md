# Release confirmation run: OZO AD Windows Enable BitLocker 1.2.0 (2026-12-13)

Auditor: Contesta. Branch `development`. This is the official run for the
release. It covers everything since `contesta-audit-4-2026-12-13.md` (at
`4971a71`): Pshelly's J1, J3, J4 and S12 tests, the four HelpMessage
strings, and Commela's docs pass M3.

## Verdict

**Green and sound.** All 370 tests pass, as expected, and lint is clean.
The new tests assert what they claim. All three of my mutants were killed,
including K1, the only survivor in audit 4. Commela's claim that the docs
pass left the code alone holds: the comment-stripped tokens of the script at
`4971a71` and at `HEAD` are identical apart from the four HelpMessage
strings. The help `.DESCRIPTION` is 2,420 characters, under the 4,000 limit.

## The run (official)

| | |
|---|---|
| Command | `env -u PSModulePath powershell.exe -NoProfile -ExecutionPolicy Bypass -File '.\Tests\Invoke-UnitTests.ps1'` (KNOWLEDGE.md, agent Bash form) |
| Directory | repo root, clean tree at `a07a3a8` |
| Environment | Windows 11 Pro 10.0.26300, Windows PowerShell 5.1.26100.9818 Desktop, Pester 6.2.0, PSScriptAnalyzer 1.25.0, unelevated, Mountain Standard Time (UTC-7) |
| Exit code | 0 |
| Counts | 370 passed, 0 failed, 0 skipped, 0 inconclusive, 0 not run |
| Time | 235.7 s (10:52 to 10:56 MST) |

```
[+] ...\Tests\Unit\File.Tests.ps1 7.59s (10 tests)
[+] ...\Tests\Unit\Functions.Tests.ps1 25.77s (219 tests)
[+] ...\Tests\Unit\Script.Tests.ps1 201.54s (107 tests)
[+] ...\Tests\Unit\Structure.Tests.ps1 737ms (34 tests)
Tests completed in 235.68s
Tests Passed: 370, Failed: 0, Skipped: 0, Inconclusive: 0, NotRun: 0
```

There was one official run and no reruns. Per file, the counts are audit 4's
plus the new tests: Functions 213 + 6 (J3 2, J4 4), Script 106 + 1 (N7d),
Structure 30 + 4 (S12).

**HEAD moved after the run.** Commela committed `4351433` (GUIDE.md and
agents-documentation/LOG.md only) while my mutants were running. No test
reads either file, and nothing under test changed, so this result also
stands for `4351433`.

- **Lint:** `Invoke-ScriptAnalyzer -Path . -Recurse -Settings
  .\PSScriptAnalyzerSettings.psd1` on 5.1: **0** findings. At Information
  level, the script has 0.
- **Files:** the script, all four test files and the fake are ASCII and
  CRLF, with no control characters.
- **PowerShell 7:** no run, by design (the runner is `#Requires -PSEdition
  Desktop`). `File.Tests.ps1` checks that the script parses in 7.

## Docs pass: is the code unchanged?

I parsed the script at `4971a71` and at `HEAD` with the PowerShell 5.1
parser, dropped the `Comment` tokens, collapsed runs of newlines, and
compared kind and text token by token. Both versions have 8,711 tokens.
Exactly four differ, all of them the HelpMessage `StringExpandable` tokens
on `$GPOName`, `$Restart`, `$SkipSecureBootCheck` and `$RetryHardwareTest`
(old lines 62-65, new lines 72-75). The comparison drops comment tokens,
so I checked the directives in comments separately: the three `#Requires`
lines are identical, and in `<#PSScriptInfo>` only `.COPYRIGHT` changed
(Lawra's GPL-2.0-only wording). `.VERSION` is still 1.2.0. **Commela's
claim is confirmed.**

Help: `GetHelpContent().Description` is 2,421 characters (2,420 trimmed,
the same as `Test-ScriptFileInfo` reports). The limit is 4,000. At
`4971a71` it was 2,348.

## What the new tests prove

- **N7d (J1), `Tests/Unit/Script.Tests.ps1:108`:** a whole-script run with
  a data volume that has a clear key and only an external key, with
  auto-unlock on. It asserts the exact call list (C: backup, D: add a
  recovery password, back up `{ADDED-1}`, `EnableKeyProtectors`), the
  Activate event, the absence of the "suspended" event, and exit 0. Because
  the list is exact, it proves that no second external key is added and
  that nothing is removed (the fake records every change). It killed L1b
  alongside the table row, so the data half of L1 now has two killers.
- **J3, `Tests/Unit/Functions.Tests.ps1:838`:** two rows feed
  `Get-OZOKeyProtector` a `VolumeKeyProtectorID` of `$null` and of `@("")`.
  Each asserts that no protectors come back and that `GetKeyProtectorType`
  is called zero times. Both rows killed K1.
- **J4, `Tests/Unit/Functions.Tests.ps1:850`:** four rows pin the fake's TPM
  rule, for both the CIM `ProtectKeyWithTPM` and the `Enable-BitLocker`
  cmdlet fake (now aligned). They assert the return code or error and the
  final protector state (exactly one Tpm, and the right count). The error
  filter keeps only messages that start with "Fake:". It drops the 5.1
  `StopUpstreamCommandsException` noise, and it can't hide a refusal,
  because the refused rows require 0x80310031 and every row also checks
  the state.
- **S12, `Tests/Unit/Structure.Tests.ps1:177`:** each of the four parameters
  has exactly one HelpMessage, it isn't empty, and it starts with
  "Specifies " or "Indicates that ". This checks the form, not the exact
  text, which is what the test name claims. It killed HM1.

## Mutants

Each mutant is one exact edit, matched exactly once, made in a local clone
under `%TEMP%\contesta-bl5\mut\<ID>`, checked out at `a07a3a8`. I verified
each with `git diff` (one line, ASCII, CRLF, tests identical). Each clone
ran the full suite in its own `powershell.exe`, three at a time, after the
official run had finished. The project's files were never edited.

| ID | Change (`ozo-ad-windows-enable-bitlocker.ps1`) | Result | Killed by |
|---|---|---|---|
| K1 | the `IsNullOrEmpty` filter on `GetKeyProtectors` output removed (:701) | **killed** (2) | both J3 rows |
| L1b | data condition back to the old rule: `$HasRecoveryPassword -eq $false` -> `$Types.Count -eq 0` (:1073) | **killed** (2) | table row Data Off ExternalKey -> Activate; N7d |
| HM1 | `$GPOName` HelpMessage back to the old "BitLocker settings GPO name" (:72) | **killed** (1) | S12 GPOName |

**3 killed, 0 survived.** In each mutant run, every test the mutant didn't
touch passed (368, 368 and 369), so I saw no flakiness.

Tooling note: my first set of copies used `git archive`. That left out
`Tests/` (export-ignore), and my edit helper added a BOM. I found both
before any run, threw those copies away, and rebuilt them as clones with a
BOM-free writer. Only the rebuilt copies were run.

## Findings

Nothing is broken, hollow, fragile or missing for this scope.

| # | Rating | Where | Finding | Who |
|---|---|---|---|---|
| C1 | note | `Tests/Unit/Structure.Tests.ps1:177` | S12 checks the HelpMessage's form, not that it matches the `.PARAMETER` help. If the two drift apart, it stays green. That's acceptable: the test claims only the form. | none needed |
| C2 | note | audit 4 J2, J5 | Still open as notes. Nothing has changed them. | none needed |

## For the record

- Mutants: K1, L1b, HM1 killed. K1 was audit 4's only survivor, so every
  mutant from audits 4 and 5 has now been killed.
- Scratch: `%TEMP%\contesta-bl5\` (`official.txt`, `old.ps1`/`new.ps1`,
  `tools\tokcmp.ps1`, `tools\help.ps1`, `tools\mutate.ps1`, `mut\<ID>`
  clones and logs).
- The output of `official.txt` contains the G6 positive control's fake
  recovery password (`999999-...`), as expected. It isn't a real secret.

## What I read

- In full: the `4971a71..HEAD` diff of the tests and the fake; the
  HelpMessage lines of the script diff; audit 4; the KNOWLEDGE.md test
  commands.
- Checked by tool rather than read: the rest of the script diff (comment
  and help changes), through the token comparison.
- Not reread: unchanged tests and code (audited before); GUIDE.md and
  LOG.md (not under test, and being edited by Commela).
- Not done: no lab or live test (not asked), no PowerShell 7 run (by
  design), no old-code (1.1.0) rerun.
