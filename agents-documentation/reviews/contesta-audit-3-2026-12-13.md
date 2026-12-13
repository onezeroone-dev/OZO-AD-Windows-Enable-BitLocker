# Test audit 3: OZO AD Windows Enable BitLocker 1.2.0 after G1 (D8) and G2-G6 (2026-12-13)

Auditor: Contesta. Branch `development`, commit `31375f3` (version 1.2.0,
unreleased). Follows `contesta-audit-2-2026-12-13.md` (G1-G8).

## Verdict

**Green and sound, with small gaps.** All 338 tests pass, and lint is clean.
G1 is fixed and the D8 tests test the behaviour D8 describes: 7 of my 12 D8
mutants were killed. The 5 that survived are edge cases (H1-H5 below): a
marker left for another drive letter, the UTC time stamp, an empty registry
value, and one branch that the fake can't reach. Pshelly's G2-G6 claims check
out exactly. A1-A6 and A10 were all killed, with the same failure counts she
recorded. The fake guards and the positive controls are real. No hollow
tests found. The D8 model of Windows still comes from Microsoft's
documentation, not from observation, so the lab run decides whether it's
true.

## The run (official)

| | |
|---|---|
| Command | `env -u PSModulePath powershell.exe -NoProfile -ExecutionPolicy Bypass -File '.\Tests\Invoke-UnitTests.ps1'` (KNOWLEDGE.md, agent Bash form) |
| Directory | repo root, clean tree at `31375f3` |
| Environment | Windows 11 Pro 10.0.26300, Windows PowerShell 5.1.26100.9818 Desktop, Pester 6.2.0, PSScriptAnalyzer 1.25.0, unelevated |
| Exit code | 0 |
| Counts | 338 passed, 0 failed, 0 skipped, 0 inconclusive, 0 not run |
| Time | 240.6 s (4 min 4 s wall) |

```
[+] ...\Tests\Unit\File.Tests.ps1 6.19s (10 tests)
[+] ...\Tests\Unit\Functions.Tests.ps1 25.14s (201 tests)
[+] ...\Tests\Unit\Script.Tests.ps1 208.39s (97 tests)
[+] ...\Tests\Unit\Structure.Tests.ps1 823ms (30 tests)
Tests completed in 240.59s
Tests Passed: 338, Failed: 0, Skipped: 0, Inconclusive: 0, NotRun: 0
```

There was one official run and no reruns. Each of the 19 mutant runs below
ran the full suite on a copy. Every test that a mutant didn't affect passed
in all of them, so I saw no flakiness. Lint: `Invoke-ScriptAnalyzer -Path .
-Recurse -Settings .\PSScriptAnalyzerSettings.psd1` on 5.1 found 0 findings.

PowerShell 7: there is no run. The runner refuses 7 by design, because the
script is `#Requires -PSEdition Desktop`. `File.Tests.ps1` checks that the
script parses in 7. KNOWLEDGE.md says the same.

The output has `What if:` lines naming the HKLM key. They come from the
in-process helper test, where every registry cmdlet is mocked, so they are
harmless noise.

## 1. G1 / D8: are the tests sound, and do they test the real behaviour?

**What the tests now model.** In the fake, a Failed status is allowed only
in the state Learn documents: a FullyDecrypted operating system volume with
no key protectors. Any other combination throws a FAKE GUARD
(`Tests/Support/OZOTestSupport.ps1:81`). `Invoke-OZOFakeRestart` gives the
documented transitions: a pending test either passes and starts encrypting,
or fails and removes every protector; a Failed status clears at the next
restart. H1/H1b (`Tests/Unit/Script.Tests.ps1:201`, `:210`) use the
protector-less state and assert no calls at all and exit 1. That is the test
my second audit asked for. H14 (`:310`) runs the whole cycle: start, fail,
restart, retry, pass. It is a good end-to-end proof that the loop is gone,
**as long as Windows behaves as documented**.

**The real registry helpers** are tested in-process with every registry
cmdlet mocked (`Functions.Tests.ps1:529-600`). A canary checks that the real
helpers are the ones loaded. Every child run and every other in-process test
uses the fake marker helpers instead. "Test safety" in `File.Tests.ps1`
exempts only those three helpers. It parses the stub text to get their names
and asserts the exact list. S7b (`Structure.Tests.ps1:141`) pins the marker
write: inside `Enable-OZOBitLocker`, after its ShouldProcess, in a Try, and
every registry write inside the helpers' own guard. Sound.

**Mutants (D8), one exact edit each, on copies under
`%TEMP%\contesta-bl3\mut\<ID>`, full suite each:**

| ID | Change | Result |
|---|---|---|
| B1 | `$Started` ignores the marker's mount point (`ozo-ad-windows-enable-bitlocker.ps1:1781`) | **survived** |
| B2 | marker counts as failed when no *complete* protector set (`$HasProtectors -eq $false`) instead of no protector at all (`:992`) | killed (1: table row RP + marker -> Encrypt) |
| B3 | marker removed on any encrypting or encrypted run, matched or not (`:1785`) | **survived** |
| B4 | `EncryptionInProgress` dropped from the removal list (`:1785`) | killed (2: H10, H14) |
| B5 | marker written *before* `EncryptAfterHardwareTest` | killed (4: two wrapper tests, H12, S7b) |
| B6 | retry's marker removal gets `-WhatIf:$false` (`:1760`) | killed (1: H9) |
| B7 | `[DateTime]::Now` instead of `UtcNow`, still suffixed `Z` (`:919`) | **survived** |
| B8 | the HardwareTestFailed branch never backs up a remaining recovery password (`:1590`) | **survived** |
| B9 | `Get-OZOHardwareTestMarker` accepts an empty `HardwareTestVolume` (`:885`) | **survived** |
| B10 | `Set-OZOHardwareTestMarker` always calls `New-Item -Force` (wipes values) | killed (1) |
| B11 | `Remove-OZOHardwareTestMarker` leaves `HardwareTestStarted` (`:940`) | killed (1) |
| B12 | a failed marker write makes `Enable-OZOBitLocker` return Failed | killed (2: wrapper test, H12) |

**7 killed, 5 survived.** Pshelly's M1-M4 cover the main switches (marker
check off, Failed only with protectors, marker never removed, retry
ignored). My killed mutants show that the order, the guard and the error
handling are pinned too.

**Behaviour probes** (unmodified copy, child runs, `%TEMP%\contesta-bl3\probe`):

- P1: live Failed status with `-RetryHardwareTest -Restart` exits 1 with no
  calls, as D8 says. The marker **is removed** anyway, so after the restart
  a plain run starts the test again. That matches "retry" if the operator
  restarts and runs again. But the refused retry still uses up the
  operator's opt-in. No test pins either half (H6 below).
- P2/P2b: a marker for `D:` is ignored on `C:`. Encrypt overwrites it, and a
  compliant run keeps it, as D8 says. No test pins it (B1, B3).
- P3: a compliant run with no marker makes no marker calls.
- P4: marker plus protectors plus a pending test, with `-Restart`: it
  restarts and keeps the marker. Correct.
- P6: marker with `-WhatIf` and no retry exits 1 and reports. Correct (it
  reports the failure).
- P7: `-Confirm -RetryHardwareTest` with No first: the marker removal
  doesn't prompt (`-Confirm:$false`). The first answer reaches the first
  wrapper, and the marker is gone even though every change was declined.
  This is a design note for D8, not a test defect.

**Do they test real behaviour?** They test D8's model of Windows. The model
matches Learn (the gethardwareteststatus page: "All key protectors were
removed"; results clear "after the next computer restart"). Nobody has
observed it yet. Lab items 1 and 2 below decide it.

## 2. G2-G6: Pshelly's claims

| Claim | Checked | Result |
|---|---|---|
| A1 killed | rerun | killed, 2 (wrapper decline child, C1) |
| A2 killed | rerun | killed, 3 (wrapper decline x2, C2) |
| A3 killed | rerun | killed, 2 (N3 table row, C3) |
| A4 killed | rerun | killed, 108 (every child and fake read) |
| A5 killed | rerun | killed, 22 |
| A6 killed | rerun | killed, 3 (the G5 tests) |
| A10 killed | rerun | killed, 1 (N3 table row only) |

Each count matches `KNOWLEDGE.md` "Verified runs" exactly.

- **G3/G4 fake guards:** real. 6 namespace-refusal cases, 10
  argument-refusal cases and their acceptance controls
  (`Functions.Tests.ps1:736`). A4 and A5 now fail most of the suite. The
  argument table comes from Learn. Whether real CIM rejects an unknown name
  is still lab item 6.
- **G5:** `Invoke-OZOVolumeMethod` throws the D9 text only for the backup
  method and return value 1. The whole-script G5 test (`Script.Tests.ps1:543`)
  asserts the exact two calls (no TPM, no EncryptAfterHardwareTest), the
  1002 event text and exit 1. The in-process test (`Functions.Tests.ps1:729`)
  checks that other methods keep the plain wording. Sound.
- **G6 positive controls:** R0 (`Script.Tests.ps1:475`) takes the same path
  as R1-R3: the same child harness, with the warning raised inside the fake
  `Invoke-CimMethod` during `ProtectKeyWithNumericalPassword`, and it shows
  that the capture sees a printed password. The in-process control
  (`Functions.Tests.ps1:290`) uses the same `*>&1` capture as the tests it
  backs. The renamed tests now claim only what they check. No longer hollow.
- **Uncertainty: A10 is killed only by one in-process test.** That's enough.
  Auto-unlock is the last FixProtectors step on a data volume, so the only
  observable sign of "stop" is the warning, and the row asserts it. The
  wrapper's own decline (`Enable-OZOAutoUnlock` -> Declined) is tested in a
  real child. A whole-script data-volume decline (C5) would add little; my
  probe P5 for it was mis-set (a data volume with a recovery password only is
  Compliant), so I have no result for it.
- **Uncertainty: the `-Confirm` children depend on stdin order.** I judge it
  safe in the direction that matters. Every C test and wrapper child asserts
  an exact call list or result, so an extra or missing prompt shifts the
  answers and turns the test red, not falsely green. C4 and the wrapper "Yes"
  control prove the all-Yes path. The dummy first line relies on 5.1
  re-asking after an invalid answer (pitfalls file, verified). It is
  fragile only in the sense that a future prompt will need the answer lists
  updated (note H8).

## Findings

| # | Rating | Where | Finding | Who |
|---|---|---|---|---|
| H1 | missing | `ozo-ad-windows-enable-bitlocker.ps1:1781`, `:1785`; `Script.Tests.ps1:233-334` (B1, B3 survived) | D8's "a marker for another mount point is ignored and kept" is untested. Add two child tests: (a) marker `D:`, C: FullyDecrypted with no protectors -> exit 3010, calls include `EncryptAfterHardwareTest`, MarkerCalls `@("Set C:")`; (b) marker `D:`, default compliant machine -> exit 0, MarkerCalls empty, `Machine.Marker.MountPoint` still `D:` | Pshelly |
| H2 | missing (low) | `:919` (B7 survived) | Nothing checks that the time is UTC. In the helper test, parse the `HardwareTestStarted` value from the `New-ItemProperty` mock and assert it is within 5 minutes of `[DateTime]::UtcNow`. This kills B7 on any machine not on UTC; on a UTC machine it can't tell | Pshelly |
| H3 | missing (low) | `:885`; `Functions.Tests.ps1:551` (B9 survived) | Add a case: `Get-ItemProperty` returns `HardwareTestVolume = ""` -> `Get-OZOHardwareTestMarker` returns nothing | Pshelly |
| H4 | note / missing | `:1589-1591` (B8 survived) | The backup of a remaining recovery password in HardwareTestFailed can't be reached through the fake: the guard allows Failed only with no protectors, and the marker path requires no protectors. Either test it in-process (`Invoke-OZOVolumeAction -Action HardwareTestFailed` with a snapshot holding a RecoveryPassword: one backup call, result Failed), or drop the branch if the lab shows Windows always removes every protector | Pshelly; lab |
| H5 | missing | `Script.Tests.ps1` (probe P1) | Live Failed plus `-RetryHardwareTest` is untested. Child test: Failed machine with a C: marker, `-RetryHardwareTest -Restart` -> exit 1, no calls, no Start-Sleep, MarkerCalls `@("Remove")`. That pins D8's "a live Failed status blocks even with -RetryHardwareTest" | Pshelly |
| H6 | note (design) | `:1756-1764` (probes P1, P7) | A refused retry (live Failed, or every step declined at `-Confirm`) still clears the marker, so the next plain run starts the test again without the opt-in. It's defensible ("the operator asked to retry"), but D8 doesn't say so. For the consultant to add to D8 for the human, or for Pshelly to clear the marker only once Encrypt runs | consultant, Pshelly |
| H7 | note | `Functions.Tests.ps1:71-78` (B2 killed by one row only) | The "some protector plus marker -> Encrypt" decision rests on one table row. Enough, but a child test (RP only plus marker -> 3010, `Set C:`) would protect it if someone refactors the table | Pshelly (optional) |
| H8 | note | `Script.Tests.ps1:516-540`, `Functions.Tests.ps1:689` | The `-Confirm` answer lists depend on prompt order. They fail safe (red), but any new prompt needs them updated. Worth a comment at the Describe | Pshelly (optional) |
| H9 | note | `Script.Tests.ps1` W64 tests | No whole-script relaunch test passes `-RetryHardwareTest`. Forwarding is pinned in-process (`Functions.Tests.ps1:521`), and the forwarding loop is generic, so the risk is low | none needed |
| H10 | note | KNOWLEDGE.md | Today's run took 240 s, in KNOWLEDGE's 3-9 minute range. An untracked `reviews/lawra-texts-2026-12-13.md` appeared during the audit (another session). It doesn't touch code under test, and I didn't stage it | consultant |

## For the lab run (AD lab client; Linny with Pshelly)

1. **D8's premise:** force a hardware-test failure (for example, clear the
   TPM between `EncryptAfterHardwareTest` and the restart). Record
   ConversionStatus, GetKeyProtectors, TestStatus and TestError, then again
   after one more restart. Expected per D8: FullyDecrypted, no protectors,
   TestStatus 1, then 0. Then run the script: exit 1, no change. Run it
   again after the next restart: exit 1 through the marker. Then run with
   `-RetryHardwareTest`.
2. Whether any protector or recovery password survives a failed test (H4).
   If none ever does, the backup branch is dead.
3. The marker as SYSTEM: key created, values written, removed once
   encrypting, and no change under `-WhatIf`.
4. From audit 2, still open: GetKeyProtectors on a never-encrypted volume
   (0 or 0x80310008, and the output shape); ProtectKeyWithTPM next to
   TpmPin; EncryptAfterHardwareTest without `PrepareVolumeEx`; S_FALSE (1)
   from the backup with the GPO not permitting AD backup (D9's text);
   Invoke-CimMethod with an unknown argument name (G4's assumption); Encrypt
   and ResumeConversion; IsAutoUnlockEnabled on the OS volume.
5. PaulBlart's N1: an elevated run with module logging `*`, then search
   events 800/4103/4104 for the real recovery password.
6. A `-Confirm` run on a real console, to check that the prompt order the C
   tests assume matches an interactive host.

## Mutant and probe IDs for the record

- B1-B12 (D8, table above): 7 killed, 5 survived (B1, B3, B7, B8, B9).
- A1-A6, A10 rerun: 7 of 7 killed.
- Probes P1-P7 (P5 mis-set, no result).
- Scratch: `%TEMP%\contesta-bl3\` (tools, mut, probe, official.txt). The
  project's files were never changed.

## What I read

- In full: the `b0c31e8..31375f3` diff of the script, the fake, the support
  file and all four test files; `Invoke-UnitTests.ps1`; STATUS.md,
  KNOWLEDGE.md, DECISIONS D8 and D9, the latest LOG entries, and my second
  audit.
- From the pitfalls file: the 5.1 run section, prompts and stdin, mutation
  safety, and positive controls.
- Not reread this time: the unchanged parts of the script and tests, which I
  audited at `54af1ed`.
- Not done: no lab run, no PowerShell 7 run (by design), no old-code (1.1.0)
  rerun.
