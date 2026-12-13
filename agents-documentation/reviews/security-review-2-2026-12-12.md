# Security review 2: OZO AD Windows Enable BitLocker 1.2.0 (2026-12-12)

Reviewer: PaulBlart. Branch `development` at 83d4419, script 1.2.0
(Pshelly's rewrite). Follows `security-review-2026-12-12.md` (review 1);
decisions D3-D5 in `DECISIONS.md`. Contesta ran the suite at the same time;
I edited nothing but this file.

Labels: **Verified** (observed or tested here, with evidence) ·
**Inferred** (reasoned, not tested) · **From memory** (not re-checked today).

## Summary

Review 1's findings are all fixed, with tests, or left consciously by D4/D5.
No Critical or High finding is open. Two new Medium findings, two new Low.

| ID | Verdict / severity | Location | Note |
|---|---|---|---|
| H1 | Fixed | `ozo-ad-windows-enable-bitlocker.ps1:683`, `:774`, `:847`, `:732`, `:816`, `:921`, `:952` | Every BitLocker change cmdlet runs with `-WarningAction SilentlyContinue`, output to `$null`. Residual path through PowerShell module logging: N1 |
| H2 | Fixed | `:593-661`, `:1031-1151` | No `Disable-BitLocker`, `Suspend-BitLocker`, `Clear-BitLockerAutoUnlock`, no loop; protectors added in place; suspended volumes left alone (D4) |
| M1 | Fixed | `:483` | `$false` fails the check |
| M2 | Fixed | every change wrapper | `ShouldProcess` everywhere; `-WhatIf` changes nothing. `-Confirm` gap: N3 |
| M3 | Fixed | `:1256-1279`, `:1284-1304`, `:269` | Exit codes 0/1/3010; relaunch passes the child's code. One false 0: N2 |
| M4 | Fixed | `:1069-1086`, `:695-752` | Backup on every path, every recovery password, any failure exits 1 |
| L1 | Fixed | `:263`, `:337`, `:352` | `[Environment]::SystemDirectory` / `GetFolderPath('Windows')`. Same class remains for modules: N4 |
| L2 | Open, for Commela and Linny | `GUIDE.md:29-52` | Wording below |
| L3 | Open, for Commela and Lawra | repository | No `SECURITY.md`; wording below |
| I1 | Fixed | `:381-393` | RSoP file deleted in `Finally` with `[IO.File]::Delete` (not skipped by `-WhatIf`) |
| I3 | Open, for Commela | `:41`, `README.md:40` | Examples still use `-SkipSecureBootCheck` |
| I4 | Fixed | `:124-145`, `:148-195` | Quoting verified against hostile values (below); I6 is the one edge |
| I5 | For the human (D4) | `:1154-1180` | 30-second `Restart-Computer -Force` kept |
| **N1** | **Medium (new)** | Microsoft `BitLocker.psm1:658`, `:1322-1323`, `:3324-3346` | With PowerShell module logging on for `*`, every recovery password goes to the event log on every run |
| **N2** | **Medium (new; lab to confirm)** | `:625-629`, `:1081-1086`, `:1270-1275` | A failed hardware test looks like "pending restart" forever: `-Restart` restarts on every run and exits 0 |
| N3 | Low (new) | `:1118-1149`, `:1110-1116` | Declining one step at a `-Confirm` prompt doesn't stop the later steps |
| N4 | Low (new) | `:307-310`, autoloaded `SecureBoot`, `Storage` | Modules found through `PSModulePath`, which the admin's unelevated code can steer |
| I6 | Informational | `:183` | A GPO name starting with `-` fails closed (exit 1) after the relaunch |
| I7 | Informational (D5, accepted) | `:1132-1136` | Stray TPM-type protector removed only on a not-yet-encrypted OS volume; no unlock path lost |

## New findings

### N1 (Medium): module logging writes every recovery password to the event log

- **Where:** not the script's own code. Microsoft's
  `C:\Windows\System32\WindowsPowerShell\v1.0\Modules\BitLocker\BitLocker.psm1`:
  `:632-658` reads each protector's numerical password and passes it to
  `new-object Microsoft.BitLocker.Structures.BitLockerVolumeKeyProtector
  -argumentlist ...,$KeyProtectorRecoveryPassword,...`; `:1322-1323` and
  `:3324-3346` format the password into `Write-Warning`. The script reaches
  `:658` through `Get-BitLockerVolume` in `Get-OZOBitLockerVolume` (`:557`,
  `:560`), which runs at the start of every run and again in every backup
  and removal (`:712`, `:805`), and inside `Backup-BitLockerKeyProtector`.
- **Weakness:** CWE-532 (Insertion of Sensitive Information into Log File).
- **Evidence (Verified, on this workstation, Windows PowerShell 5.1.26100,
  scratch module, deleted):** with `LogPipelineExecutionDetails` on for
  `Microsoft.PowerShell.Utility` (the same switch the "Turn on Module Logging"
  policy sets; `ModuleNames = *` includes it):
  - a `Write-Warning` called inside a module function invoked with
    `-WarningAction SilentlyContinue` printed nothing to any stream, but event
    800 in the *Windows PowerShell* log held
    `ParameterBinding(Write-Warning): name="Message"; value="Save this
    numerical recovery password: SECRETPW-659972"`;
  - `new-object ... -argumentlist $s,$s,$s` logged
    `ParameterBinding(New-Object): name="ArgumentList"; value="SECRETNO-...,
    SECRETNO-..., SECRETNO-..."`.
  - Not affected: `ForEach-Object`/`Where-Object` over key protector objects
    log the object's `ToString()`, which is the protector type only
    (`RecoveryPassword`, Verified).
  - The policy also writes event 4103 to *Microsoft-Windows-PowerShell/
    Operational* (**From memory**). Not run against the real BitLocker
    module (that needs an elevated run on a lab VM); the code path is read
    from the psm1, so **Inferred** for the real cmdlets.
- **Attack path:** an organisation hardening its endpoints turns on module
  logging for all modules (a common SOC and hardening-guide recommendation,
  **From memory**) and forwards PowerShell events to a SIEM. Every run of the
  script, including the "already compliant" runs that now happen on every
  schedule, puts every recovery password of every volume into those events.
  The log-reading insider from the threat model, or whoever later compromises
  the SIEM, gets full-unlock keys for the fleet without the AD delegation.
- **Why Medium, not High:** needs an environment setting the script doesn't
  control, plus physical access to the device; 1.1.0 had the same exposure;
  it applies to any use of Microsoft's BitLocker module, not only this script.
  But the fix's backup-every-run makes it happen on every run, and the
  environments most likely to have module logging on are the ones deploying
  this script.
- **Fix direction (Pshelly):** don't load secrets into PowerShell at all:
  read volumes through `Win32_EncryptableVolume` (`GetKeyProtectors`,
  `GetKeyProtectorType`, `GetConversionStatus`, `GetProtectionStatus`,
  `GetLockStatus`) and never call `GetKeyProtectorNumericalPassword`; add the
  recovery password with `ProtectKeyWithNumericalPassword` and
  `NumericalPassword = $null` (returns only the ID, `BitLocker.psm1:1294` does
  the same), back up with `BackupRecoveryInformationToActiveDirectory`, and
  find a CIM route for the OS enable (`ProtectKeyWithTPM` plus the hardware
  test) instead of `Enable-BitLocker`. That's a sizeable change: the human
  decides whether it's this cycle or the next. Until then, document it.
- **Test:** a structure test that the script calls no BitLocker module
  cmdlet that reads recovery passwords (`Get-BitLockerVolume`,
  `Add-BitLockerKeyProtector -RecoveryPasswordProtector`, `Enable-BitLocker`,
  `Backup-BitLockerKeyProtector`); a fake-CIM test that no call passes
  `GetKeyProtectorNumericalPassword`. Both fail on today's code. A lab run with
  module logging on, searching events for the real password, settles it.
- **Operators, now (Commela/Lawra, README and advisory):** if PowerShell
  module logging is on for all modules, recovery passwords of machines that
  ran any version of this script may be in those event logs; restrict or purge
  them and rotate the passwords. Fold this into the H1 advisory.

### N2 (Medium, lab to confirm): a failed hardware test looks like a pending restart forever

- **Where:** `:625-629` (FullyDecrypted OS volume with recovery password and a
  TPM-type protector is `PendingRestart`), `:1081-1086`, `:1270-1275`.
- **Weakness:** CWE-754 (Improper Check for Unusual Conditions).
- **Failure path (Inferred):** if the BitLocker hardware test fails after the
  restart (TPM can't unseal, firmware quirk), the volume stays FullyDecrypted
  with its protectors (**From memory**, already a lab question at
  `KNOWLEDGE.md:138`). The same state follows an `Enable-BitLocker` that added
  the TPM protector and then failed, or protectors added by hand without
  enabling. The script can't tell these from "waiting for the restart":
  without `-Restart` it exits 3010 on every run (visible, not harmful); with
  `-Restart` it force-restarts the computer 30 seconds after a warning on
  every run, and `Restart-OZOComputer` returning `Done` makes the run exit 0
  (`:1273`). The deployment tool reports success each time, the disk is never
  encrypted, and users lose unsaved work on every scheduled run.
- **Why Medium:** a silent "compliant" for an unencrypted disk is the M3
  problem coming back through one path, plus a restart loop. Needs a hardware
  test failure or a half-done earlier enable, which is uncommon but real in a
  fleet.
- **Fix direction (Pshelly, Linny in the lab):** check
  `Win32_EncryptableVolume.GetHardwareTestStatus` (status not failed / failed
  / pending, **From memory**: confirm on Learn): pending is `PendingRestart`;
  failed is an error and exit 1, no restart; no test pending and not
  encrypting means the enable never happened, so treat it as `Encrypt`. If
  that's too much this cycle, at least make `-Restart` exit 3010 rather than 0
  after it starts a restart, so a loop never reads as success (but that
  changes D4's exit table: human's call).
- **Test:** fake hardware test status "failed" exits 1 and calls no
  `Restart-Computer`; "none pending" re-enables. Fails today.

### N3 (Low): declining one step at a `-Confirm` prompt doesn't stop the later steps

- **Where:** `Encrypt` path `:1124-1148`; `ResumeEncryption` `:1113-1115`.
  `-WhatIf` is safe (every later step is skipped too); only an interactive
  `-Confirm` run is affected.
- **Weakness:** CWE-696 (Incorrect Behavior Order).
- **Failure path:** an administrator answers No to "Add a recovery password
  protector" and Yes to the next prompts. OS volume: `Enable-BitLocker
  -TpmProtector` goes ahead with no recovery password in AD (lost TPM, lost
  disk). Data volume: `Encrypt` runs on a volume with no protectors, which
  Microsoft documents as encrypting with a clear key, protection off
  (**From memory**).
- **Why Low:** needs the operator to decline a step and accept a later one by
  hand; never in unattended runs.
- **Fix direction (Pshelly):** after any `Skipped` result in a change chain,
  stop the chain (return without the later steps), as `Activate` already does
  at `:1100`.
- **Test:** `ShouldProcess` mocked to decline only the recovery password step:
  no `Enable-BitLocker`, no `Encrypt`.

### N4 (Low): modules found through `PSModulePath`

- **Where:** `Import-Module -Name BitLocker` / `TrustedPlatformModule`
  (`:307-310`); `Confirm-SecureBootUEFI` (SecureBoot) and `Get-Volume`
  (Storage) autoload by name.
- **Weakness:** CWE-427 (Uncontrolled Search Path Element).
- **Attack path (Inferred, same as L1):** an administrator runs the script by
  hand, elevated; Windows PowerShell 5.1 searches the user's
  `Documents\WindowsPowerShell\Modules` first, and `PSModulePath` can come
  from `HKCU\Environment`. The admin's own unelevated code drops a fake
  `BitLocker` module there and runs elevated. Under SYSTEM the user part is
  the system profile, writable only by administrators, so deployments aren't
  affected.
- **Why Low:** UAC isn't a security boundary; needs code already running as
  that admin.
- **Fix direction (Pshelly):** import the four modules by full path under
  `[Environment]::SystemDirectory\WindowsPowerShell\v1.0\Modules\`, or accept
  as Low. Optional.

### I6 and I7

- **I6:** GPO names are passed with correct quoting. Verified here by running
  `Get-OZORelaunchArgument` (extracted from the script) and a real 64-bit
  `powershell.exe -File` stub for `x" -Restart "`, `x\" -Restart \"y`,
  `$(calc)`, `%COMSPEC%`, `` a`b; c ``, a tab, `trail\\`: each arrived
  unchanged, no switch injected (all exit 0). Names starting with `-`
  (`-Restart`, `-WhatIf`, `-Restart:$true`) make the child fail with "Missing
  an argument for parameter" (exit 1): fails closed. GPO names come from the
  deploying admin, so no trust boundary is crossed. Pshelly may pass
  `-GPOName:<quoted>` to cover it; no security need.
- **I7 (D5):** removal of a stray TPM-type protector happens only in the
  `Encrypt` action, which `Get-OZOVolumeAction` returns only for FullyDecrypted
  volumes, after a recovery password exists and is backed up, and
  `Remove-OZOKeyProtector` refuses the last protector (`:805`). Nothing is
  encrypted, so no unlock path is lost. Side effect: a half-set-up TPM+PIN with
  no recovery password ends as TPM-only, a downgrade of intent, not of
  protection. Acceptable as D5 says.

## Checks the brief asked for

- **Recovery password to stdout or transcripts:** none found. All seven
  BitLocker change calls silence warnings and discard output (`S6`
  structure test); `Get-BitLockerVolume` is reduced to type and ID (`:579`).
  Microsoft's psm1 writes the password to no other stream (grep of
  `Write-Verbose|Debug|Error|Host|Output`). Exception texts don't carry it.
- **To events:** the script's own events carry protector IDs (GUIDs), not
  passwords. Module logging: N1. Script block logging (4104) records script
  text, which holds no secrets.
- **RSoP file:** GPO and group names only; random name, deleted in `Finally`.
- **Path to an unprotected volume:** none in unattended runs. `Activate` turns
  protection on only after every protector step returned `Done` (`:1100`);
  `ResumeEncryption` resumes a volume that was already in that state. Data
  volumes are processed when the OS volume is FullyEncrypted even if it's
  suspended (`:1241`); auto-unlock keys then sit on an OS volume whose key is
  in the clear until it resumes. Transient and Windows' own design, no action.
  Interactive `-Confirm` gap: N3.
- **Tests per finding:** H1 `Functions.Tests.ps1:223`,
  `Script.Tests.ps1:263-275`, `Structure.Tests.ps1:80`; H2
  `Script.Tests.ps1:53-101` (N1-N8), `Structure.Tests.ps1:46-55`; M1
  `Functions.Tests.ps1:174`, `Script.Tests.ps1:193-212`; M2
  `Script.Tests.ps1:277-291`, `Structure.Tests.ps1:64-78`; M3
  `Script.Tests.ps1:192-261`, `:304-315`; M4 `Script.Tests.ps1:25-51`,
  `Functions.Tests.ps1:241-252`; L1 `Functions.Tests.ps1:162-172`,
  `Structure.Tests.ps1:105`; I4 `Functions.Tests.ps1:317`,
  `Script.Tests.ps1:317-330`. I read the test names and the H1 and relaunch
  tests; Contesta audits whether they'd fail on 1.1.0.

## What I read, ran and couldn't check

- **Read in full:** the script (1305 lines), `DECISIONS.md`, `GUIDE.md`,
  review 1. **Sampled:** the test files (names, H1 and relaunch tests),
  `FakeBitLocker.psm1` (warnings), `KNOWLEDGE.md`, `README.md`, `CHANGELOG.md`;
  Microsoft's `BitLocker.psm1` (password paths).
- **Ran:** `Invoke-ScriptAnalyzer` with the repo settings: no findings.
  `git log -p 17aa97c..HEAD` searched for 48-digit recovery-password
  patterns: none. The quoting and module-logging experiments above (scratch
  folders in `%TEMP%`, deleted). `gh api`: secret scanning and push protection
  on, private vulnerability reporting on, Dependabot security updates off
  (nothing to scan). Web: Learn `ms-FVE-RecoveryPassword` (searchFlags
  0x298, which includes 0x80, confidential) and MS-ADTS *Search Flags* (0x80:
  "An extended access check ... is required").
- **Not done:** no run against the real BitLocker module or a real volume
  (lab only, when asked); `GetHardwareTestStatus` and `Encrypt`-without-
  protectors behaviour not re-checked on Learn; the delegation test on the lab
  DC; gitleaks, osv-scanner and Semgrep not installed; no dependency manifest.
  No CVE applies; none cited.

## Decisions for the human

1. **N1:** move the script off Microsoft's BitLocker module to CIM (no
   password ever loaded) this cycle, or document it and do it next.
2. **N2:** after `-Restart` starts a restart, keep exit 0 (D4) or report
   3010; and whether the hardware-test check goes in before release.

## For Commela (L2, L3, I3)

**GUIDE.md, delegation section.** Replace the step "Add the desired users or
groups" and add a note before "To perform the delegation". Suggested wording:

> Whoever can read this information can unlock every encrypted disk in the
> OU, so delegate it to a dedicated group (for example *BitLocker Recovery
> Readers*), never to individual users, and keep the group small.

Step 3: "Add the dedicated group and click _Next_."

Step 6 (Read): hold until Linny has tested it on the lab DC.
`ms-FVE-RecoveryPassword` is a confidential attribute (searchFlags 0x298
includes 0x80, Verified on Learn), and Microsoft's spec says reading one needs
"an extended access check", so **Read** alone may show an empty tab. Once
Linny confirms the minimal right, the step should name it exactly, and add:

> Don't grant Full Control or add the group to Domain Admins to make the
> passwords appear: both allow far more, including deleting recovery
> information.

Then a closing paragraph:

> To see who reads recovery passwords, turn on *Audit Directory Service
> Access* and add an auditing entry for the group's reads of
> msFVE-RecoveryInformation objects on the OU; reads are logged as event 4662
> on the domain controllers.

(4662 and the audit subcategory are **From memory**; Linny confirms in the
lab.) Alt text for the screenshots while you're there (`SOURCES.md:6`).

**I3:** in `README.md:40` and the script's first `.EXAMPLE` (`:41`), drop
`-SkipSecureBootCheck`, or keep one example with it and say in a sentence that
it turns the Secure Boot gate off.

**SECURITY.md (L3):** follow the house file in OZO-AD-Manage-Delegations
(supported versions, private reporting first, email, one-person project, no
warranty). This repo's **Risks accepted by design** section, suggested:

> - **The script needs to run as an administrator or SYSTEM** and changes
>   BitLocker on every fixed volume.
> - **Whoever can read the recovery information in Active Directory can
>   unlock the disks.** The script backs passwords up there; who can read them
>   is the domain's delegation (see the [Guide](GUIDE.md)).
> - **Microsoft's BitLocker module handles recovery passwords inside
>   PowerShell.** If PowerShell module logging is on for all modules, they can
>   reach the event log (see the README).

(Drop the third bullet if N1 is fixed first.) And:

> A recovery password reaching the script's output, a transcript or its own
> events, a volume decrypted or left without protection, or a change made with
> `-WhatIf` is still worth reporting.

## For Lawra

- **Advisory (H1 + N1)** for the 1.2.0 release notes and README: two causes,
  one action. Suggested core: "Versions before 1.2.0 printed recovery
  passwords to the script's output, which deployment tools and PowerShell
  transcripts may have kept. With PowerShell module logging turned on for all
  modules, any version may have put recovery passwords in the PowerShell event
  logs. If either applies, restrict and purge those logs, and rotate the
  recovery passwords of the affected computers." Whether that's enough as a
  disclosure is your call; my view hasn't changed (release notes suffice: no
  breach of anyone's systems by the project, the logs are the operator's).
- **SECURITY.md** wording above; whether the CRA applies to a free GPL script
  published by one person (my understanding: likely outside, as
  non-commercial; your call).

## For Linny

- L2: the minimal right to read `ms-FVE-RecoveryPassword` through the
  delegation wizard on the lab DC, and the auditing subcategory and event.
- N2: what a failed hardware test leaves (`KNOWLEDGE.md:138`), and
  `GetHardwareTestStatus` values.
- N1: an elevated lab run with module logging `*`, then search the PowerShell
  logs for the volume's real recovery password.

## For Pshelly

N1 (CIM route, if the human chooses it), N2, N3, N4 (optional), each with the
test above that fails on today's code.
