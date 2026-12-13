# Decisions

Append-only. Newest at the bottom. To change a decision, add a new entry that
supersedes the old one, and note that in the old entry.

## D1: Work on branch development for onboarding (2026-12-04)

- **Decision:** All onboarding work for this repo happens on the `development` branch.
- **Alternatives:** Working on `main`, or a dedicated `onboarding` branch.
- **Why:** Decided by the human 2026-12-04. Keeps `main` matching what's released while agents add documentation and, later, tests and fixes. The human squash-merges into `main`.
- **Revisit if:** The human sets up a different branching model for this repo.

## D2: Plan approved; independent cycle (2026-12-12, the human)

- **Decision:** the human approved plan variant 1 and asked the consultant to
  bring the script up to standard independently, deciding questions and
  flagging them for later review. Entries marked **For the human to review**
  are the consultant's calls on the human's behalf. The cycle follows the
  sibling scripts: Pshelly, Contesta, PaulBlart, Commela and Lawra, then
  `merge-release`.
- The README's link to `OZO-Windows-Enable-BitLocker` is this repo's old
  name (GitHub redirects it); the link is corrected.

## D3: Windows PowerShell 5.1 only (2026-12-12, consultant)

- **Decision:** `#Requires -Version 5.1` and `#Requires -PSEdition Desktop`;
  CIM instead of WMI. Must still parse in PowerShell 7. Plain functions like
  OZO-Windows-Event-Log-Provider-Setup; same file name and parameters
  (`-GPOName`, `-Restart`, `-SkipSecureBootCheck`). Existing unattended
  command lines keep working and never start prompting (`ConfirmImpact`
  Medium); `-WhatIf` is honoured everywhere.

## D4: Fix scope and behaviour after the M2, security and policy reviews (2026-12-12, consultant; for the human to review)

Reviews: `reviews/m2-code-review-2026-12-12.md` (Pshelly),
`reviews/security-review-2026-12-12.md` (PaulBlart),
`reviews/linny-policy-2026-12-12.md` (Linny).

- **Scope:** all must fix (MF1-MF9) and should fix (SF1-SF9), and
  PaulBlart's H1, H2, M1-M4 and L1. Pshelly decides the consider items; any
  that changes what operators see comes back to the consultant. Every bug
  fix gets a test that fails on the old code.
- **Never decrypt** (all three reviewers). No `Disable-BitLocker`,
  `Clear-BitLockerAutoUnlock` or `Suspend-BitLocker` anywhere, and no
  unbounded wait. Wrong protectors are fixed in place, in Linny's order:
  add a recovery password if missing, back up every recovery password to AD
  (stop and exit 1 if a backup fails), add the TPM protector, re-read, and
  only then remove protectors that aren't wanted. **For the human to review:**
  1.1.0 decrypted and re-encrypted these machines.
- **Any TPM-type protector satisfies the TPM requirement** (Tpm, TpmPin,
  TpmStartupKey, TpmPinStartupKey), so a TPM+PIN machine keeps its PIN
  (PaulBlart). **For the human to review:** 1.1.0 replaced TPM+PIN with
  TPM-only by decrypting.
- **Suspended volumes** (FullyEncrypted, protection Off, protectors present):
  left alone with a Warning, exit 0; the script never resumes or decrypts
  them, because an update may be waiting for its restart. **For the human to
  review:** Linny would resume an indefinite (count 0) suspension; the
  suspend count isn't verified yet, so the conservative choice was taken.
- **Not yet activated** (clear key, no protectors; Windows device
  encryption): activated in place (recovery password, back up, TPM,
  `Resume-BitLocker`).
- **In progress:** encrypting is fixed in place if needed and exits 0;
  paused encryption is resumed; decrypting, locked or unknown states log an
  error and exit 1.
- **Recovery passwords never reach any output stream** (PaulBlart H1,
  Pshelly MF7): every BitLocker cmdlet that can print one runs with
  `-WarningAction SilentlyContinue`, with a test. **For the human to
  review:** whether to tell 1.0.0/1.1.0 operators to rotate recovery
  passwords that may sit in deployment-tool logs; Lawra drafts the
  release-note advisory.
- **Backup every run:** recovery passwords on already-compliant volumes are
  backed up to AD on every run (PaulBlart M4).
- **Secure Boot:** a `$false` result fails the check (MF3).
- **`-Restart`** restarts only when a restart is actually needed (MF9),
  keeping 1.1.0's 30-second `Restart-Computer`. **For the human to review:**
  Linny prefers `shutdown /r /t 600` with a message, kinder to logged-on
  users but a timing change.
- **Exit codes** (were always 0): 1 for any failure, or a volume decrypting,
  locked or unknown; 3010 when the hardware-test restart is needed and
  `-Restart` wasn't given; 0 otherwise (compliant, encrypting, suspended,
  `-WhatIf`, or the restart started). The 32-bit relaunch passes the child's
  code on. **For the human to review:** Intune platform scripts treat 3010
  as a failure and retry; documented in the README.
- **USB disks reporting as Fixed:** no change this cycle (Pshelly Q8).
- **Version:** 1.2.0, a minor bump: command lines are unchanged.
  **For the human to review:** the decrypt removal and exit codes are big
  behaviour changes; 2.0.0 would signal them more loudly.

## D5: Pshelly's readings of D4, accepted (2026-12-12, consultant; for the human to review)

- **Nothing counts as an unwanted protector:** an encrypted volume never
  loses a protector; Password and ExternalKey protectors stay (Linny's list
  would have removed them, a change operators would see).
- **OS volume not yet encrypted** with a stray TPM-type protector and no
  recovery password: add a recovery password, back it up, remove the
  TPM-type protector, then `Enable-BitLocker -TpmProtector` (1.1.0's end
  state; no unlock path lost because nothing is encrypted yet). With TpmPin
  and a recovery password it counts as waiting for its restart and is kept.
- **Data volumes and paused encryption** use `Win32_EncryptableVolume`
  `Encrypt` and `ResumeConversion`, so no second recovery password appears
  after the backup; existing recovery passwords are kept and backed up.
- **Suspended volumes** aren't backed up either (left alone entirely).
- **A data volume** already encrypted with a recovery password is compliant
  even without auto-unlock, as in 1.1.0.
- **Smaller behaviours:** no OS volume found, or a GPO filtered out by WMI
  or not valid, exits 1; a needed restart under `-WhatIf` exits 0; declining
  the restart at a `-Confirm` prompt exits 3010; the RSoP temp file is
  deleted afterwards; some event texts changed (listed in CHANGELOG).
- **Not verified, for the lab:** the fakes' assumptions listed in
  KNOWLEDGE.md "Lab questions still open" (above all `-TpmProtector` on a
  TpmPin volume, `Encrypt`/`ResumeConversion`, real gpresult XML for a
  WMI-filtered GPO).

## D6: After PaulBlart's second read (2026-12-12, consultant; for the human to review)

From `reviews/security-review-2-2026-12-12.md`. The human asked to favour
fixing now, so all four new findings are fixed this cycle, each test first.

- **N1 (Medium), module logging records recovery passwords** through
  Microsoft's `BitLocker.psm1`: read and change volumes through
  `Win32_EncryptableVolume` CIM methods instead of the BitLocker module's
  functions wherever a recovery password would pass through them; never
  call `GetKeyProtectorNumericalPassword`. The release advisory (Lawra)
  covers pre-1.2.0 output and module-logging event logs.
- **N2 (Medium), a failed hardware test looks pending forever:** check
  `GetHardwareTestStatus`; a failed test logs an error and exits 1, and
  `-Restart` doesn't restart for it. Exit 0 after starting a needed restart
  stays (D4).
- **N3 (Low):** declining a `-Confirm` prompt stops the later steps for that
  volume.
- **N4 (Low):** import BitLocker, TrustedPlatformModule, SecureBoot and
  Storage by full path from System32.
- **I3:** examples stop using `-SkipSecureBootCheck` (Commela).

## D7: How the D6 fixes behave for operators (2026-12-13, consultant; for the human to review)

Pshelly made the D6 fixes and Contesta's F1-F9 (unit suite 182 to 263, all
17 checked mutants killed). The consultant accepted these behaviours, which
operators will see:

- **N2:** a failed hardware test logs an error and exits 1, and never
  restarts, even with `-Restart`. An unencrypted OS volume that has its
  protectors but no test pending now has encryption started again
  (`EncryptAfterHardwareTest`, existing TPM or TPM+PIN protector kept) and
  exits 3010; before, it waited forever. An unreadable test status still
  counts as pending.
- **N3:** a step declined at a `-Confirm` prompt stops that volume's later
  steps, with a warning; the volume counts as done (exit 0). Interactive
  runs only. `-WhatIf` still walks every step so it can report.
- **N1:** the script calls no BitLocker module command; every read and change
  goes through `Win32_EncryptableVolume` (the module is imported only to
  check BitLocker is installed). Error events now quote
  `Win32_EncryptableVolume.<Method> returned 0x...` instead of the cmdlet's
  message. Folder-mounted volumes are found through `Win32_Volume`; if that
  can't be read, the script warns and skips them. The OS volume is the
  System32 drive, as in Microsoft's module.
- **F1:** `-WhatIf` on an OS volume with only a stray TPM protector reports
  and exits 0 (it exited 1).
- **Restart:** `Restart-Computer` gets `-WhatIf:$false`, so it is governed
  only by the script's own `ShouldProcess`.
- **Hypothesis, for the lab:** the script doesn't call `PrepareVolumeEx`
  before `EncryptAfterHardwareTest`, assuming the earlier recovery-password
  add initialises the volume, as Pshelly read in `BitLocker.psm1`.

## D8: A failed hardware test, as Windows really reports it (2026-12-13, consultant; for the human to review)

Contesta's re-audit (G1, `reviews/contesta-audit-2-2026-12-13.md`) found
that the N2 fix rests on a wrong premise. Microsoft documents that after a
failed hardware test "all key protectors were removed", and the failed
status disappears after the next restart. The script only read the status
when protectors were present, so a failed machine still got a new recovery
password (backed up to AD again), a TPM protector and a restart on every
run, and exited 0.

Decided, favouring fixing now, test first:

- Read `GetHardwareTestStatus` on an unencrypted OS volume **before** looking
  at protectors. A failed test logs the error event and exits 1 with no
  change and no restart, whatever the protectors are.
- **Remember the attempt across the restart:** when the script starts
  `EncryptAfterHardwareTest`, it writes a marker under
  `HKLM:\SOFTWARE\OneZeroOne\OZO-AD-Windows-Enable-BitLocker` (volume and
  time). On a later run, an OS volume still fully decrypted with no
  protectors and a marker present is treated as a failed hardware test
  (exit 1, no change). The marker is removed once encryption is under way or
  complete.
- **Retrying is opt-in:** a new switch `-RetryHardwareTest` clears the marker
  and starts again, after the operator has fixed the cause (usually the
  TPM or boot order). Without it, nothing loops. (Superseded by D10: the
  switch ignores the marker, which is replaced only once the test starts.)
- The real states are lab questions (Contesta's list, item 1); the lab run
  confirms or corrects this before release.

Implemented by Pshelly (2026-12-13, suite 263 to 294, 4 of 4 mutants
killed). Details she decided, accepted by the consultant:

- A live Failed status blocks even with `-RetryHardwareTest`; the switch
  overrides only the marker (the status clears at the restart that fixing
  the TPM or firmware needs anyway).
- Only "no protectors at all" plus a marker counts as failed; an OS volume
  with a marker and some protector goes to Encrypt, which writes the marker
  again.
- A marker for another mount point is ignored and kept; `-RetryHardwareTest`
  clears it. (Superseded by D10: it is replaced only when the test starts on
  the OS volume.)
- Under `-WhatIf`, `-RetryHardwareTest` logs the retry but keeps the marker.
- Marker values: `HardwareTestVolume` and `HardwareTestStarted` (UTC). A
  failed marker write after encryption starts is a warning; the volume still
  counts as Done.

## D9: AD backup refused by Group Policy says so (2026-12-13, Pshelly; for the human to review)

Contesta's G5: `BackupRecoveryInformationToActiveDirectory` returns S_FALSE
(1) when "Group Policy does not permit the storage of recovery information
to Active Directory" (Learn, the method's page). The script already treated
1 as a failure (exit 1, no later step for that volume), but its error only
said "returned 0x00000001.", which doesn't tell the operator where to look.

Decided (Pshelly, under D2): for that method and that code only, the error
names the likely cause. The event now reads (event 1002):

> Error backing up recovery password protector {ID} for C: to AD.
> Win32_EncryptableVolume.BackupRecoveryInformationToActiveDirectory returned
> 0x00000001 (S_FALSE): Group Policy doesn't permit storing BitLocker recovery
> information in Active Directory. The likely cause is the BitLocker GPO:
> check that it turns on backup of recovery information to AD DS for this
> drive type.

Exit code, order and what changes are unchanged (exit 1; nothing after the
failed backup). S_FALSE from any other method keeps the plain wording. The
GPO isn't named by `-GPOName` in the text, because the function is shared
and doesn't see the parameter; the operator knows which GPO they passed.
Whether a real computer returns 1 here is still a lab question (Contesta's
second audit, lab item 5).

## D10: A refused retry keeps the hardware-test marker (2026-12-13, consultant; for the human to review)

Contesta's third audit (H6, probes P1 and P7): `-RetryHardwareTest` removed
the D8 marker at the start of the run, before anything else. So a retry that
didn't start anything (a live Failed status, which blocks until the restart,
or every step declined at `-Confirm`) still used up the operator's opt-in,
and the next plain run started the hardware test again without being asked.

Decided (consultant), favouring fixing now, test first:

- The marker goes only when encryption really proceeds: replaced when
  `EncryptAfterHardwareTest` succeeds, removed when the OS volume is found
  encrypting or encrypted. Never under `-WhatIf`, never after a declined or
  failed step, never while Windows still reports the failed test.
- This supersedes D8's "`-RetryHardwareTest` clears it" (for the marker of
  the OS volume and of another drive alike: another drive's marker is now
  replaced only when the test starts on the OS volume).

Implemented by Pshelly: `Invoke-OZOEnableBitLocker` no longer calls
`Remove-OZOHardwareTestMarker` for a retry. It always reads the marker; a
retry only stops it counting as a started test (`$Started`), while the
removal for an encrypted volume still uses it (`$Recorded`). The replacement
needs no new code: `Enable-OZOBitLocker` already writes the marker right
after `EncryptAfterHardwareTest` succeeds, inside its own `ShouldProcess`,
and `New-ItemProperty -Force` overwrites both values. That is the one point
where a new test really starts, so it can't fire on a decline, a failure or
`-WhatIf`. A side benefit: if that write fails after a retry, the old marker
for the same volume stays, so a second failure is still caught (before, the
early removal left no marker at all). Operator-visible change: the retry's
information event (text in LOG.md and the "For Commela" note of this
session) and the help for `-RetryHardwareTest`.

## D11: What the first lab run changed (2026-12-13, Pshelly; for the human to review)

The first real run on the AD lab client (KNOWLEDGE.md, "Lab run, 2026-12-13") found three things the fakes couldn't. Fixed under D2, test first, suite green:

- **L1, an interrupted activation stayed unprotected for good.** A clear-key volume (Windows device encryption) whose activation stopped after the recovery password was added (AD backup refused by the GPO, a step declined at `-Confirm`, or a failed TPM add) looks like a suspended volume: FullyEncrypted, protection Off, a protector present. Every later run logged "protection is suspended; leaving it alone", exited 0 and never finished, and the warning's advice (`Resume-BitLocker`) would have made the OS volume ask for its recovery password at every boot. **Decided:** with protection Off, an operating system volume without any TPM-type protector, or a data volume without a recovery password, is activated (the missing protectors added and backed up, then protection on), as a clear key with no protectors already was. A volume that still has those protectors is still left alone as suspended (D4). Operators see: such a volume is now activated (exit 0), and the event reads "C: is encrypted with a clear key and is missing its protectors; activating BitLocker protection." (was "... with a clear key and no protectors; ..."). **Limit:** a data volume with a recovery password and protection Off can't be told from a suspended one (`GetSuspendCount` is 0 for both), so it stays "suspended".
- **L3, `-Confirm` asked about module aliases.** On a real console, a `-Confirm` run first asked a "Set Alias" question for each alias the imported modules set (12 for CimCmdlets alone, then more), and "No to All" didn't end them. **Decided:** `Import-OZOBitLockerModule` turns confirmation off for the imports, as it already turned -WhatIf off. Operators see only the script's own prompts, in the order the tests assume.
- **L2, `-WhatIf` noise.** A `-WhatIf` run printed 12 "What if: ... Set Alias" lines (CimCmdlets loaded on first use). It is now imported with the other modules, with -WhatIf off: the output lists only the script's own steps.

## D12: The human approves D4-D9 (2026-12-13, the human)

- **Decision:** the human approved every consultant decision made so far
  ("I agree with all of your decisions"): D4-D9, including no more
  decryption, TPM+PIN kept, suspended volumes left alone, exit codes
  0/1/3010, the 30-second restart, 1.2.0 (not 2.0.0), the rotation advisory
  for 1.0.0/1.1.0 operators, D7, D8 and D9. Also: no rename (Lawra's N3);
  Lawra's proposed `SECURITY.md` bullets are accepted. D10 and D11 came later
  and are still for review. The optional GitHub security advisory and
  unlisting 1.0.0/1.1.0 on the Gallery were not decided: ask at release.

## D13: The human approves the 1.2.0 release, D10 and D11 (2026-12-13, the human)

- **Decision:** release 1.2.0 (v1.2.0, 2026-12-13), with D10 and D11
  approved. Also: Linny tests the delegation right before release; redact
  the lab password in the GUIDE screenshot; the audit SACL in GUIDE.md
  applies to Everyone; file a GitHub security advisory (drafted by the
  consultant, published by the human) and unlist 1.0.0 and 1.1.0.
