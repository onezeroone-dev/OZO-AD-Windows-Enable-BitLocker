# Lawra: confirmation of Commela's wording changes (2026-12-13)

Reviewer: Lawra. Branch `development`, HEAD `04b5606` (Commela's docs pass M3
with the texts in `lawra-texts-2026-12-13.md`). Script 1.2.0, unreleased. Read
only; edited nothing but this file.

I'm not a lawyer and this isn't legal advice; where there's real money,
liability or a dispute at stake, have a licensed attorney confirm it.

**Bottom line:** all four deliberate changes are confirmed. Item 5 needs one
qualifier in `SECURITY.md` (exact text below); that is the only change I ask
for. One optional accuracy tweak to text 5 (temporary file). No blocker.

## Read for this review

- In full: `README.md`, `SECURITY.md`, `CHANGELOG.md` as at `04b5606`;
  `git show 04b5606` (README part checked line by line for the licence,
  copyright and Sonic lines); `agents-documentation/KNOWLEDGE.md` "Lab run,
  2026-12-13".
- Sampled: `ozo-ad-windows-enable-bitlocker.ps1` (`.COPYRIGHT` :10, `.NOTES`
  :67, RSoP temp file :350-415, `Get-OZOVolumeAction` :1035-1065, marker
  handling :1895-1940); `git show v1.0.0:` and `v1.1.0:` for
  `Get-BitLockerVolume` calls; `claude/knowledge/copyright-and-licensing.md`.
- No external sources were needed today: every point rests on the repo, the
  lab record and the house rules. The trademark sentences rest on my
  2026-12-13 checks recorded in that knowledge file (Microsoft's list itself
  unchecked, as recorded there).

## Verdicts

### 1. Advisory: "in _Windows PowerShell_ and in _Microsoft-Windows-PowerShell/Operational_" - **confirmed**

The lab run (KNOWLEDGE.md, N1 positive control) shows one call to Microsoft's
`Get-BitLockerVolume` put the real recovery password in events 800 and 4103 at
once, from `BitLocker.psm1`, with module logging set to `*`. Both old versions
call `Get-BitLockerVolume` on every run, before any change (1.0.0 :64 and
:278; 1.1.0 :63 and :339), so "every run ... whether or not the run changed
anything" also holds. The sentence keeps "could record" and the "where module
logging is turned on for all modules" condition, which is the right level: it
is verified on Windows 11 26100's module, and older builds may differ. Dropping
"possibly" is now accurate.

Note only (no change asked): module logging that names just the BitLocker
module, rather than `*`, would very likely log the same, but that wasn't tested;
"for example by ... _Turn on Module Logging_" doesn't exclude it, so leave the
text as it is.

### 2. "security information and event management (SIEM)" on first use - **confirmed**

Spelled out once, abbreviation in brackets; it is the only use in the README.

### 3. Text 5 wording - **confirmed**, one optional tweak

- **Event log bullet**, "Windows also records the computer name with each
  event": confirmed and welcome. It tells a deploying organisation the events
  are tied to an identifiable device, which matters for their own records and
  retention.
- **Temporary file**, "deleted as soon as the script has read it": true in the
  normal case. The code deletes it in a `Finally` block (:402-413), so it is
  also deleted when reading fails; if the delete itself fails, the file stays
  and the script logs a warning with its path. Optional, for completeness
  (hygiene):

  > - **Temporary file:** a Group Policy results file with GPO and group names, in the Windows `Temp` folder, deleted as soon as the script has read it. If it can't be deleted, the event log gives its path.

### 4. Trademarks - **confirmed**

- **Tanium** stays: the README names it (Description, "such as Intune or
  Tanium"), so the house rule (a line only for names the README mentions) is
  met. Sentence matches the recorded line exactly.
- **Anthropic sentence** stays: the Acknowledgements name Claude and Claude
  Code. The non-affiliation sentence covers "built with", so it fits.
- Microsoft line lists exactly the Microsoft names the README uses that are
  marks; alphabetical; pure ASCII, no registered sign. Good.

### 5. SECURITY.md bullet 6 - **qualify it** (risk, wording accuracy)

As written, "adding it makes the script report a failed test and change
nothing" is broader than the code. The record only changes the outcome when
its volume is the operating system volume, that volume is not encrypted
(`FullyDecrypted`) and it has no key protectors (`Get-OZOVolumeAction`
:1050). On an encrypted volume the record has no effect and the script
removes it (:1923-1926). `RetryHardwareTest` overrides it. A security policy
that overstates an accepted risk invites needless reports and, worse, misleads
operators about what an attacker with admin rights can do, so it should say
exactly this. Replacement for the whole bullet:

> - **Any administrator can change the script's hardware-test record** under `HKLM:\SOFTWARE\OneZeroOne\OZO-AD-Windows-Enable-BitLocker`. Removing it makes the next run start the hardware test again. Adding it while the operating system volume is unencrypted and has no key protectors makes the script report a failed test and change nothing, until it runs with `RetryHardwareTest`; on an encrypted volume the script ignores the record and removes it.

(An administrator could turn BitLocker off by other means anyway, which is why
this stays an accepted risk rather than a finding.)

## Final licence and attribution look

- **Licence:** README License section says GPL-2.0-only, links `LICENSE` (GPL
  v2 text), and points to sections 11 and 12 for the warranty disclaimer.
  `.COPYRIGHT` and `.NOTES` agree (GPL-2.0-only, SPDX identifier, "version 2",
  no "or later"). Consistent. No "All rights reserved" anywhere I read.
- **Copyright line:** "Copyright (C) 2025-2026 Andy Lievertz." in README and
  script; years match first publication (2025) to now. Correct.
- **Sonic thanks:** unchanged by `04b5606` (context line in the diff, not
  edited); no "Portions Copyright Sonic". Correct.
- **Credits:** the consultant and each agent are named with what they did;
  the sentence that they're all Claude under different instructions, and that
  the maintainer directed, reviewed and remains responsible, keeps the AI
  credit accurate without overstating it. Good.
- **SECURITY.md:** reporting routes, no-warranty pointer, data-minimisation
  advice for reports (no recovery passwords, strip identifiers) all in place.
  Only item 5 above.
- **CHANGELOG:** the 1.2.0 row's advisory sentence matches the README advisory
  (restrict access, rotate, see README). No licence content needed there.
- No "Lawura" found in the files read.

## Outside scope (for the consultant)

- **CHANGELOG date:** the 1.2.0 row says 2026-Dec-12 though 1.2.0 is
  unreleased and still changing; set it to the actual release date at
  publication (hygiene; `knowledge/releases-and-publishing.md` is the place
  for the rule if there is one).

## For Commela

- Replace `SECURITY.md` bullet 6 with the text in item 5.
- Optionally extend the README temporary-file bullet as in item 3.
