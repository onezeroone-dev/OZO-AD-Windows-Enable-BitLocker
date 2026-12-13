# Lawra: licence, trademark, security policy and advisory texts (2026-12-13)

Reviewer: Lawra. Branch `development`, script 1.2.0 (unreleased). Shape follows
what OZO-Windows-Support-Doctor carries after its 2026-12-13 pass (its
`SECURITY.md`, README License and Trademarks, `.COPYRIGHT` and `.NOTES`), so the
two scripts match. Edited nothing but this file.

I'm not a lawyer and this isn't legal advice; where there's real money,
liability or a dispute at stake, have a licensed attorney confirm it.

**Bottom line:** no blocker. Texts 1-4 below are paste-ready. Two things gate
the release wording: the "no recovery password passes through PowerShell" claim
rests on fakes until the lab run checks N1 (R1), and the advisory must not tell
operators to delete logs they may be required to keep (R2, handled in the text).

Labels: **verified** (read the current source this session) / **from memory**
(not re-checked today).

## Facts the texts rest on

- **Copyright years 2025-2026:** first commit 2025-07-02, `v1.0.0` 2025-07-04
  (`git log --reverse`), repo public, so 2025 is first publication. Holder Andy
  Lievertz (house rule, `claude/knowledge/copyright-and-licensing.md`).
- **Current `.COPYRIGHT`** (`ozo-ad-windows-enable-bitlocker.ps1:10`) says "GNU
  General Public License ("GPL") version 2.0" and has no copyright line: both
  against the house rule. `.NOTES` (`:57-58`) has no GPL notice. `LICENSE` is the
  GPL v2 text (header read).
- **How 1.0.0 and 1.1.0 exposed recovery passwords (verified in `git show
  v1.0.0:` / `v1.1.0:`; mechanism from PaulBlart's reviews):**
  - Output: both call `Add-BitLockerKeyProtector -RecoveryPasswordProtector`
    (1.0.0 `:371`, 1.1.0 `:472`) and `Enable-BitLocker` (1.0.0 `:288`, 1.1.0
    `:351`, `:366`) without suppressing warnings. Microsoft's `BitLocker.psm1`
    writes the recovery password as a warning, which reaches stdout under
    `powershell.exe -File` (review 1, H1, Verified by PaulBlart). So: every run
    that added a recovery password or turned BitLocker on. Deployment tools and
    PowerShell transcription can keep it.
  - Module logging: both call `Get-BitLockerVolume` on every run (1.0.0 `:64`,
    `:278`, `:322`; 1.1.0 `:63`, `:132`, `:339`, `:361`, `:412`), which loads
    every recovery password into PowerShell; with module logging on for all
    modules, they reach event 800 in the *Windows PowerShell* log (review 2, N1,
    Verified by PaulBlart on a scratch module; real module Inferred). Event 4103
    in *Microsoft-Windows-PowerShell/Operational* is from memory (PaulBlart).
    So: every run, on every computer, whether or not it changed anything.
  - 1.2.0: no `Get-BitLockerVolume`, `Add-BitLockerKeyProtector`,
    `Enable-BitLocker` or `Backup-BitLockerKeyProtector` left in the script
    (grep, 0 hits); `ProtectKeyWithNumericalPassword` with `NumericalPassword =
    $null` (`:1131`). Fakes only; lab check pending (STATUS step 4).
- **PaulBlart's third accepted-risk bullet** (module logging) is no longer true
  of 1.2.0 per D6/D7 and LOG.md 2026-12-13: dropped below, **conditional on the
  lab N1 check**. If the lab finds a password in the PowerShell logs, restore
  it and stop the release.

## 1. Help block: `.COPYRIGHT` and `.NOTES`

Replace `ozo-ad-windows-enable-bitlocker.ps1:10` with (one line, 4-space indent
as now):

~~~~text
    .COPYRIGHT Copyright (C) 2025-2026 Andy Lievertz. Released under the GNU General Public License, version 2 only (GPL-2.0-only).
~~~~

In `.NOTES`, keep the logging paragraph (Commela may reword it), add one blank
line, then this paragraph, exactly as in Support-Doctor except the years:

~~~~text
    Copyright (C) 2025-2026 Andy Lievertz. SPDX-License-Identifier: GPL-2.0-only. This program is free software; you can redistribute it and/or modify it under the terms of the GNU General Public License version 2 as published by the Free Software Foundation. It is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See https://www.gnu.org/licenses/old-licenses/gpl-2.0.html for details.
~~~~

`.LICENSEURI` stays as it is (points at `main`; correct once merged).

## 2. README: License and Trademarks

Place after Testing, before Acknowledgements (Support-Doctor order). No
"Third-party software" section is needed: the script bundles and installs
nothing; it uses Windows' own BitLocker, TrustedPlatformModule, SecureBoot and
Storage modules and WMI classes.

~~~~markdown
## License
Copyright (C) 2025-2026 Andy Lievertz.

This script is free software, released under the [GNU General Public License, version 2 only (GPL-2.0-only)](LICENSE). It comes with no warranty, to the extent permitted by law; see sections 11 and 12 of the licence.

## Trademarks
Microsoft, Active Directory, BitLocker, Intune, PowerShell and Windows are trademarks of the Microsoft group of companies. Tanium is a registered trademark of Tanium Inc. Claude and Claude Code are trademarks of Anthropic. This project isn't affiliated with, sponsored by or endorsed by any of these companies; their names are used only to identify the software that the script works with or was built with.
~~~~

- Name only marks the README actually mentions. Drop "Tanium ..." if Commela
  removes Tanium from the README intro (`README.md:2`); drop the Anthropic
  sentence only if the README carries no Claude credit (Support-Doctor does).
- Microsoft's form "Microsoft, (others in alphabetical order) are trademarks of
  the Microsoft group of companies" and its "don't imply affiliation" rule:
  **verified** (microsoft.com, Trademark and Brand Guidelines, general usage).
  Whether each of Active Directory, BitLocker, Intune is on Microsoft's
  trademark list: **from memory** (list PDF unreadable here); the
  group-of-companies sentence is right either way, since Microsoft's guidelines
  cover registered and unregistered names.
- Tanium: "registered trademark of Tanium Inc." **verified** (tanium.com
  trademarks page); no registered-trademark sign, per the ASCII house rule.
- Sonic thanks: keep unchanged (house rule; the README already has it).

## 3. `SECURITY.md` (new file, repo root)

The accepted-risk bullets are proposals. **Accepting a risk is the human's
call:** each is marked "proposed, for the human to accept". Commela removes
that marker from each bullet only once the human accepts it; any bullet the
human doesn't accept comes out, or becomes a fix.

~~~~markdown
# Security policy

## Supported versions
Only the latest release of OZO AD Windows Enable BitLocker on the PowerShell Gallery gets security fixes. A fix comes as a new release there; to get it, run `Update-Script -Name ozo-ad-windows-enable-bitlocker` in an Administrator Windows PowerShell session, or deploy the new release with your endpoint management tool. Versions before 1.2.0 could let recovery passwords reach logs; see the [security advisory](README.md#security-advisory-versions-100-and-110).

## Reporting a vulnerability
Please report security problems privately, not in a public issue:

- **Preferred:** use GitHub's private vulnerability reporting: on this repository's **Security** tab, select **Report a vulnerability**.
- **Or by email:** alievertz@onezeroone.dev.

Say which release you used, what you found and how to reproduce it. Never send a recovery password, not even an old one. Remove computer names, user names, domain names, GPO names, key protector IDs and anything else that identifies people, computers or your organisation from the logs and screenshots you send. This is a one-person project maintained in spare time: reports are read and answered as soon as possible, but there's no guaranteed response time, and fixes come with no warranty (see [License](README.md#license)).

Problems in Windows itself, including BitLocker, its PowerShell modules and the `Win32_EncryptableVolume` WMI class, belong to Microsoft; report them through the Microsoft Security Response Center. Problems in the One Zero One event log provider belong to its own project. A way to make this script use a copy of a module that it shouldn't trust is worth reporting here.

## Risks accepted by design
Reports about these alone aren't treated as vulnerabilities. The README says more about each.

- **The script needs to run as an administrator or SYSTEM** and changes BitLocker on every fixed volume. *(Proposed, for the human to accept.)*
- **Whoever can read the recovery information in Active Directory can unlock the disks.** The script backs every recovery password up there on every run; who can read them is decided by the domain's delegation (see the [Guide](GUIDE.md)). *(Proposed, for the human to accept.)*
- **A volume whose BitLocker protection is suspended is left alone,** with a warning: its data stays readable without a protector until Windows resumes protection at the restart the suspension is waiting for. The script never resumes protection itself. *(Proposed, for the human to accept.)*
- **`Restart` restarts the computer 30 seconds after a warning, without asking,** when the BitLocker hardware test needs a restart. Unsaved work on the computer is lost. *(Proposed, for the human to accept.)*
- **`SkipSecureBootCheck` lets the script enable BitLocker with Secure Boot off.** It's the operator's choice; without it, Secure Boot must be on. *(Proposed, for the human to accept.)*
- **Any administrator can change the script's hardware-test record** under `HKLM:\SOFTWARE\OneZeroOne\OZO-AD-Windows-Enable-BitLocker`. Removing it makes the next run start the hardware test again; adding it makes the script report a failed test and change nothing. *(Proposed, for the human to accept.)*
- **In 32-bit Windows PowerShell on 64-bit Windows, the script runs itself again with `-ExecutionPolicy Bypass`,** for that one process only. *(Proposed, for the human to accept.)*

A way around one of the script's safeguards is still worth reporting: for example, a recovery password reaching the script's output, a transcript, its own events or PowerShell's module or script block logging; a volume decrypted or left without protection by the script; a module loaded from outside `System32`; or a change made with `-WhatIf`.
~~~~

Provenance of the bullets:

- PaulBlart's (review 2, "For Commela"): bullets 1 and 2, kept, still true.
  His third (Microsoft's module handles passwords inside PowerShell, module
  logging) **dropped**: 1.2.0 calls no BitLocker module command (D7, grep
  above). Conditional on the lab N1 check.
- Mine, from decisions still "for the human to review": bullet 3 (D4
  suspended volumes), 4 (D4/I5 30-second restart), 5 (existing parameter),
  6 (D8 marker; fails closed, admin-only, within the trust boundary), 7
  (`ozo-ad-windows-enable-bitlocker.ps1:175`; Support-Doctor carries the same
  bullet). PaulBlart may want to confirm 3, 6 and 7.
- If the human changes D4 (resume indefinite suspensions, or `shutdown /r /t
  600`), bullets 3 and 4 change with it.
- The anchor `#security-advisory-versions-100-and-110` matches the README
  heading in text 4b; if Commela renames the heading, fix the link.
- GitHub private vulnerability reporting is on (PaulBlart, review 2, `gh api`,
  2026-12-12); not re-checked today.

## 4. Recovery-password advisory

### 4a. CHANGELOG: replace "Advisory: see SECURITY note (Lawra)." in the 1.2.0 row

One line, no pipe characters (it sits in a table cell):

~~~~text
Security advisory for 1.0.0 and 1.1.0: those versions could let recovery passwords reach the script's output, PowerShell transcripts and, where PowerShell module logging is on, the PowerShell event logs. If you ran them, restrict access to those logs and rotate the recovery passwords of the affected computers; see the README's security advisory.
~~~~

### 4b. README: new section, after "Changes in version 1.2.0" (also for the GitHub release notes)

~~~~markdown
## Security advisory: versions 1.0.0 and 1.1.0
Versions 1.0.0 and 1.1.0 of this script used the commands of Windows' BitLocker PowerShell module, which handle recovery passwords as plain text. As a result, recovery passwords could be recorded in these places:

- **The script's output.** When those versions added a recovery password or turned BitLocker on, the BitLocker module printed the recovery password as a warning. Endpoint management tools often keep script output in log files on the computer and in their console, and PowerShell transcription, where it's turned on, keeps it in transcripts.
- **The PowerShell event logs.** Where PowerShell module logging is turned on for all modules (for example by the Group Policy setting *Turn on Module Logging*), every run of those versions could record the recovery passwords of every volume in the *Windows PowerShell* event log, and possibly in *Microsoft-Windows-PowerShell/Operational*, whether or not the run changed anything. Event log forwarding can copy them to a central log server or SIEM. Any other use of the BitLocker module's commands on the same computers can do the same.

A recovery password unlocks its volume. Version 1.2.0 doesn't use the BitLocker module's commands, and prints no recovery password.

**If you ran version 1.0.0 or 1.1.0,** check those places. If recovery passwords may be there:

1. **Restrict access** to those logs, transcripts and forwarded events. Delete the copies that hold recovery passwords where your organisation's retention rules allow it; if the logs must be kept, for example under a legal hold, restrict access to them instead.
2. **Rotate the recovery passwords** of the affected computers: add a new recovery password, back it up to Active Directory, then delete the old one. On each affected computer, for each encrypted volume, in an elevated **Command Prompt** (`cmd.exe`, not PowerShell, so PowerShell transcription and module logging don't record the new password):

   ```cmd
   manage-bde -protectors -get C:
   manage-bde -protectors -add C: -recoverypassword
   manage-bde -protectors -adbackup C: -id {NEW-ID}
   manage-bde -protectors -delete C: -id {OLD-ID}
   ```

   The first command lists the volume's protectors: note the ID of each existing *Numerical Password* protector (`{OLD-ID}`). The second adds a new one and shows its ID (`{NEW-ID}`). Check that the new recovery password is in Active Directory before you delete the old one. Repeat for each data volume (`D:` and so on), and for each old recovery password the volume has. These commands display recovery passwords on screen: run them by hand, not through a tool or remote session that records output. Version 1.2.0 of this script keeps existing recovery passwords and doesn't rotate them.

Once the old protector is deleted, the old recovery password no longer unlocks the volume, though its copy stays in Active Directory until you remove it.
~~~~

### 4c. README: replace the bullet at `README.md:59`

~~~~markdown
- **Recovery passwords no longer appear in the script's output**, which deployment tools often keep in their logs, or in PowerShell's module logging. If you ran an earlier version, see the [security advisory](#security-advisory-versions-100-and-110).
~~~~

### Notes on the advisory wording

- **Factual, no fault language:** says what the old versions did and what
  operators can do; no "leak", "breach", "our error", "negligence" or apology
  for harm. It notes that any use of Microsoft's module does the same, which
  is true (N1) and keeps the cause accurate. "Breach" is a defined term in
  GDPR Art. 4(12) and in US state notification laws; the advisory leaves that
  assessment to each organisation (from memory).
- **"Delete ... where your retention rules allow" (R2):** a plain "purge the
  logs" could push an operator into destroying records under a legal hold or a
  retention duty (US: spoliation; EU: their own retention rules). The qualifier
  stays; Commela can shorten around it, not drop it.
- **`manage-bde` syntax and behaviour verified** (Microsoft Learn, *manage-bde
  protectors*, page updated 2026-02-16): `-get`, `-add -recoverypassword`,
  `-adbackup ... -id` (required), `-delete ... -id`; deleting the last
  protector disables protection (not hit here: the TPM protector stays).
  Learn's `-adbackup` example quotes the ID in single quotes, which is
  PowerShell style; in `cmd.exe` the bare `{...}` is right (from memory).
  That `-add` and `-get` print the password: from memory; lab can confirm.
  "Old password stops working once its protector is deleted": from memory.
- **Not in the text, on purpose:** Intune's "BitLocker key rotation" device
  action (from memory; stores the new password in Microsoft Entra ID, needs
  Entra or hybrid join and a policy). The human may add it once someone checks
  Learn. A fleet-wide rotation switch in a later version (CIM, password never
  loaded) would be the kinder path for large estates: idea for the human and
  Pshelly, not this cycle.
- **Which versions:** 1.0.0 and 1.1.0 are the only earlier tags; both
  verified to make the calls above.

## Findings

| ID | Rating | Where | Finding and way forward |
|---|---|---|---|
| R1 | **Risk** | script `:31` (help), `README.md:59`, CHANGELOG 1.2.0 row, text 4b | "No recovery password ever passes through PowerShell" is an absolute claim resting on fakes; N1's lab check (module logging `*`, search events for the real password) is pending. **Path:** run it before release (already STATUS step 4). If the release can't wait, soften to "is designed so that no recovery password passes through PowerShell" until it's checked. If the lab finds a password, restore PaulBlart's third SECURITY bullet and widen the advisory to 1.2.0. |
| R2 | **Risk** | advisory | "Purge the logs" could conflict with an operator's retention duty or legal hold. **Path:** the qualifier in text 4b. Done in the text. |
| N1 | Note | disclosure | No statutory notification duty on the project that I know of: GDPR Arts. 33-34 bind controllers, and US state breach laws bind those who own or license the personal data (from memory); the project never holds operators' data. An advisory in the README, CHANGELOG and release notes is good practice and, in my view, enough; I agree with PaulBlart. **Optional, the human's call:** publish a GitHub repository security advisory (GHSA) for 1.0.0-1.1.0, CWE-532, fixed in 1.2.0, so it reaches dependency and advisory feeds; a CVE isn't needed. Unlisting 1.0.0/1.1.0 on the Gallery is also possible; check `claude/knowledge/powershell-gallery-publishing.md` first. |
| N2 | Note | operators' side | For EU/UK operators, recovery passwords that sat in logs open to people not authorised to read them may need assessing under their own Art. 32-34 procedures (from memory). That's their assessment; the advisory gives them the facts and doesn't tell them what to conclude. |
| H1 | Hygiene | registry marker, D8 | `HKLM:\SOFTWARE\OneZeroOne\OZO-AD-Windows-Enable-BitLocker` holds a mount point and a UTC time: device data, no user data, no secret. Not personal data on its own; data minimisation is fine. Two gaps: (a) the README should say it exists and when it goes away; (b) it stays behind if an operator stops using the script while a test is pending. **Path:** text 5 below. Don't tell operators to remove `HKLM:\SOFTWARE\OneZeroOne` itself: other OZO tools may share it. The brand name in the key is the human's own; no trademark issue. |
| H2 | Hygiene | `ozo-ad-windows-enable-bitlocker.ps1:10` | `.COPYRIGHT` says "version 2.0" and lacks the copyright line. **Path:** text 1. |
| H3 | Hygiene | Orchestrator knowledge | Tanium line is new and verified today; the consultant may add it to the trademark lines in `claude/knowledge/copyright-and-licensing.md` (I didn't touch Orchestrator). Also Microsoft's group-of-companies form (verified today). |
| N3 | Note | product name | Microsoft's guidelines (verified today) say not to use its brand names in "the name of your ... product". "OZO AD Windows Enable BitLocker" uses Windows and BitLocker descriptively, as do other OZO scripts; enforcement against a free descriptive script is unlikely, and US law allows truthful nominative use (*New Kids on the Block v. News America Publishing*, 9th Cir. 1992, from memory). Renaming would break the Gallery ID and every deployment command (backwards compatibility). **My view:** no rename; keep the non-affiliation sentence. The human decides. |
| N4 | Note | CRA | A free GPL script published by one person outside any commercial activity is most likely outside the EU Cyber Resilience Act (Regulation (EU) 2024/2847, Recitals 18-19; reporting duties from 11 September 2026, main obligations from 11 December 2027): **from memory, not verified today.** No action. |
| N5 | Note | export | The script contains no cryptographic implementation; it configures Windows' own BitLocker. Publicly available source; no US export-control action expected (EAR 734.3(b)(3), from memory). |
| N6 | Note | CHANGELOG | 1.2.0 row is dated 2026-Dec-12; update to the release date at `merge-release`. |
| N7 | Note | 1.1.0 decryption | 1.1.0 decrypted machines (D4). An availability and protection gap during decryption, not a secret exposure; the README's "Changes in version 1.2.0" covers it. No separate advisory needed. Recovery passwords created when 1.1.0 re-encrypted are covered by the advisory. |

## 5. Optional, for privacy hygiene: README "What the script records"

Suggest after Logging:

~~~~markdown
## What the script records
- **Event log:** volume mount points, key protector IDs, the GPO name and the result of each step. Never a recovery password.
- **Active Directory:** every recovery password, on the computer object, on every run. Whoever can read it there can unlock the disk; see the [Guide](GUIDE.md) on who should have that right.
- **Registry:** while the BitLocker hardware test is pending, the volume and the time (UTC) the script started it, under `HKLM:\SOFTWARE\OneZeroOne\OZO-AD-Windows-Enable-BitLocker`. The script removes them once encryption is under way or complete. If you stop using the script while a test is pending, you can remove that key yourself.
- **Temporary file:** a Group Policy results file with GPO and group names, deleted at the end of the run.
~~~~

Accuracy needs Pshelly's nod: event texts (`:1133`, `:1192`, `:1283`) carry mount points and protector IDs, not passwords; the RSoP file is deleted in `Finally` (review 2, I1). Computer names aren't written by the script's own messages (grep), though Windows stamps every event with the computer name.

## What I read, ran and verified

- **Read in full:** `claude/knowledge/copyright-and-licensing.md`; `STATUS.md`;
  `DECISIONS.md` (D1-D9); `reviews/security-review-2-2026-12-12.md`;
  `README.md`; `CHANGELOG.md`; script `:1-90` (help block); Support-Doctor
  `SECURITY.md`, README License/Third-party/Trademarks/Acknowledgements, script
  `.COPYRIGHT`/`.NOTES`.
- **Sampled:** `LOG.md` (all of this repo's; Support-Doctor top);
  `reviews/security-review-2026-12-12.md` (H1, "For Lawra", L3); script by grep
  (marker, relaunch, imports, events, numerical password); `v1.0.0` and
  `v1.1.0` scripts by grep; `LICENSE` header; GUIDE.md by grep for names.
- **No `SECURITY.md`** exists in this repo (checked).
- **Verified online today:** Microsoft Trademark and Brand Guidelines (general
  usage page); Microsoft Learn *manage-bde protectors*; Tanium trademarks page.
- **Not verified today:** Microsoft trademark list entries; CRA text and dates;
  GDPR and US state law points; Intune key rotation; event 4103; GitHub private
  vulnerability reporting status.

## For Commela

- Texts 1, 2, 3, 4a-4c, and 5 if the human wants it. Wording is yours; these
  must survive:
  - License: names "GNU General Public License, version 2 only
    (GPL-2.0-only)" and links `LICENSE`; copyright line `Copyright (C)
    2025-2026 Andy Lievertz.`; no "All rights reserved".
  - Trademarks: Microsoft first, others alphabetical; non-affiliation
    sentence; pure ASCII (no trademark signs).
  - SECURITY.md: each accepted risk keeps "(Proposed, for the human to
    accept.)" until the human accepts it; "Never send a recovery password".
  - Advisory: both versions named; both places (output/transcripts, event
    logs); "restrict access"; the retention/legal-hold qualifier; rotate =
    add, back up, check, then delete old; `cmd.exe`, not PowerShell; run by
    hand. No fault words ("leak", "breach", "our mistake").
- Keep the advisory heading text so the anchor in SECURITY.md and 4c works, or
  update both links.
- Credits: Lawra (licensing review, security policy and advisory), if not
  already under Contributors in `agents-documentation/README.md`.

## For the human (via the consultant)

- Accept or reject each SECURITY.md bullet (3).
- GHSA for 1.0.0-1.1.0, and Gallery unlisting: optional (N1).
- Product name: no rename recommended (N3).

## For PaulBlart

- Confirm the three accepted-risk bullets I added (3: suspended volumes,
  6: marker, 7: Bypass relaunch) and that dropping his third is right once the
  lab N1 check passes.

## For Linny and Pshelly (lab run)

- N1 check gates the advisory's 1.2.0 claim (R1). While there: confirm
  `manage-bde -protectors -add ... -recoverypassword` and `-get` display the
  password, and that the rotation steps in 4b work as written on the lab
  client (cmd.exe, braces unquoted).
