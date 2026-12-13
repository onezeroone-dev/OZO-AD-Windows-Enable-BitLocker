# PaulBlart: security look at the 1.2.0 docs, 2026-12-13

Scope: `GUIDE.md` delegation section, the screenshot
`BitLocker-Computer-Object-Recovery-Information.png`, and `SECURITY.md`, at
`development` HEAD `04b5606`. Read only; no project files changed except this
report.

## Summary

| ID | Severity | Where | Finding |
|---|---|---|---|
| D1 | Low (not a security blocker; lab test strongly recommended before release) | `GUIDE.md` step 6 and the note after it | "Check Read" probably doesn't show the password; the note warns but gives no working next step |
| D2 | Informational | `GUIDE.md` step 3, screenshot 02 | Text says "dedicated group", screenshot shows *All Workstations Delegates* |
| D3 | Informational | `BitLocker-Computer-Object-Recovery-Information.png` | A full recovery password from the disposable CONTOSO lab, public since 1.0.0 |
| D4 | Informational | `SECURITY.md` | Nothing misleading; two small wording points |

Nothing critical, high or medium.

## 1. GUIDE.md delegation section

Checked against review 2 (`security-review-2-2026-12-12.md:252-279`). All of
what I asked for is in:

- **Dedicated group:** the paragraph before the steps says to delegate to a
  dedicated group, never to individuals, and keep it small. Step 3 says "Add
  the dedicated group". Done.
- **No Full Control or Domain Admins:** the closing note says not to, and gives
  the reason (both allow far more, including deleting recovery information).
  Done.
- **Auditing reads:** Audit Directory Service Access, an auditing entry on the
  OU for the group's reads of msFVE-RecoveryInformation objects, event 4662 on
  the domain controllers. Done. (The subcategory name and 4662 are still
  **from memory**, as review 2 said; unverified in the lab.)

### D1, Low: step 6 "Read" probably isn't enough, and the reader is left stuck

- **Where:** `GUIDE.md`, step "Check _Read_ and click _Next_" and the
  paragraph "The recovery password is kept in a confidential attribute...".
- **Weakness:** incomplete security guidance (closest fit CWE-1059,
  insufficient technical documentation).
- **What's going on:** `ms-FVE-RecoveryPassword` is confidential (searchFlags
  includes 0x80, verified on Learn in review 2). Reading a confidential
  attribute needs control access on it, not only read property. **From
  memory, unverified:** the wizard's general *Read* maps to read-property and
  list rights without control access, so after following the steps exactly,
  the group most likely sees an empty Details box.
- **Why it isn't a security hole:** this fails closed. A missing right shows
  nothing; it never shows too much. And the note now stops the dangerous
  shortcut by name.
- **Why it still matters:** the note says "may need more than Read" but not
  *what* more. An administrator whose helpdesk can't see the passwords, told
  only what not to do, is the very person who ends up ticking *Full control*
  in the wizard (which is what many web guides tell them to do). The guide
  then hasn't prevented the over-delegation it warns about.
- **Likelihood against friction:** moderate likelihood that readers hit the
  empty tab; the fix costs about 15 minutes on the lab DC and one sentence.
- **Recommendation:** acceptable for release as it stands **from a security
  point of view**: honest, fails closed, warns against the escalation. But I
  recommend Linny verifies the minimum right on the lab DC **before** release
  rather than after, because it turns a probable dead end into a working
  instruction. Test: a non-admin member of the group, `Read` only, then
  `Read` plus the control-access right on the attribute (in the wizard,
  *Property-specific* > *Read ms-FVE-RecoveryPassword*, or *All extended
  rights*, whichever is the smallest that works), checking the tab in ADUC
  and `Get-ADObject -Properties msFVE-RecoveryPassword`. Confirm 4662 at the
  same time. Then Commela names the exact right in step 6 and drops "may".
  If the human prefers to ship now, the current wording is fine; record the
  lab test as the first item for 1.2.1.

### D2, Informational: step 3 text and screenshot disagree

Step 3 says "Add the dedicated group"; screenshot 02 and its alt text show
*All Workstations Delegates*, which sounds like a general-purpose delegates
group. Harmless, but a reader copying the screenshot gets the broad group. If
Linny retakes screenshots for D1, retake this one with a *BitLocker Recovery
Readers* group; otherwise leave it.

## 2. The recovery-password screenshot

### D3, Informational: lab recovery password published

- **Facts:** the image shows the full 48-digit recovery password, the password
  ID `CD174172-...`, computer `client.contoso.com`, date 2025-07-03. It was
  added in `cf7caa4` (2025-07-04, "All features implemented; v1.0.0") and is
  unchanged since. The repo is public.
- **Real risk:** essentially none. A recovery password unlocks one volume and
  is useful only to someone who already holds that disk. This one is for a
  disposable VM on the human's own Hyper-V host; anyone who can reach that
  VHDX already owns the host and doesn't need the password. If the lab client
  has been rebuilt or re-encrypted since July 2025, the password is dead. It
  says nothing about the human's real systems or any other domain.
- **The real cost is consistency, not exposure:** the project tells
  operators that recovery passwords are as good as keys, and `SECURITY.md`
  tells reporters "never send a recovery password, not even an old one",
  while its own guide publishes one. A careful reader notices. Secret
  scanners in downstream mirrors may also flag a 48-digit group pattern.
- **Recommendation:** **redact**, low priority, in the normal docs flow:
  blur or block out the digits of the password (keep the layout, the ID can
  stay or go), and say in the alt text that it's redacted. No need to retake
  the shot. **Don't rewrite history:** the old image stays in `cf7caa4`, and
  that's fine given the risk; a force-push would cost far more than it
  protects. Optional, if Linny is on the lab DC anyway: check whether
  `client` still has protector `CD174172-...`; if so, rotate it, and the
  published value is dead for certain. Not a release blocker.

## 3. SECURITY.md

### D4, Informational: nothing misleading

I checked each claim against the code at `04b5606`:

- "No recovery password ... reaching ... PowerShell's module or script block
  logging" as a safeguard: consistent. The script calls no BitLocker module
  command; it adds the password with `ProtectKeyWithNumericalPassword` with
  `NumericalPassword = $null` (`:1205`, Windows generates it) and backs up by
  protector ID (`:1266`). It never reads a password, so neither module nor
  script block logging can capture one. The `BitLocker` module is still
  imported by full path as a presence check (`:308`, `:331`), which loads
  but calls nothing. My review 2 suggestion of an accepted-risk bullet for
  Microsoft's module is rightly gone, since N1 is fixed.
- Accepted risks (admin/SYSTEM, AD readers, suspended volumes, 30-second
  restart, `SkipSecureBootCheck`, registry record, `-ExecutionPolicy Bypass`
  for the 32-bit relaunch): accurate and not understated. Execution policy
  isn't a security boundary, so "for that one process only" is fair.
- Private vulnerability reporting: the doc says to use it, and it's enabled
  on the repo (checked with `gh api .../private-vulnerability-reporting`:
  `enabled: true`).
- Two small wording points, take or leave:
  1. "Whoever can read the recovery information in Active Directory can
     unlock the disks" is true but slightly overstates on its own: they also
     need the disk (physical access or the image). Adding "given the disk"
     helps readers judge it. Optional.
  2. It doesn't say how fixes are announced. "Fixes are announced in the
     change log and, for security fixes, in a README advisory" would match
     what 1.2.0 actually did. Optional; for Commela with Lawra.

## What I read, ran and couldn't check

- **Read in full:** the `GUIDE.md` diff in `04b5606`, `SECURITY.md`, the
  screenshot, README sections *Security advisory*, *Logging*, *What the
  script records*; review 2's GUIDE and SECURITY.md text.
- **Sampled:** the script (module import, CIM calls, password-related
  methods), `DECISIONS.md` and `STATUS.md` for N1.
- **Ran:** `git show`, `git log --follow` on the screenshot, `gh repo view`
  (public), `gh api` for private vulnerability reporting.
- **Couldn't check:** the minimum right for the confidential attribute and
  event 4662 (lab DC, Linny); whether the lab client still has the published
  protector. No CVE applies; none cited.

## For Linny

On the lab DC: verify the smallest right that lets a non-admin group member
read `msFVE-RecoveryPassword` (ADUC tab and `Get-ADObject`), confirm the audit
subcategory and that reads log as 4662, and, while there, check whether
`client` still has protector `CD174172-BF39-41CE-8B2F-4EFE7BA694CA`; rotate it
if so. Retake screenshots 02 and 05 with a *BitLocker Recovery Readers* group
if the step changes.

## For Commela

After Linny: name the exact right in step 6 and drop "may". Redact the digits
in the recovery-information screenshot and update its alt text. Optional
SECURITY.md wording in D4.
