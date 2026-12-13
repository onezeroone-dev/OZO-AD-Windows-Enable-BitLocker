# Security review: OZO AD Windows Enable BitLocker (2026-12-12)

Reviewer: PaulBlart. Branch `development`, script v1.1.0 (unchanged by this
review). Scope as briefed by the consultant: the script, README.md, GUIDE.md,
`agents-documentation/KNOWLEDGE.md` and the onboarding plan. Pshelly's code
review runs in parallel; where one of her bugs has a security side, I
cross-reference it rather than repeat it.

Labels: **Verified** (observed or tested here, with evidence) ·
**Inferred** (reasoned, not tested) · **From memory** (not re-checked
against the source today).

## Summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| H1 | High | `ozo-ad-windows-enable-bitlocker.ps1:351`, `:366`, `:472` | Every encryption run writes the 48-digit recovery password to the warning stream, which deployment tools and transcripts log |
| H2 | High | `:88-113`, `:141-158`, `:402-424` | A suspended or TPM+PIN machine is fully decrypted (OS and all data volumes), with no time limit, and data volumes are left decrypted |
| M1 | Medium | `:257-274` | The Secure Boot check passes when Secure Boot is off |
| M2 | Medium | `:39`, whole script | `-WhatIf` is advertised but decrypts and encrypts for real |
| M3 | Medium | `:582-592`, all `Catch` blocks | Failure is reported as success (always exit 0; the 32-bit relaunch drops the child's result) |
| M4 | Medium | `:88-92`, `:114-118`, `:141-145`, `:456-460`, `:486-509` | Already-encrypted volumes are never checked for escrow to AD; backup and removal results are unreliable |
| L1 | Low | `:210`, `:213`, `:586` | `gpresult.exe`, the temp folder and 64-bit `powershell.exe` are found through `$Env:windir` |
| L2 | Low | `GUIDE.md:29-52` | Delegation advice: no guidance on scoping, groups or auditing; "Read" may not be enough, which invites over-granting |
| L3 | Low | repository | No `SECURITY.md` in a public repo |
| I1-I5 | Informational | various | Temp RSoP file, `-ExecutionPolicy Bypass`, `-SkipSecureBootCheck` in the example, relaunch quoting, restart etiquette |

Two High findings. H1 contradicts `KNOWLEDGE.md:20` ("Recovery passwords
are never written to the log. **Verified**"): that line is wrong and should
be corrected.

## Threat model (short)

- **What's worth protecting:** the confidentiality of data at rest on the
  endpoints (the whole point of the script) and the recovery passwords that
  unlock them; secondarily, availability (a lost recovery password is a lost
  disk).
- **Who might attack it:**
  1. Someone with physical access to a lost or stolen laptop (the attacker
     BitLocker exists to stop).
  2. An insider who can read deployment-tool output, PowerShell transcripts
     or endpoint log folders, but isn't delegated to read recovery
     information in AD (help desk, endpoint-tool operators, log pipeline).
  3. Unelevated code running as an administrator who runs the script by hand.
- **Entry points:** the script's own output streams and logs; the volume
  states it acts on; `gpresult` and the RSoP file; the process environment;
  the AD delegation the GUIDE recommends.
- **How it runs:** as SYSTEM through a deployment tool (often a 32-bit host,
  which triggers the relaunch), or by an administrator.

## Findings

### H1 (High): the recovery password is written to the warning stream on every encryption

- **Where:** `:472` (`Add-BitLockerKeyProtector -RecoveryPasswordProtector`),
  `:351` (`Enable-BitLocker -TpmProtector`), `:366`
  (`Enable-BitLocker -RecoveryPasswordProtector`); also reached via `:490`.
- **Weakness:** CWE-532 (Insertion of Sensitive Information into Log File).
- **Evidence (Verified):** Microsoft's own BitLocker module,
  `C:\Windows\System32\WindowsPowerShell\v1.0\Modules\BitLocker\BitLocker.psm1`
  on this workstation:
  - `Add-BitLockerKeyProtector` calls `Add-RecoveryPasswordProtectorInternal`
    without `-SuppressWarningMessage` (psm1 line 2095), which reads the new
    password back and does `Write-Warning` with
    `WarningWriteDownRecoveryPassword` (lines 1308-1323).
  - `Enable-BitLocker` calls `Show-BitLockerRequiredActionsInternal`
    (line 3839), which writes the first existing `RecoveryPassword`
    protector's password in a warning (lines 3321-3353). The script always
    has one by then.
  - Tested here with a scratch script: `Write-Warning` called from inside a
    class method, run with `powershell.exe -NonInteractive -File`, reaches
    **stdout** as `WARNING: ...` (exit 0). Class methods only suppress the
    output stream, not warnings.
- **Attack path:** a deployment tool captures stdout of the script (Intune,
  Tanium, ConfigMgr wrappers and most RMM tools keep script output in
  endpoint log files and often upload it to the console); organisations that
  turn on PowerShell transcription also get it in a transcript, commonly on a
  central share. The insider in the threat model, or anyone who later gets
  those logs, now has the recovery password. With the laptop in hand, the
  recovery password unlocks the OS volume regardless of the TPM. It also
  quietly bypasses the AD delegation model the GUIDE builds. Where exactly
  each tool stores output, and who can read it, is **From memory** and varies.
- **Why High:** it happens on every encryption, on every machine, without any
  mistake by the operator; the secret is a full-unlock key; logs are copied
  widely and kept long. Exploitation still needs physical access to the
  device plus log access, which is why it isn't Critical.
- **Fix direction (Pshelly):** add `-WarningAction SilentlyContinue` to
  `Add-BitLockerKeyProtector`, `Enable-BitLocker` (both calls) and any other
  BitLocker cmdlet that may print required actions, and never pass their
  pipeline output on. Keep the useful part (a restart is needed) as the
  script's own message. Don't use `-WarningVariable` unless it's discarded.
  Correct `KNOWLEDGE.md:20`.
- **Test:** a unit test with a stub `Add-BitLockerKeyProtector` and
  `Enable-BitLocker` that `Write-Warning` a fake password; run the method and
  assert the fake password appears in no stream (`*>&1`) and in no
  `Write-OZOProvider` call. Fails on today's code.
- **Operators:** existing machines that ran the script may already have
  recovery passwords in logs. Suggest in the release notes that operators
  rotate recovery passwords on those machines (or purge the logs); Lawra for
  wording.

### H2 (High): suspended or TPM+PIN machines are fully decrypted, with no time limit

- **Where:** `:104-113` ("FullyEncrypted Off"), `:88-102` (protectors other
  than `Tpm` + `RecoveryPassword`), `:153-158` and `:141-151` (data volumes),
  wait loop `:409-412`.
- **Weakness:** CWE-311 (Missing Encryption of Sensitive Data) as the result;
  CWE-754 (Improper Check for Unusual Conditions) as the cause.
- **Evidence (Verified from Microsoft's docs):** `GetProtectionStatus` of
  `Win32_EncryptableVolume` returns PROTECTION OFF when "the volume's
  encryption key is available in the clear on the hard disk ... if key
  protectors have been disabled by using the DisableKeyProtectors method",
  and "If key protectors exist but protection is zero, use
  EnableKeyProtectors to turn on volume protection." So a **suspended**
  volume is `FullyEncrypted` + `Off` with its protectors intact. The code's
  comment at `:105` ("no key protectors") is wrong for that case. The key
  protector types are `Tpm`, `TpmPin`, `TpmStartupKey`, `TpmPinStartupKey`,
  ... (**Verified**, enum in `Microsoft.BitLocker.Structures.dll`); `:90`
  tests `-Contains "Tpm"`, which a TPM+PIN volume doesn't match.
- **Attack path / failure path:**
  1. BitLocker is suspended for a firmware or BIOS update (Windows Update
     and admins do this routinely; Microsoft recommends it). If the script
     runs before the reboot resumes it, it decrypts every data volume and
     then the OS volume, waiting in 60-second loops with no limit.
  2. A machine deliberately set up with TPM+PIN (stronger than this script's
     target) is decrypted and re-encrypted as TPM-only: a silent downgrade
     that removes pre-boot authentication.
  3. Deployment tools time out long scripts. The script is killed during the
     wait; `Disable-BitLocker` carries on in the background, the volume ends
     up fully decrypted, and nothing re-encrypts it until the next run.
  4. Data volumes are left decrypted by design (`:95`) until a later run
     after the OS volume has finished encrypting, which can be days.
  During each window the data is in plain text on a laptop that can be lost
  or stolen.
- **Why High:** likely to occur in an ordinary fleet without anyone doing
  anything wrong, and it removes the protection the script is meant to add,
  for hours to days, on exactly the machines that were already protected.
- **Fix direction (Pshelly, with Linny on policy):**
  - Never decrypt to change protectors: add the missing protectors, back up
    the recovery password, then remove unwanted ones; that works on an
    encrypted volume. For `FullyEncrypted` + `Off` with protectors present,
    resume (`Resume-BitLocker`) instead of decrypting, or log and skip if a
    suspension may be deliberate (reboot count set).
  - Treat `TpmPin`, `TpmStartupKey` and `TpmPinStartupKey` as acceptable
    (at least as strong as `Tpm`); whether to accept or replace them is the
    human's call, and it changes what the script does for operators.
  - If decryption must ever stay, make it opt-in and bounded (a timeout with
    a clear failure exit).
- **Tests:** suspended OS volume (`FullyEncrypted`, `Off`, `Tpm` +
  `RecoveryPassword`) calls neither `Disable-BitLocker` nor
  `Enable-BitLocker`; `TpmPin` + `RecoveryPassword` is left alone; no data
  volume is ever decrypted. All fail on today's code.

### M1 (Medium): the Secure Boot check passes when Secure Boot is off

- **Where:** `:263-270`.
- **Weakness:** CWE-253 (Incorrect Check of Function Return Value).
- **Evidence (Verified):** Microsoft Learn, *Confirm-SecureBootUEFI*: "If the
  computer supports Secure Boot and Secure Boot is disabled, this cmdlet
  returns $False." Only unsupported/BIOS machines get an error. The script
  only catches errors and ignores the return value, so a UEFI machine with
  Secure Boot off passes (KNOWLEDGE.md hypothesis confirmed).
- **Attack path:** an operator who relies on the default check believes only
  Secure Boot machines get encrypted. Machines with Secure Boot turned off
  (by a user with firmware access, or by a vendor default) are encrypted
  under a weaker TPM validation profile and reported as fine.
- **Why Medium, not High:** BitLocker still uses measured boot without
  Secure Boot (a legacy PCR profile, **From memory**), so encryption isn't
  worthless; the harm is a security gate that silently doesn't gate.
- **Fix direction (Pshelly):** `If ((Confirm-SecureBootUEFI -ErrorAction
  Stop) -ne $true)` fail; keep the `Catch` for unsupported platforms.
- **Test:** mock returning `$false` makes `EvaluateSecureBoot` return
  `$false`. Fails today.

### M2 (Medium): `-WhatIf` is advertised but decrypts disks for real

- **Where:** `:39` (`SupportsShouldProcess`), no `ShouldProcess` anywhere.
  Pshelly's must-fix; security weight added here.
- **Weakness:** CWE-684 (Incorrect Provision of Specified Functionality).
- **Attack path:** an administrator previews the script on a machine with
  `-WhatIf`, the natural "safe" way to try a deployment script. Combined
  with H2, a suspended machine gets decrypted.
- **Fix direction (Pshelly):** `ShouldProcess` around every
  enable/disable/remove/restart with `ConfirmImpact = 'High'`; document
  `-Confirm:$false` for unattended use so existing command lines keep working
  (check that deployment command lines without `-Confirm:$false` don't start
  prompting; under `-NonInteractive` a prompt fails, so this needs care and a
  human decision on the default).
- **Test:** with `-WhatIf`, no mocked BitLocker cmdlet or
  `Restart-Computer` is called.

### M3 (Medium): failure is reported as success

- **Where:** no `exit` anywhere; `:586` relaunch discards the child's exit
  code; every `Catch` only logs.
- **Weakness:** CWE-390 (Detection of Error Condition Without Action).
- **Attack path:** not an attacker's tool so much as a blind spot: TPM not
  ready, GPO missing, backup to AD failing, enable failing all end in exit 0,
  so Intune or Tanium report "success" and the device counts as compliant
  while its disk stays unencrypted. A user who wants to avoid encryption
  (for example by disabling the TPM in firmware) is invisible.
- **Fix direction (Pshelly):** OZO exit codes: 0 success, 1 failure, 3010
  restart needed (the `-TpmProtector` hardware test). Propagate the child's
  code through the relaunch (`Start-Process -PassThru`, `exit $p.ExitCode`).
  Changing exit codes changes what deployment tools see; that's the intended
  fix, but flag it in the release notes.
- **Test:** each failed precondition exits 1; relaunch returns the child's
  code.

### M4 (Medium): escrow to AD is not checked for already-encrypted volumes; backup results are unreliable

- **Where:** `:88-92` and `:141-145` skip "correct protectors" volumes;
  `:114-118` skips "pending reboot"; `:456-460` removes protectors with no
  error handling and always returns `$true`; `:492-503` reports only the last
  protector's backup result.
- **Weakness:** CWE-252 (Unchecked Return Value), with an availability impact.
- **Failure path:** a machine encrypted before the GPO or by Windows' own
  device encryption has a recovery password that never reached AD. The
  script logs "already has the correct protectors" and moves on, and the
  README says the script verifies the password is "successfully recorded in
  Active Directory". On the first recovery prompt the help desk has nothing:
  the data is lost.
- **Fix direction (Pshelly):** on every skip path, call
  `Backup-BitLockerKeyProtector` for each `RecoveryPassword` protector (it's
  idempotent) and fail the run (M3) if any backup fails; AND the backup
  results rather than overwrite; `-ErrorAction Stop` and a real result in
  `RemoveRecoveryPasswordProtector`.
- **Test:** an encrypted volume with correct protectors gets
  `Backup-BitLockerKeyProtector` called; one of two backups failing returns
  `$false`.

### L1 (Low): system paths come from `$Env:windir`

- **Where:** `:213` (`gpresult.exe`), `:210` (temp folder), `:586`
  (`SysNative\...\powershell.exe`).
- **Weakness:** CWE-426 (Untrusted Search Path).
- **Attack path:** only when an administrator runs the script by hand: an
  elevated process's environment includes the user's `HKCU\Environment`,
  which that user's unelevated code can write, so a user-level `windir`
  points `:213` at an attacker's `gpresult.exe`, run elevated. **Inferred**
  (the public "windir" UAC-bypass pattern, From memory; not tested here).
  Under SYSTEM the environment comes from the machine, so the main
  deployment path is not affected.
- **Why Low:** needs code already running as the admin's own account, and
  UAC is not a security boundary.
- **Fix direction (Pshelly):** as the sibling project decided (Event Log
  Provider Setup D6/L2): `[Environment]::SystemDirectory` for System32,
  `[Environment]::GetFolderPath('Windows')` for `SysNative` and `Temp`.
- **Test:** with `$env:windir` set to a scratch folder, resolved paths are
  still the real ones.

### L2 (Low): recovery-information delegation advice in GUIDE.md

- **Where:** `GUIDE.md:29-52`.
- **What's good:** it delegates on the OU, to the `msFVE-RecoveryInformation`
  object class only, with read rights, rather than suggesting Domain Admins
  membership. That's least privilege.
- **What's missing or doubtful:**
  - `ms-FVE-RecoveryPassword` is a confidential attribute; reading it needs
    the control-access right as well as read (**From memory**, not checked
    today against the schema page). If the wizard's "Read" alone doesn't
    show the password, operators commonly fix it with Full Control on the
    OU or Domain Admins membership, which grants far more (including
    deleting recovery objects). The screenshots don't show the result after
    delegation.
  - Step 3 says "users or groups": recommend a dedicated group only.
  - No advice to audit reads (directory-service access auditing on
    `msFVE-RecoveryInformation`, event 4662), although whoever holds this
    right can unlock every disk in the OU. Microsoft's recovery overview
    says "it's important for your organization to establish procedures to
    control access to recovery passwords" (Verified, Learn, *BitLocker
    recovery overview*).
- **Fix direction:** Linny (or Dinny, routine delegation) tests the exact
  delegation on the lab DC and confirms the minimal rights; Commela words the
  GUIDE update (group-only, minimal right, auditing note).

### L3 (Low): no `SECURITY.md`

- Public repo with no vulnerability-reporting route. Secret scanning and
  push protection are on (**Verified**, `gh api`); Dependabot security
  updates off (nothing to scan). Fix: the house `SECURITY.md` (Commela,
  Lawra for wording).

### Informational

- **I1, temp RSoP file (`:210-227`):** name is a random GUID in
  `C:\Windows\Temp`, where standard users can create files but not list the
  folder, and the file inherits an ACL that only SYSTEM and administrators
  can read (both **From memory**; I couldn't read the ACL unelevated).
  Pre-creation or swapping isn't practical, and the content (GPO names,
  group memberships) isn't secret. No action needed for security; Pshelly
  may still move removal into `Finally` so a failed parse doesn't leave the
  file.
- **I2, `-ExecutionPolicy Bypass` (`:29`, `README.md:36`, `:521-522`):**
  execution policy is not a security boundary (Microsoft, about_Execution_Policies,
  From memory), and a policy set by Group Policy overrides the command-line
  value. No risk added; organisations that enforce `AllSigned` need the
  Gallery copy signed, which the house publishing process covers.
- **I3, documented example uses `-SkipSecureBootCheck` (`:29`,
  `README.md:36`):** copy-paste deployments turn the gate off. Once M1 is
  fixed, consider an example without it (Commela).
- **I4, relaunch quoting (`:527`, `:533`):** a `"` in `-GPOName` or the path
  breaks the argument list. Values come from the deploying admin, so no
  trust boundary is crossed; correctness for Pshelly.
- **I5, restart (`:309-318`):** 30-second silent sleep then `-Force` loses
  users' unsaved work; availability and etiquette, Dinny/Pshelly (plan
  "Consider").

## What I read, ran and couldn't check

- **Read in full:** the script, README.md, GUIDE.md (and screenshots 02 and
  05), KNOWLEDGE.md, the onboarding plan; Microsoft's `BitLocker.psm1`
  (relevant functions).
- **Ran:** a scratch test of warnings from class methods (deleted);
  `Invoke-ScriptAnalyzer` 1.25.0 on PowerShell 7.6.11: 5 Information
  (trailing whitespace), 1 Warning (`PSAvoidUsingWMICmdlet` `:285`), no
  security rules; `git log -p --all` grep for passwords, keys and 48-digit
  recovery-password patterns: none; `gh api` security settings.
- **Sources:** Microsoft Learn *Confirm-SecureBootUEFI*; *GetProtectionStatus
  method of the Win32_EncryptableVolume class*; *BitLocker recovery
  overview*.
- **Not done:** no live run (never on the workstation; lab VM only, when the
  human asks); the HKCU `windir` proof; the delegation test on the lab DC;
  checking what each deployment tool does with stdout. gitleaks,
  osv-scanner and Semgrep aren't installed; there's no dependency manifest
  to scan. No CVE applies; none cited.

## Decisions for the human

1. **H2:** should the script ever decrypt an already-encrypted machine? I
   recommend never (change protectors in place; resume suspended volumes),
   and treating TPM+PIN as acceptable. That changes behaviour for operators.
2. **M2:** the default for `ConfirmImpact` versus existing unattended
   command lines.
3. **H1 follow-up:** whether to advise rotating recovery passwords on
   machines already processed.

## For Linny

H2 policy (resume vs. decrypt, TPM+PIN), deployment-tool timeouts, and the
L2 delegation test on the lab DC.

## For Lawra

H1: wording for release notes telling operators recovery passwords may be in
their deployment logs; whether that's a disclosure duty for anyone who
relied on v1.1.0 (my view: an advisory in the release notes is enough, but
it's her call). `SECURITY.md` wording (L3).

## For Commela

GUIDE.md delegation section (L2), the README example without
`-SkipSecureBootCheck` (I3), and the README claim about recording recovery
passwords once M4 is fixed.
