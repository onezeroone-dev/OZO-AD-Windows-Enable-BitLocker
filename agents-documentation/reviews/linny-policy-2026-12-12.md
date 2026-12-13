# Linny: operational policy review, 2026-12-12

Scope: the policy questions from the onboarding plan (section 1 and
"Teammates"), asked by the consultant. Read-only: nothing was run against
BitLocker, the lab or any real machine. Script read at version 1.1.0 on
`development`.

Labels: **Verified** (read in the code, or stated on the cited Microsoft
page) · **Inferred** (reasoned from documented behaviour, not tested) ·
**Hypothesis** (needs a lab test).

## New finding first (must fix, raise with the human)

**A suspended OS volume gets fully decrypted.**
`ozo-ad-windows-enable-bitlocker.ps1:103-112` matches
`Fixed OperatingSystem FullyEncrypted Off` and treats it as "encrypted but
has no protectors". That string is also exactly what a **suspended** volume
looks like: Windows Update, firmware updates and `Suspend-BitLocker` leave
the volume `FullyEncrypted` with `ProtectionStatus Off` and its TPM and
recovery-password protectors still present. If the script runs in that
window (an Intune retry, a GPO startup script, an admin), it decrypts every
data volume and then the OS volume. The data-volume case at `:153-158` has
the same flaw.

- Confidence: **Verified** by reading (the switch string has no protector
  test); Microsoft documents that suspension leaves data encrypted and only
  puts the key in the clear (Suspend-BitLocker page). Not reproduced.
- It is also what a fresh Windows 11 device-encryption install looks like
  before activation (clear key, "equivalent of standard BitLocker suspended
  state"), so a new machine can be decrypted too. **Verified** (Microsoft
  device-encryption text); the script's reaction is **Inferred**.

## 1. Should the script ever decrypt? Fixing protectors in place

**Recommendation: no, not by default.** Every protector change this script
needs can be made on an encrypted, protected volume. Decryption is only
needed to change the **encryption method or cipher strength** (for example
XTS-AES 128 to 256), and that is a fleet decision, not something a
compliance script should do on its own while a user works. If the human
wants that ability, put it behind an opt-in switch (for example
`-AllowDecrypt`), with a time budget and a non-zero exit. Changing today's
default is a behaviour change, so per the backwards-compatibility rule the
human decides; my view is that the current default is the bigger risk
(hours of an unprotected disk, data volumes left decrypted until a later
run).

- Confidence: **Verified** that protectors can be added and removed
  independently of encryption (Add-BitLockerKeyProtector: "you can run this
  cmdlet more than once on a volume"; it explicitly describes add-new-then-
  remove-old). **Verified** that changing the method needs decryption
  (device-encryption page).

### Safe order, OS volume (any state FullyEncrypted, ProtectionStatus On)

Rule: **never leave the volume without a working unlock path plus a
recovery password that AD already holds.** Add first, back up, verify,
remove last.

1. `Get-BitLockerVolume -MountPoint C:`; record the protector IDs and types.
2. If no `RecoveryPassword` protector:
   `Add-BitLockerKeyProtector -MountPoint C: -RecoveryPasswordProtector -ErrorAction Stop`.
3. Re-read; for **each** `RecoveryPassword` ID:
   `Backup-BitLockerKeyProtector -MountPoint C: -KeyProtectorId <id> -ErrorAction Stop`.
   Any failure: stop here, change nothing else, exit 1. Optionally confirm
   with BitLocker-API event 845 (**Inferred**: event ID from memory, check
   on the lab client).
4. Add the TPM-only protector:
   `Add-BitLockerKeyProtector -MountPoint C: -TpmProtector -ErrorAction Stop`.
5. Re-read. Only if a `Tpm` protector is now present **and** step 3
   succeeded, remove the old ones (`TpmPin`, `TpmPinStartupKey`,
   `TpmStartupKey`, `ExternalKey` startup keys, `Password`) one by one with
   `Remove-BitLockerKeyProtector -ErrorAction Stop`, checking each.
6. Re-read and confirm: `Tpm` + backed-up `RecoveryPassword`,
   `ProtectionStatus On`. No restart, no decryption, no unprotected window.

**TpmPin to Tpm specifically:** at most one TPM-type protector exists at a
time (Win32_EncryptableVolume `ProtectKeyWithTPM`: "At most one key
protector of type TPM can exist"). Whether adding `-TpmProtector` to a
`TpmPin` volume **replaces** the TpmPin protector or **fails** with
`FVE_E_PROTECTOR_EXISTS` is **Hypothesis**: I believe manage-bde and the
cmdlet replace the existing TPM-based protector, but I haven't seen it
documented. Write step 4-5 to handle both: if step 4 fails with "protector
exists", remove the `TpmPin` protector and immediately add `Tpm` (the
volume is still protected by the backed-up recovery password between the
two calls, so the worst case is a recovery-password prompt at boot, not
data loss). Test both paths on the lab client first.

**If the GPO requires a PIN** ("Require additional authentication at
startup" with *Configure TPM startup: Don't allow TPM* or *Require startup
PIN with TPM*): TPM-only is not allowed, and adding it should fail with a
policy error (**Inferred**). Then TpmPin **is** the compliant state and the
script must not "fix" it. Recommendation: derive the target from the
effective policy, not a hard-coded "Tpm": read it from the RSoP XML the
script already generates, or from `HKLM\SOFTWARE\Policies\Microsoft\FVE`
(value names `UseAdvancedStartup`, `UseTPM`, `UseTPMPIN`; my understanding
is 0 = don't allow, 1 = require, 2 = allow, **Inferred**, confirm on the
lab DC's GPO). If the policy requires a PIN and the volume has TpmPin plus
a backed-up recovery password, log "compliant" and exit 0. The script has
no way to set a PIN unattended, and shouldn't try.

### Data volumes

Same pattern, no TPM: add `RecoveryPassword` if missing; back up every one;
`Enable-BitLockerAutoUnlock` (needs the OS volume encrypted); then remove
any `Password` or other unwanted protectors. **Verified** (cmdlet docs) /
**Inferred** (order).

### Suspended volume with the right protectors

Handled under question 2.

### Device encryption "waiting for activation" (clear key, no protectors)

Add `RecoveryPassword`, back it up, add `Tpm`, then `Resume-BitLocker`, and
confirm `ProtectionStatus On`. **Inferred** from the device-encryption
page (Windows does the same: recovery password, AD backup, TPM protector,
clear key removed). Test on the lab client: a fresh Windows 11 24H2 VM with
a vTPM may be in exactly this state already.

## 2. In-progress, paused and suspended volumes

**Recommendation: never start a destructive action on a volume that is
changing state. Classify and exit with a code the tool understands.**

| State | What to do | Exit |
|---|---|---|
| `EncryptionInProgress` | Fix protectors in place if needed (adding/removing protectors works during encryption, **Inferred**); otherwise leave it. Don't wait. | 0 (log "encrypting, n%") |
| `EncryptionPaused` | `Enable-BitLocker` resumes paused encryption (**Verified**, Enable-BitLocker page); or `Resume-BitLocker`. Log it. | 0 |
| `DecryptionInProgress` / `DecryptionPaused` | Someone or something chose to decrypt. Don't fight it and don't re-encrypt mid-flight. Log a warning. | 1 (so the tool retries later) |
| `FullyEncrypted`, `Off`, protectors present (suspended) | If a reboot is pending or the suspend count is above 0: leave it alone; Windows resumes protection after the restart. If suspended indefinitely (count 0): fix protectors in place, then `Resume-BitLocker`. | 3010 if a reboot is pending, else 0 |
| `FullyEncrypted`, `Off`, no protectors (clear key) | Device-encryption activation, see above. | 0 |
| Any state with `LockStatus Locked` | Skip. | 1 |

- Suspend count: `Suspend-BitLocker -RebootCount` is 0-15, default 1, 0 =
  until `Resume-BitLocker` (**Verified**). Read the remaining count with the
  `Win32_EncryptableVolume` `GetSuspendCount` method (**Inferred**: method
  name from memory; check on the lab client).
- Never call `Resume-BitLocker` while an update is waiting for its restart:
  that re-seals the key to the current boot measurements, and a firmware or
  boot-manager change at the restart then triggers recovery. **Inferred**.
- Also: `Enable-BitLocker` "takes no action" on an encrypted or
  encrypting volume (**Verified**), so the script mustn't treat its silence
  as success.

## 3. Deployment-tool timeouts and the wait loop

| Tool | Limit | Confidence |
|---|---|---|
| Intune platform script | 30 minutes; on failure retried at the next 3 check-ins, then never again unless the script changes. Runs 32-bit by default. | **Verified** (Intune PowerShell scripts page) |
| Intune Win32 app (script installer or command line) | "Installation time required", default 60 minutes; return codes map 0 success, 3010 soft reboot, 1641 hard reboot, 1618 retry. | **Verified** for the existence of restart behaviour and grace periods (Win32 page); the 60-minute default and code list are **Inferred** (training module and community sources) |
| ConfigMgr Run Scripts | Times out in one hour; Microsoft says avoid scripting a reboot there. | **Verified** (Create and run scripts page) |
| ConfigMgr application/program | Maximum allowed run time, default 120 minutes. | **Inferred** (third-party and Q&A sources only) |
| GPO startup scripts | All startup/logon scripts together get 600 seconds unless "Specify maximum wait time for Group Policy scripts" changes it. | **Verified** (ADMX_Scripts policy CSP page, quoted in search result) |
| Tanium | Not checked. | - |

**Recommendation:** remove the unbounded wait entirely. A full decrypt of a
large volume takes hours, far beyond every limit above. When the tool
kills the script mid-wait, the volume keeps decrypting (BitLocker runs in
the background, **Inferred**), the re-encrypt step never runs, and the
event log says only "waiting". If any wait survives (for example the opt-in
decrypt), give it a hard budget well under the shortest limit (say 20
minutes for Intune scripts), then exit 1 and let the next run continue from
whatever state it finds. The script should be a **state machine across
runs**, not a long-running job: each run looks, does one safe step, reports,
exits.

## 4. "Do not enable BitLocker until recovery information is stored in AD DS"

**Recommendation: keep calling `Backup-BitLockerKeyProtector`. It's not
redundant, and it's harmless.**

- The policy gates **enabling**: it "prevents users from enabling BitLocker
  unless the device is connected to the domain and the backup ... succeeds"
  and auto-generates a recovery password. **Verified** (Configure BitLocker,
  "Choose how BitLocker-protected operating system drives can be
  recovered").
- It does nothing for a volume that's **already** encrypted when the
  script adds a new recovery password (the in-place repair above), or for
  machines encrypted before the GPO arrived. Whether Windows also backs up
  a recovery password added later is **Hypothesis**; don't rely on it.
- The explicit call is the only signal the script gets: a failure tells it
  to stop before removing the old protectors.
- Harm: none found. A repeat backup of the same protector may add another
  `msFVE-RecoveryInformation` object to the computer object (**Hypothesis**);
  that's clutter, not a fault. Don't back up on every run; back up when a
  recovery password is added, or when the script can't otherwise be sure.
- The script's GPO check (`EvaluateGPOSettings`) only proves the named GPO
  applies; it doesn't prove the AD-backup options inside it are on. Consider
  also checking the effective FVE policy values (`OSRequireActiveDirectoryBackup`,
  `OSActiveDirectoryBackup` and the FDV equivalents; names **Inferred**).

## 5. Restart etiquette

**Recommendation: by default, don't restart. Exit 3010 and let the tool
schedule it. Keep `-Restart` for interactive or explicitly approved runs,
and make it polite.**

- The restart is only needed for the TPM hardware test before encryption
  starts. `Enable-BitLocker -SkipHardwareTest` starts encrypting at once
  with no restart (**Verified**, Enable-BitLocker page). Trade-off: if the
  TPM can't unseal at next boot the user sees a recovery prompt instead of
  BitLocker backing out; with the password safely in AD that's recoverable.
  Worth offering as an opt-in (**Inferred** trade-off).
- In-place protector repair (question 1) needs no restart at all.
- Exit codes: 0 done, 1 failed, 3010 done but restart needed (the OZO
  convention, and Intune's default "soft reboot" mapping). The 32-bit
  re-launch must pass the child's code through (already a known defect).
- When `-Restart` is used, replace `Start-Sleep 30; Restart-Computer -Force`
  (`:313-317`) with something users can see and an admin can cancel:
  `shutdown.exe /r /t 600 /d p:2:4 /c "BitLocker setup needs a restart to finish. Save your work."`
  (`/t` > 0 implies `/f`; `/c` up to 512 characters; `shutdown /a` cancels;
  `p:2:4` = Operating System: Reconfiguration (Planned)). **Verified**
  (shutdown command reference). Check its exit code; exit 0 or 3010 after
  scheduling, so the tool sees success.
- Don't restart from ConfigMgr Run Scripts (Microsoft warns of reboot
  loops), and from a GPO startup script the restart isn't needed: the next
  boot will come. **Verified** / **Inferred**.
- A 30-second silent forced restart under SYSTEM can lose a user's unsaved
  work. **Inferred**, but that's what `-Force` means.

## 6. Lab client: virtual TPM and Secure Boot

**Likely already there; check before planning around it.**

- `OZO-Lab-Create-VMs/ozo-lab-create-vms.ps1:616` defines
  `OZO AD Lab Windows Client` as Generation 2 with
  `SecureBootTemplate = "MicrosoftWindows"` and `VirtualTPM = $true`
  (`:778` `Set-VMFirmware -EnableSecureBoot On`, `:784`
  `Set-VMKeyProtector -NewLocalKeyProtector`, `:786` `Enable-VMTPM`).
  **Verified** by reading. Whether the **current** client (rebuilt
  2026-12-07) was made with this version is **Inferred**; Windows 11 Setup
  normally needs TPM 2.0 and Secure Boot anyway.
- Read-only check on `ZA-XPS-8940` (elevated): `Get-VMSecurity -VMName "OZO AD Lab Windows Client"`
  (`TpmEnabled`), `Get-VMFirmware -VMName "OZO AD Lab Windows Client"` (`SecureBoot`,
  `SecureBootTemplate`); inside the guest `Get-Tpm`, `Confirm-SecureBootUEFI`,
  `Get-BitLockerVolume`.
- If missing: VM off, then `Set-VMFirmware -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows`,
  `Set-VMKeyProtector -NewLocalKeyProtector`, `Enable-VMTPM`. Needs the
  human's go-ahead (lab rule: ask if unsure). **Verified** (cmdlets as
  used by the lab script).
- Also needed for a real test:
  - **A data disk:** the client has `DataDiskCount = 0` (`:616`). Add a small
    VHDX on SCSI for the data-volume and auto-unlock paths.
  - **A BitLocker test GPO** on the lab DC with the AD-backup options, and
    a variant requiring a PIN for the question-1 policy case.
  - **First, read-only `Get-BitLockerVolume` on the client:** device
    encryption may already have encrypted it (useful as the clear-key or
    already-protected test case).
  - **The vTPM's local key protector is tied to this host's guardian**, so
    the VM won't start elsewhere. No checkpoints (lab rule), so a bad run
    means a rebuild from ISO.
  - **Save the recovery password before each destructive test**, so a run
    that strands the VM at a recovery prompt costs minutes, not a rebuild.

## Sources

- Suspend-BitLocker: https://learn.microsoft.com/en-us/powershell/module/bitlocker/suspend-bitlocker
- Resume-BitLocker: https://learn.microsoft.com/en-us/powershell/module/bitlocker/resume-bitlocker
- Enable-BitLocker: https://learn.microsoft.com/en-us/powershell/module/bitlocker/enable-bitlocker
- Add-BitLockerKeyProtector: https://learn.microsoft.com/en-us/powershell/module/bitlocker/add-bitlockerkeyprotector
- ProtectKeyWithTPM (one TPM protector): https://learn.microsoft.com/en-us/windows/win32/secprov/protectkeywithtpm-win32-encryptablevolume
- BitLocker overview and device encryption: https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/
- Configure BitLocker (startup authentication, AD DS recovery options): https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/configure?tabs=os
- Intune platform scripts (30-minute timeout, retries, 32-bit default): https://learn.microsoft.com/en-us/intune/device-management/tools/run-powershell-scripts-windows
- Intune Win32 apps (restart behaviour, grace period): https://learn.microsoft.com/en-us/intune/app-management/deployment/win32
- Intune Win32 return codes (training module): https://learn.microsoft.com/en-us/training/modules/deploy-manage-applications-intune/06-deploy-win32-apps
- ConfigMgr Run Scripts (one-hour timeout, avoid reboots): https://learn.microsoft.com/en-us/intune/configmgr/apps/deploy-use/create-deploy-scripts
- ConfigMgr 120-minute default (secondary): https://www.prajwaldesai.com/how-to-modify-sccm-application-run-time/
- GPO script wait (600 s): https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-scripts
- shutdown command: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/shutdown

## Not checked

- Tanium's script timeout.
- The FVE policy registry value names and meanings, `GetSuspendCount`, and
  BitLocker-API event 845: from memory, confirm on the lab client.
- Whether `-TpmProtector` replaces or refuses an existing `TpmPin`.
- Nothing was run on the lab or anywhere else.
