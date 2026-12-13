# OZO AD Windows Enable BitLocker Deployment, Installation, and Usage
## Description
OZO AD Windows Enable BitLocker is a Windows PowerShell script for the people who manage BitLocker on domain-joined Windows computers. It enables BitLocker on all local fixed volumes after checking that the computer meets the BitLocker prerequisites, and backs every recovery password up to Active Directory. It runs on the computer itself, either by hand or through an endpoint management tool such as Intune or Tanium.

Before it changes anything, the script checks that:

* The named Group Policy object (GPO) with the BitLocker settings is applied to the computer
* UEFI Secure Boot is on (unless you use `SkipSecureBootCheck`)
* The Trusted Platform Module (TPM) is ready

For guidance on understanding, configuring and managing BitLocker in an Active Directory environment, including who should be able to read recovery passwords, see the [OZO AD Windows Enable BitLocker Guide](GUIDE.md).

## Prerequisites
This script requires Windows PowerShell 5.1 and an _Administrator_ session (or SYSTEM, as endpoint management tools run it). It uses only modules that come with Windows: _BitLocker_, _TrustedPlatformModule_, _SecureBoot_, _Storage_ and _CimCmdlets_, present on recent Windows Education, Enterprise and Pro editions. It imports each one from `System32`, never from another folder.

The script uses no BitLocker module commands. It reads and changes volumes through the `Win32_EncryptableVolume` WMI class, and imports the BitLocker module only to check that BitLocker is installed. As a result, no recovery password passes through PowerShell, so PowerShell's module logging and transcription can't record one.

## Deployment
To use this script with an endpoint management (software deployment) tool, download the [latest release](https://github.com/onezeroone-dev/OZO-AD-Windows-Enable-BitLocker/releases) and deploy it according to the requirements of your tool. Alternatively, install the script on your endpoints (see [Installation](#installation)) and use its installed location in your tool's deployment command.

## Installation
This script is published to the [PowerShell Gallery](https://learn.microsoft.com/en-us/powershell/scripting/gallery/overview?view=powershell-5.1). Ensure your system is configured for the PowerShell Gallery, then run the following in an _Administrator_ PowerShell:

```powershell
Install-Script ozo-ad-windows-enable-bitlocker
```

## Usage
```text
ozo-ad-windows-enable-bitlocker
     -GPOName <String>
    [-Restart]
    [-SkipSecureBootCheck]
    [-RetryHardwareTest]
    [-WhatIf]
    [-Confirm]
```

### Example 1: Run the script from an endpoint management tool
```cmd
powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File ozo-ad-windows-enable-bitlocker.ps1 -GPOName "OZO BitLocker Settings Policy"
```

If the _OZO BitLocker Settings Policy_ GPO is applied, the script enables BitLocker, and exits with 3010 when the BitLocker hardware test needs a restart.

### Example 2: Run the script by hand and restart when needed
```powershell
ozo-ad-windows-enable-bitlocker -GPOName "All Workstations Settings" -Restart
```

Run in an _Administrator_ PowerShell. The script restarts the computer, 30 seconds after a warning, only if the BitLocker hardware test needs a restart.

### Example 3: See what the script would change
```powershell
ozo-ad-windows-enable-bitlocker -GPOName "All Workstations Settings" -WhatIf
```

The script reads the computer's state and lists the changes it would make, without changing anything.

### Example 4: Try the hardware test again after it failed
```powershell
ozo-ad-windows-enable-bitlocker -GPOName "All Workstations Settings" -RetryHardwareTest
```

Use this once you have fixed the cause of the failure, which is usually the TPM or the firmware settings, such as the boot order.

## Parameters
|Parameter|Description|
|---------|-----------|
|`GPOName`|Specifies the name of the GPO that holds the BitLocker settings. The script proceeds only if this GPO is applied to the computer: listed in its Resultant Set of Policy, not denied by permissions, not filtered out by a WMI filter, and valid. Required.|
|`Restart`|Restarts the computer, 30 seconds after a warning, when the operating system volume needs a restart for the BitLocker hardware test before it starts encrypting. When no restart is needed, the script doesn't restart the computer.|
|`SkipSecureBootCheck`|Lets the script continue even if UEFI Secure Boot is off. By default, the script proceeds only if Secure Boot is on. Secure Boot isn't strictly required for BitLocker, so this parameter turns that check off for computers that can't use it.|
|`RetryHardwareTest`|Starts encrypting the operating system volume again after an earlier BitLocker hardware test failed. The script's record of the earlier test is replaced only once the test starts again; when nothing starts (Windows still reports the failed test, you decline a step at a `Confirm` prompt, you use `WhatIf`, or a step fails), the record stays, so a later run without `RetryHardwareTest` still reports the failure.|
|`WhatIf`|Shows what the script would change, without changing anything. The script still reads the Group Policy results, Secure Boot, the TPM and the volumes, and logs its messages.|
|`Confirm`|Prompts you for confirmation before each change to a volume, each recovery password backup and the restart. When you decline a step, the later steps for that volume don't run. Without `Confirm`, the script never prompts.|

## What the script changes
- **Operating system volume:** a TPM protector and a recovery password. Any TPM-type protector counts, so a volume protected with TPM and PIN keeps its PIN. Starting encryption needs one restart, for the BitLocker hardware test.
- **Data volumes:** a recovery password and automatic unlocking, once the operating system volume is fully encrypted.
- **Every run:** every recovery password is backed up to Active Directory; if a backup fails, the script stops changing that volume and exits with 1. When Group Policy doesn't allow the backup, the event log names the BitLocker GPO as the likely cause.
- **The BitLocker hardware test:** if it fails, the script reports the failure, exits with 1, changes nothing and doesn't restart the computer for it. Windows removes the volume's key protectors when the test fails and forgets the failure at the next restart, so the script keeps a record of the test it started (see [What the script records](#what-the-script-records)). Once you have fixed the cause, run the script with `RetryHardwareTest`.

### Changes in version 1.2.0
- **No decryption.** Version 1.1.0 decrypted every volume when the operating system volume had protectors other than TPM and a recovery password, or when BitLocker protection was suspended. Version 1.2.0 never decrypts: it adds missing protectors to the encrypted volume in place, backing up the recovery password first.
- **TPM and PIN kept.** A TPM and PIN (or TPM and startup key) protector is accepted as it is; version 1.1.0 replaced it with TPM only, by decrypting.
- **Suspended volumes left alone.** A volume whose BitLocker protection is suspended (for example by Windows Update, waiting for a restart) gets a warning and no change; the run still exits with 0. Windows resumes protection after the restart.
- **Device encryption activated.** A volume encrypted with a clear key and missing its protectors (Windows device encryption waiting for activation, or an activation that stopped part way, for example because the recovery password backup failed) gets its protectors, and protection is turned on. For the operating system volume, missing means no TPM-type protector; for a data volume, no recovery password. Paused encryption is resumed. A volume that is decrypting, locked or in an unknown state is reported, left alone, and the run exits with 1.
- **Failed hardware test reported.** A failed BitLocker hardware test is reported as a failure (exit code 1) and no longer leads to a restart with `Restart`. The new `RetryHardwareTest` parameter starts the test again once the cause is fixed.
- **`Restart` only when needed.** The computer restarts only when the hardware test needs it; a computer that is already compliant isn't restarted.
- **Secure Boot.** The check now fails when Secure Boot is off; version 1.1.0 passed it.
- **Recovery passwords no longer appear in the script's output**, which deployment tools often keep in their logs, or in PowerShell's module logging. If you ran an earlier version, see the [security advisory](#security-advisory-versions-100-and-110).

**Known limitation:** a data volume that is encrypted with protection off and already has a recovery password looks exactly like a suspended volume to Windows, so the script leaves it alone with the suspended-volume warning, even when an activation stopped part way.

## Security advisory: versions 1.0.0 and 1.1.0
Versions 1.0.0 and 1.1.0 of this script used the commands of Windows' BitLocker PowerShell module, which handle recovery passwords as plain text. As a result, recovery passwords could be recorded in these places:

- **The script's output.** When those versions added a recovery password or turned BitLocker on, the BitLocker module printed the recovery password as a warning. Endpoint management tools often keep script output in log files on the computer and in their console, and PowerShell transcription, where it's turned on, keeps it in transcripts.
- **The PowerShell event logs.** Where PowerShell module logging is turned on for all modules (for example by the Group Policy setting _Turn on Module Logging_), every run of those versions could record the recovery passwords of every volume in the _Windows PowerShell_ event log and in _Microsoft-Windows-PowerShell/Operational_, whether or not the run changed anything. Event log forwarding can copy them to a central log server or a security information and event management (SIEM) system. Any other use of the BitLocker module's commands on the same computers can do the same.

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

   The first command lists the volume's protectors: note the ID of each existing _Numerical Password_ protector (`{OLD-ID}`). The second adds a new one and shows its ID (`{NEW-ID}`). Check that the new recovery password is in Active Directory before you delete the old one. Repeat for each data volume (`D:` and so on), and for each old recovery password the volume has. These commands display recovery passwords on screen: run them by hand, not through a tool or remote session that records output. Version 1.2.0 of this script keeps existing recovery passwords and doesn't rotate them.

Once the old protector is deleted, the old recovery password no longer unlocks the volume, though its copy stays in Active Directory until you remove it.

## Exit codes
|Code|Meaning|
|----|-------|
|`0`|Success: every volume is compliant, encrypting, or suspended (with a warning). Also with `WhatIf`, and when `Restart` started a needed restart.|
|`1`|Failure: the GPO isn't applied, Secure Boot is off, the TPM isn't ready, a protector change or recovery password backup failed, the BitLocker hardware test failed, or a volume is decrypting, locked or in an unknown state. The event log says which.|
|`3010`|A restart is needed for the BitLocker hardware test, and `Restart` wasn't given. Encryption starts after the restart.|

Started from 32-bit PowerShell (Intune runs platform scripts as 32-bit by default), the script runs itself again in 64-bit Windows PowerShell and exits with that run's exit code. Version 1.1.0 always exited with 0.

**Intune platform scripts** treat any exit code other than 0, including 3010, as a failure and retry the script. A "failed" platform script can therefore mean "restart pending"; check the event log. Win32 apps map 3010 to a soft reboot.

## Logging
When the [One Zero One Windows event log provider](https://github.com/onezeroone-dev/OZO-Windows-Event-Log-Provider-Setup/blob/main/README.md) is available, messages are written to the _One Zero One_ event log. Otherwise, messages are written to the _Microsoft-Windows-PowerShell_ provider with event ID 4100.

## What the script records
- **Event log:** volume mount points, key protector IDs, the GPO name and the result of each step. Never a recovery password. Windows also records the computer name with each event.
- **Active Directory:** every recovery password, on the computer object, on every run. Whoever can read it there can unlock the disk; see the [Guide's section on delegating access to recovery information](GUIDE.md#delegating-access-to-bitlocker-recovery-information-in-active-directory).
- **Registry:** while the BitLocker hardware test is pending, the volume and the time (UTC) the script started it, under `HKLM:\SOFTWARE\OneZeroOne\OZO-AD-Windows-Enable-BitLocker`. The script removes them once encryption is under way or complete. If you stop using the script while a test is pending, you can remove that key yourself.
- **Temporary file:** a Group Policy results file with GPO and group names, in the Windows `Temp` folder, deleted as soon as the script has read it. If it can't be deleted, the event log gives its path.

## Testing
The unit tests run in Windows PowerShell 5.1 with Pester 5.5 or later, in a session that isn't elevated. Every BitLocker, TPM, Secure Boot, Group Policy, event log and restart command is faked, so they never change a volume or restart the computer. Run them from the repository root:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Tests\Invoke-UnitTests.ps1
```

## Change log
The changes in each version are listed in the [change log](CHANGELOG.md).

## Security
To report a security problem, and for the risks this script accepts by design, see the [security policy](SECURITY.md).

## License
Copyright (C) 2025-2026 Andy Lievertz.

This script is free software, released under the [GNU General Public License, version 2 only (GPL-2.0-only)](LICENSE). It comes with no warranty, to the extent permitted by law; see sections 11 and 12 of the licence.

## Trademarks
Microsoft, Active Directory, BitLocker, Intune, PowerShell and Windows are trademarks of the Microsoft group of companies. Tanium is a registered trademark of Tanium Inc. Claude and Claude Code are trademarks of Anthropic. This project isn't affiliated with, sponsored by or endorsed by any of these companies; their names are used only to identify the software that the script works with or was built with.

## Acknowledgements
Special thanks to my employer, [Sonic Healthcare USA](https://sonichealthcareusa.com), who supports the growth of my PowerShell skillset and enables me to contribute portions of my work product to the PowerShell community.

This project was developed with Claude (Anthropic) through Claude Code, working as a consultant alongside the agents Pshelly (PowerShell code review, the 1.2.0 rewrite, unit tests and lab testing), PaulBlart (security reviews), Linny (BitLocker policy, deployment timeouts and restart practice), Contesta (test audits and mutation testing), Lawra (licensing review, security policy and the recovery-password advisory) and Commela (comments and documentation). The consultant and the agents are all Claude, run with different instructions. The maintainer, Andy Lievertz, directed and reviewed all of this work and remains responsible for it.
