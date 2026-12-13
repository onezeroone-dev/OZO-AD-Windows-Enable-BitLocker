# OZ AD Windows Enable BitLocker Deployment, Installation, and Usage
Enables BitLocker on all local fixed volumes after verifying that the endpoint meets the BitLocker prerequisites and has successfully recorded a recovery password in Active Directory. This script is executed on the endpoint either manually or with an endpoint management tool like Intune or Tanium.

For guidance on understanding, configuring, and managing BitLocker in an Active Directory environment, please see [GUIDE.md](GUIDE.md).

## Prerequisites
This script requires the _BitLocker_ and _TrustedPlatformModule_ PowerShell modules which should be present on all recent Windows Education, Enterprise, and Pro editions.

## Deployment
To use this script with an Endpoint Management (software deployment) tool, download the [latest release](https://github.com/onezeroone-dev/OZO-AD-Windows-Enable-BitLocker/releases) and deploy according to the requirements of your chosen endpoint management tool. Alternatively, you could issue a command to your endpoints to install the script (as detailed in Installation, below) and then reference the script installation location in your endpoint management tool deployment command.

## Installation
This script is published to [PowerShell Gallery](https://learn.microsoft.com/en-us/powershell/scripting/gallery/overview?view=powershell-5.1). Ensure your system is configured for this repository then execute the following in an _Administrator_ PowerShell:

```powershell
Install-Script ozo-ad-windows-enable-bitlocker
```

## Usage
```
ozo-ad-windows-enable-bitlocker
     -GPOName <String>
    [-Restart]
    [-SkipSecureBootCheck]
    [-WhatIf]
    [-Confirm]
```

| Parameter | Description |
| ------ | ------ |
|`GPOName`|The name of the group policy containing the BitLocker settings. The script will proceed only if this GPO is applied.|
|`Restart`|Restarts the computer, 30 seconds after a warning, when the operating system volume needs a restart for the BitLocker hardware test before it starts encrypting. When no restart is needed, the computer isn't restarted.|
|`SkipSecureBootCheck`|By default, the script will proceed only if Secure Boot is enabled, however, Secure Boot is not a strict requirement for enabling BitLocker. Specifying this parameter will allow the script to continue even if Secure Boot is `off`.|
|`WhatIf`|Shows what the script would change, without changing anything. The script still reads the Group Policy results, Secure Boot, the TPM and the volumes.|
|`Confirm`|Prompts for confirmation before each change. Without it, the script never prompts.|

## Examples
### Example 1 - Endpoint Management Tool Deployment Command
```cmd
powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File ozo-ad-windows-enable-bitlocker.ps1 -GPOName "OZO BitLocker Settings Policy" -SkipSecureBootCheck
```
### Example 2 - Manual Execution in an _Administrator_ PowerShell
```powershell
ozo-ad-windows-enable-bitlocker -GPOName "All Workstations Settings" -Restart
```

## What the script changes
- **Operating system volume:** a TPM protector and a recovery password. Any TPM-type protector counts, so a volume protected with TPM and PIN keeps its PIN. Starting encryption needs one restart, for the BitLocker hardware test.
- **Data volumes:** a recovery password and automatic unlocking, once the operating system volume is fully encrypted.
- **Every run:** every recovery password is backed up to Active Directory; if a backup fails, the script stops changing that volume and exits with 1.

### Changes in version 1.2.0
- **No decryption.** Version 1.1.0 decrypted every volume when the operating system volume had protectors other than TPM and a recovery password, or when BitLocker protection was suspended. Version 1.2.0 never decrypts: it adds missing protectors to the encrypted volume in place, backing up the recovery password first.
- **TPM and PIN kept.** A TPM and PIN (or TPM and startup key) protector is accepted as it is; version 1.1.0 replaced it with TPM only, by decrypting.
- **Suspended volumes left alone.** A volume whose BitLocker protection is suspended (for example by Windows Update, waiting for a restart) gets a warning and no change; the run still exits with 0. Windows resumes protection after the restart.
- **Device encryption activated.** A volume encrypted with a clear key and no protectors (Windows device encryption waiting for activation) gets its protectors and protection is turned on. Paused encryption is resumed. A volume that is decrypting, locked or in an unknown state is reported, left alone, and the run exits with 1.
- **`-Restart` only when needed.** The computer restarts only when the hardware test needs it; a computer that is already compliant isn't restarted.
- **Secure Boot.** The check now fails when Secure Boot is off; version 1.1.0 passed it.
- **Recovery passwords no longer appear in the script's output**, which deployment tools often keep in their logs.

## Exit codes
| Code | Meaning |
| ------ | ------ |
|`0`|Success: every volume is compliant, encrypting, or suspended (with a warning). Also with `-WhatIf`, and when `-Restart` started a needed restart.|
|`1`|Failure: the GPO isn't applied, Secure Boot is off, the TPM isn't ready, a protector change or recovery password backup failed, or a volume is decrypting, locked or in an unknown state. The event log says which.|
|`3010`|A restart is needed for the BitLocker hardware test, and `-Restart` wasn't given. Encryption starts after the restart.|

Started from 32-bit PowerShell (Intune runs platform scripts as 32-bit by default), the script runs itself again in 64-bit PowerShell and exits with that run's exit code. Version 1.1.0 always exited with 0.

**Intune platform scripts** treat any exit code other than 0, including 3010, as a failure and retry the script. A "failed" platform script can therefore mean "restart pending"; check the event log. Win32 apps map 3010 to a soft reboot.

## Logging
Messages are written to the Windows Event Viewer _One Zero One_ provider. When this provider is not available, messages are written to the _Microsoft-Windows-PowerShell_ provider with Event ID 4100.

## Testing
The unit tests run in Windows PowerShell 5.1 with Pester 5.5 or later, in a session that isn't elevated. Every BitLocker, TPM, Secure Boot, Group Policy, event log and restart command is faked, so they never change a volume or restart the computer:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Tests\Invoke-UnitTests.ps1
```

## Acknowledgements
Special thanks to my employer, [Sonic Healthcare USA](https://sonichealthcareusa.com), who supports the growth of my PowerShell skillset and enables me to contribute portions of my work product to the PowerShell community.
