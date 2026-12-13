# Security policy

## Supported versions
Only the latest release of OZO AD Windows Enable BitLocker on the PowerShell Gallery gets security fixes. A fix comes as a new release there, listed in the [change log](CHANGELOG.md) and, for a security fix, with an advisory in the README; to get it, run `Update-Script -Name ozo-ad-windows-enable-bitlocker` in an Administrator Windows PowerShell session, or deploy the new release with your endpoint management tool. Versions before 1.2.0 could let recovery passwords reach logs; see the [security advisory](README.md#security-advisory-versions-100-and-110).

## Reporting a vulnerability
Please report security problems privately, not in a public issue:

- **Preferred:** use GitHub's private vulnerability reporting: on this repository's **Security** tab, select **Report a vulnerability**.
- **Or by email:** alievertz@onezeroone.dev.

Say which release you used, what you found and how to reproduce it. Never send a recovery password, not even an old one. Remove computer names, user names, domain names, GPO names, key protector IDs and anything else that identifies people, computers or your organisation from the logs and screenshots you send. This is a one-person project maintained in spare time: reports are read and answered as soon as possible, but there's no guaranteed response time, and fixes come with no warranty (see [License](README.md#license)).

Problems in Windows itself, including BitLocker, its PowerShell modules and the `Win32_EncryptableVolume` WMI class, belong to Microsoft; report them through the Microsoft Security Response Center. Problems in the One Zero One event log provider belong to its own project. A way to make this script use a copy of a module that it shouldn't trust is worth reporting here.

## Risks accepted by design
Reports about these alone aren't treated as vulnerabilities. The README says more about each.

- **The script needs to run as an administrator or SYSTEM** and changes BitLocker on every fixed volume.
- **Whoever can read the recovery information in Active Directory can unlock the disks,** given the disk itself. The script backs every recovery password up there on every run; who can read them is decided by the domain's delegation (see the [Guide](GUIDE.md#delegating-access-to-bitlocker-recovery-information-in-active-directory)).
- **A volume whose BitLocker protection is suspended is left alone,** with a warning: its data stays readable without a protector until Windows resumes protection at the restart the suspension is waiting for. The script never resumes protection itself.
- **`Restart` restarts the computer 30 seconds after a warning, without asking,** when the BitLocker hardware test needs a restart. Unsaved work on the computer is lost.
- **`SkipSecureBootCheck` lets the script enable BitLocker with Secure Boot off.** It's the operator's choice; without it, Secure Boot must be on.
- **Any administrator can change the script's hardware-test record** under `HKLM:\SOFTWARE\OneZeroOne\OZO-AD-Windows-Enable-BitLocker`. Removing it makes the next run start the hardware test again. Adding it while the operating system volume is unencrypted and has no key protectors makes the script report a failed test and change nothing, until it runs with `RetryHardwareTest`; on an encrypted volume the script ignores the record and removes it.
- **In 32-bit Windows PowerShell on 64-bit Windows, the script runs itself again with `-ExecutionPolicy Bypass`,** for that one process only.

A way around one of the script's safeguards is still worth reporting: for example, a recovery password reaching the script's output, a transcript, its own events or PowerShell's module or script block logging; a volume decrypted or left without protection by the script; a module loaded from outside `System32`; or a change made with `-WhatIf`.
