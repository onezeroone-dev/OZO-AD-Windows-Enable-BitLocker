# OZO AD Windows Enable BitLocker

|Date|Version|Comment|
|----|-------|-------|
|2026-Dec-12|1.2.0|Never decrypts: missing protectors are added to encrypted volumes in place, and any TPM-type protector (including TPM and PIN) is kept. Volumes with suspended protection are left alone with a warning; device-encryption volumes waiting for activation are activated; paused encryption is resumed; decrypting, locked and unknown volumes are reported as failures. Recovery passwords are backed up to Active Directory on every run and no longer appear in the script's output. The Secure Boot check now fails when Secure Boot is off. `-Restart` restarts only when the BitLocker hardware test needs it. `-WhatIf` is honoured. Exit codes: 0 success, 1 failure, 3010 restart needed; the 32-bit relaunch passes the 64-bit run's exit code on and keeps `-GPOName` values intact. A GPO filtered out by its WMI filter, or not valid, no longer counts as applied. Advisory: see SECURITY note (Lawra).|
|2025-Jul-27|1.1.0|Improved handling of secondary fixed disks.|
|2025-Jul-02|1.0.0|Initial release.|
