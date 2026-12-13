# Whole-script tests: run a stubbed sandbox copy of the script in a child powershell.exe against a fake machine, as deployment tools and operators run it.
# The fake BitLocker module (Tests\Support\FakeBitLocker) is a script module, like Microsoft's, so -WhatIf reaches it the way it reaches the real one.
# Pester runs every test inside a try, which hides what a caller without one sees, so exit codes are always checked from a child process.
# ScriptPath lets the same tests run against another version of the script, for example version 1.1.0, to show which bugs they catch.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute("PSReviewUnusedParameter", "ScriptPath", Justification = "Pester container data; read in BeforeAll.")]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'Child-run results are globals set by OZOTestSupport.ps1.')]
Param (
    [Parameter(Mandatory = $false)][String] $ScriptPath = ""
)

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath "..\Support\OZOTestSupport.ps1")
    $script:Target = $script:OZOScriptPath
    If ([String]::IsNullOrEmpty($ScriptPath) -eq $false) { $script:Target = $ScriptPath }
    $script:PowerShell32 = Join-Path -Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::SystemX86)) -ChildPath "WindowsPowerShell\v1.0\powershell.exe"

    Function Invoke-OZOSut {
        # Runs the script under test in a child process; see Invoke-OZOChild
        Param ([Hashtable] $Machine, [String[]] $Extra = @(), [String] $Mode = "File", [Switch] $ActionThrows, [String[]] $Answer = @())
        Invoke-OZOChild -Target $script:Target -Machine $Machine -Argument (@("-GPOName", $script:OZOGPOName) + $Extra) -Mode $Mode -ActionThrows:$ActionThrows -Answer $Answer
    }
}

Describe "Volumes on a fake machine" {
    Context "Already compliant (MF9, SF8, M4)" {
        It "V1 a compliant OS and data volume: backs up every recovery password, changes nothing else, exits 0" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume), (New-OZOVolume -MountPoint "D:" -Type Data -Protectors @("RecoveryPassword", "ExternalKey") -AutoUnlock)))
            Get-OZOChildCall | Should -Be @("Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {RECOVERYPASSWORD-C-2}", "Invoke-CimMethod D: BackupRecoveryInformationToActiveDirectory {RECOVERYPASSWORD-D-1}")
            $global:OZOCode | Should -Be 0
        }
        It "V2 -Restart on a compliant machine doesn't restart and doesn't sleep (MF9)" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine) -Extra @("-Restart")
            Get-OZOChildCall | Should -Not -Contain "Restart-Computer"
            @(Get-OZOChildCall | Where-Object { $_ -like "Start-Sleep*" }).Count | Should -Be 0
            $global:OZOCode | Should -Be 0
        }
        It "V3 a failed backup of a compliant volume exits 1 (SF8, M4)" {
            $Machine = New-OZOFakeMachine
            $Machine.Fail["Invoke-CimMethod-BackupRecoveryInformationToActiveDirectory"] = @("{RECOVERYPASSWORD-C-2}")
            Invoke-OZOSut -Machine $Machine
            Get-OZOChildEvent | Should -Match "1002 .*Error backing up recovery password protector \{RECOVERYPASSWORD-C-2\}"
            $global:OZOCode | Should -Be 1
        }
        It "V4 two recovery passwords where only the first backup fails exits 1 (MF8)" {
            $Machine = New-OZOFakeMachine -Volume @((New-OZOVolume -Protectors @("Tpm", "RecoveryPassword", "RecoveryPassword")))
            $Machine.Fail["Invoke-CimMethod-BackupRecoveryInformationToActiveDirectory"] = @("{RECOVERYPASSWORD-C-2}")
            Invoke-OZOSut -Machine $Machine
            Get-OZOChildCall | Should -Contain "Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {RECOVERYPASSWORD-C-3}"
            $global:OZOCode | Should -Be 1
        }
    }

    Context "Never decrypt (MF1, MF2, H2, D4)" {
        It "N1 a suspended OS volume is left alone with a warning: no decrypt, no resume, no backup, exits 0 (MF1, D5, F7)" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Protection Off), (New-OZOVolume -MountPoint "D:" -Type Data -Protectors @("RecoveryPassword") -AutoUnlock)))
            Get-OZOChildCall | Should -Not -Contain "Disable-BitLocker C:"
            Get-OZOChildCall | Should -Not -Contain "Disable-BitLocker D:"
            @(Get-OZOChildCall | Where-Object { $_ -like "*C:*" }) | Should -BeNullOrEmpty -Because "a suspended volume isn't backed up either (D5)"
            Get-OZOChildEvent | Should -Match "1001 .*C: is encrypted but BitLocker protection is suspended; leaving it alone"
            $global:OZOCode | Should -Be 0
        }
        It "N2 a TPM+PIN OS volume keeps its PIN: nothing removed, nothing decrypted, recovery password backed up, exits 0 (H2, D4)" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Protectors @("TpmPin", "RecoveryPassword"))))
            Get-OZOChildCall | Should -Be @("Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {RECOVERYPASSWORD-C-2}")
            $global:OZOCode | Should -Be 0
        }
        It "N3 an encrypted OS volume with only a recovery password: backs it up, then adds a TPM protector, in place; exits 0 (MF2)" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Protectors @("RecoveryPassword"))))
            Get-OZOChildCall | Should -Be @("Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {RECOVERYPASSWORD-C-1}", "Invoke-CimMethod C: ProtectKeyWithTPM")
            $global:OZOCode | Should -Be 0
        }
        It "N4 an encrypted OS volume with only a TPM protector: adds a recovery password, backs it up, removes nothing; exits 0 (MF2)" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Protectors @("Tpm"))))
            Get-OZOChildCall | Should -Be @("Invoke-CimMethod C: ProtectKeyWithNumericalPassword", "Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {ADDED-1}")
            $global:OZOCode | Should -Be 0
        }
        It "N5 a backup failure while fixing protectors stops before the TPM protector is added, and exits 1 (MF2, D4)" {
            $Machine = New-OZOFakeMachine -Volume @((New-OZOVolume -Protectors @("RecoveryPassword")))
            $Machine.Fail["Invoke-CimMethod-BackupRecoveryInformationToActiveDirectory"] = @("*")
            Invoke-OZOSut -Machine $Machine
            Get-OZOChildCall | Should -Not -Contain "Invoke-CimMethod C: ProtectKeyWithTPM"
            Get-OZOChildCall | Should -Not -Contain "Disable-BitLocker C:"
            $global:OZOCode | Should -Be 1
        }
        It "N6 an encrypted data volume without a recovery password gets one in place, backed up, with auto-unlock; never decrypted (MF2)" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume), (New-OZOVolume -MountPoint "D:" -Type Data -Protectors @("Password"))))
            Get-OZOChildCall | Should -Be @("Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {RECOVERYPASSWORD-C-2}", "Invoke-CimMethod D: ProtectKeyWithNumericalPassword", "Invoke-CimMethod D: BackupRecoveryInformationToActiveDirectory {ADDED-1}", "Invoke-CimMethod D: ProtectKeyWithExternalKey", "Invoke-CimMethod D: EnableAutoUnlock")
            $global:OZOCode | Should -Be 0
        }
        It "N7 a clear-key OS volume (device encryption waiting for activation) is activated: recovery password, backup, TPM, protection on (MF1, D4)" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Protection Off -Protectors @())))
            Get-OZOChildCall | Should -Be @("Invoke-CimMethod C: ProtectKeyWithNumericalPassword", "Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {ADDED-1}", "Invoke-CimMethod C: ProtectKeyWithTPM", "Invoke-CimMethod C: EnableKeyProtectors")
            $global:OZOCode | Should -Be 0
        }
        It "N7b L1: a clear-key OS volume with only a recovery password (an activation stopped by a refused backup, as in the lab) is activated, not left as suspended: backup, TPM, protection on" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Protection Off -Protectors @("RecoveryPassword"))))
            Get-OZOChildCall | Should -Be @("Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {RECOVERYPASSWORD-C-1}", "Invoke-CimMethod C: ProtectKeyWithTPM", "Invoke-CimMethod C: EnableKeyProtectors")
            Get-OZOChildEvent | Should -Match "1001 .*C: is encrypted with a clear key and is missing its protectors"
            Get-OZOChildEvent | Should -Not -Match "protection is suspended"
            $global:OZOCode | Should -Be 0
        }
        It "N7c L1: a suspended OS volume with a TPM protector but no recovery password is still left alone, with a warning" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Protection Off -Protectors @("Tpm"))))
            @(Get-OZOChildCall) | Should -BeNullOrEmpty
            Get-OZOChildEvent | Should -Match "1001 .*C: is encrypted but BitLocker protection is suspended"
            $global:OZOCode | Should -Be 0
        }
        It "N7d L1 (J1): a clear-key data volume with only an external key and auto-unlock on is activated: recovery password, backup, protection on; the external key is kept and no second one is added" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume), (New-OZOVolume -MountPoint "D:" -Type Data -Protection Off -Protectors @("ExternalKey") -AutoUnlock)))
            Get-OZOChildCall | Should -Be @("Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {RECOVERYPASSWORD-C-2}", "Invoke-CimMethod D: ProtectKeyWithNumericalPassword", "Invoke-CimMethod D: BackupRecoveryInformationToActiveDirectory {ADDED-1}", "Invoke-CimMethod D: EnableKeyProtectors")
            Get-OZOChildEvent | Should -Match "1001 .*D: is encrypted with a clear key and is missing its protectors"
            Get-OZOChildEvent | Should -Not -Match "D: is encrypted but BitLocker protection is suspended"
            $global:OZOCode | Should -Be 0
        }
        It "N8 a suspended data volume is left alone with a warning (MF1)" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume), (New-OZOVolume -MountPoint "D:" -Type Data -Protection Off -Protectors @("RecoveryPassword", "ExternalKey") -AutoUnlock)))
            @(Get-OZOChildCall | Where-Object { $_ -like "*D:*" }) | Should -BeNullOrEmpty
            Get-OZOChildEvent | Should -Match "1001 .*D: is encrypted but BitLocker protection is suspended"
            $global:OZOCode | Should -Be 0
        }
    }

    Context "Encrypting and restarting (MF5, MF8, MF9)" {
        It "E1 an unencrypted OS volume: recovery password, backup, TPM protector, encryption after the hardware test, then exits 3010 without -Restart (MF5)" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @())))
            Get-OZOChildCall | Should -Be @("Invoke-CimMethod C: ProtectKeyWithNumericalPassword", "Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {ADDED-1}", "Invoke-CimMethod C: ProtectKeyWithTPM", "Invoke-CimMethod C: EncryptAfterHardwareTest")
            $global:OZOCode | Should -Be 3010
        }
        It "E2 the same with -Restart warns, waits 30 seconds, restarts and exits 0 (MF9, D4)" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @()))) -Extra @("-Restart")
            (Get-OZOChildCall)[-2..-1] | Should -Be @("Start-Sleep 30", "Restart-Computer")
            Get-OZOChildEvent | Should -Match "1001 .*Computer will restart in 30 seconds"
            $global:OZOCode | Should -Be 0
        }
        It "E3 an OS volume waiting for its hardware-test restart: backs up, changes nothing, exits 3010" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off)))
            Get-OZOChildCall | Should -Be @("Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {RECOVERYPASSWORD-C-2}")
            $global:OZOCode | Should -Be 3010
        }
        It "E4 an unencrypted OS volume with a stray TPM protector: backs up the new recovery password before removing it, then enables (MF2)" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @("Tpm"))))
            Get-OZOChildCall | Should -Be @("Invoke-CimMethod C: ProtectKeyWithNumericalPassword", "Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {ADDED-1}", "Invoke-CimMethod C: DeleteKeyProtector {TPM-C-1}", "Invoke-CimMethod C: ProtectKeyWithTPM", "Invoke-CimMethod C: EncryptAfterHardwareTest")
            $global:OZOCode | Should -Be 3010
        }
        It "E5 a protector removal that fails is reported, BitLocker isn't enabled, and the run exits 1 (MF8)" {
            $Machine = New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @("Tpm")))
            $Machine.Fail["Invoke-CimMethod-DeleteKeyProtector"] = @("*")
            Invoke-OZOSut -Machine $Machine
            Get-OZOChildEvent | Should -Match "1002 .*Unable to remove key protector \{TPM-C-1\} from C:"
            Get-OZOChildEvent | Should -Not -Match "1000 .*Removed key protector"
            Get-OZOChildCall | Should -Not -Contain "Invoke-CimMethod C: EncryptAfterHardwareTest"
            $global:OZOCode | Should -Be 1
        }
        It "E6 enabling BitLocker failing exits 1 (MF8)" {
            $Machine = New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @()))
            $Machine.Fail["Invoke-CimMethod-EncryptAfterHardwareTest"] = @("C:")
            Invoke-OZOSut -Machine $Machine
            Get-OZOChildEvent | Should -Match "1002 .*Error enabling BitLocker on C:"
            $global:OZOCode | Should -Be 1
        }
        It "E7 an unencrypted data volume on a compliant computer: recovery password, backup, encryption, auto-unlock; exits 0" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume), (New-OZOVolume -MountPoint "D:" -Type Data -Status FullyDecrypted -Protection Off -Protectors @())))
            @(Get-OZOChildCall | Where-Object { $_ -like "*D:*" }) | Should -Be @("Invoke-CimMethod D: ProtectKeyWithNumericalPassword", "Invoke-CimMethod D: BackupRecoveryInformationToActiveDirectory {ADDED-1}", "Invoke-CimMethod D: Encrypt", "Invoke-CimMethod D: ProtectKeyWithExternalKey", "Invoke-CimMethod D: EnableAutoUnlock")
            $global:OZOCode | Should -Be 0
        }
        It "E8 data volumes wait while the OS volume isn't encrypted" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off), (New-OZOVolume -MountPoint "D:" -Type Data -Status FullyDecrypted -Protection Off -Protectors @())))
            @(Get-OZOChildCall | Where-Object { $_ -like "*D:*" }) | Should -BeNullOrEmpty
            Get-OZOChildEvent | Should -Match "OS volume is not encrypted; skipping encrypting fixed volumes"
            $global:OZOCode | Should -Be 3010
        }
        It "E9a a failed backup while encrypting the OS volume stops before anything else changes, and exits 1 (D4, F2)" {
            $Machine = New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @()))
            $Machine.Fail["Invoke-CimMethod-BackupRecoveryInformationToActiveDirectory"] = @("*")
            Invoke-OZOSut -Machine $Machine
            $global:OZOCode | Should -Be 1
            Get-OZOChildCall | Should -Be @("Invoke-CimMethod C: ProtectKeyWithNumericalPassword", "Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {ADDED-1}")
        }
        It "E9b a failed backup on an unencrypted OS volume with a stray TPM protector removes nothing, and exits 1 (D4, D5, F2)" {
            $Machine = New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @("Tpm")))
            $Machine.Fail["Invoke-CimMethod-BackupRecoveryInformationToActiveDirectory"] = @("*")
            Invoke-OZOSut -Machine $Machine
            $global:OZOCode | Should -Be 1
            @(Get-OZOChildCall | Where-Object { $_ -like "*DeleteKeyProtector*" -or $_ -like "*EncryptAfterHardwareTest*" }) | Should -BeNullOrEmpty
        }
        It "E9c a failed backup of a new data volume's recovery password doesn't start encrypting it, and exits 1 (D4, F2)" {
            $Machine = New-OZOFakeMachine -Volume @((New-OZOVolume), (New-OZOVolume -MountPoint "D:" -Type Data -Status FullyDecrypted -Protection Off -Protectors @()))
            $Machine.Fail["Invoke-CimMethod-BackupRecoveryInformationToActiveDirectory"] = @("D:")
            Invoke-OZOSut -Machine $Machine
            $global:OZOCode | Should -Be 1
            @(Get-OZOChildCall | Where-Object { $_ -like "*D:*" }) | Should -Be @("Invoke-CimMethod D: ProtectKeyWithNumericalPassword", "Invoke-CimMethod D: BackupRecoveryInformationToActiveDirectory {ADDED-1}")
        }
        It "E10 a restart that fails with -Restart is reported and exits 1 (F4)" {
            $Machine = New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @()))
            $Machine.Fail["Restart-Computer"] = @("*")
            Invoke-OZOSut -Machine $Machine -Extra @("-Restart")
            $global:OZOCode | Should -Be 1
            Get-OZOChildCall | Should -Contain "Restart-Computer"
            Get-OZOChildEvent | Should -Match "1002 .*Unable to restart the computer"
        }
        It "E11 a data volume whose Encrypt method fails exits 1, without auto-unlock (F6)" {
            $Machine = New-OZOFakeMachine -Volume @((New-OZOVolume), (New-OZOVolume -MountPoint "D:" -Type Data -Status FullyDecrypted -Protection Off -Protectors @()))
            $Machine.Fail["Invoke-CimMethod-Encrypt"] = @("D:")
            Invoke-OZOSut -Machine $Machine
            $global:OZOCode | Should -Be 1
            Get-OZOChildCall | Should -Contain "Invoke-CimMethod D: Encrypt"
            @(Get-OZOChildCall | Where-Object { $_ -like "*D: ProtectKeyWithExternalKey*" -or $_ -like "*D: EnableAutoUnlock*" }) | Should -BeNullOrEmpty
            Get-OZOChildEvent | Should -Match "1002 .*Error trying to start encrypting D:"
        }
        It "E12 a data volume whose auto-unlock fails exits 1, and the new auto-unlock key is removed again (F6)" {
            $Machine = New-OZOFakeMachine -Volume @((New-OZOVolume), (New-OZOVolume -MountPoint "D:" -Type Data -Status FullyDecrypted -Protection Off -Protectors @()))
            $Machine.Fail["Invoke-CimMethod-EnableAutoUnlock"] = @("D:")
            Invoke-OZOSut -Machine $Machine
            $global:OZOCode | Should -Be 1
            (Get-OZOChildCall)[-3..-1] | Should -Be @("Invoke-CimMethod D: ProtectKeyWithExternalKey", "Invoke-CimMethod D: EnableAutoUnlock", "Invoke-CimMethod D: DeleteKeyProtector {AUTO-3}")
            Get-OZOChildEvent | Should -Match "1002 .*Error setting auto-unlock on D:"
        }
    }

    Context "The BitLocker hardware test (N2, D6)" {
        It "H1 a failed hardware test, as Windows leaves it (no key protectors), with -Restart: exits 1, no restart, no sleep, no new recovery password (G1)" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @() -HardwareTest Failed))) -Extra @("-Restart")
            $global:OZOCode | Should -Be 1
            Get-OZOChildCall | Should -Not -Contain "Restart-Computer"
            @(Get-OZOChildCall | Where-Object { $_ -like "Start-Sleep*" }) | Should -BeNullOrEmpty
            @(Get-OZOChildCall | Where-Object { $_ -like "*ProtectKeyWithNumericalPassword*" }) | Should -BeNullOrEmpty
            @(Get-OZOChildCall) | Should -BeNullOrEmpty -Because "nothing changes after a failed hardware test"
            Get-OZOChildEvent | Should -Match "1002 .*C: failed the BitLocker hardware test"
        }
        It "H1b the same without -Restart: exits 1 and changes nothing (G1)" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @() -HardwareTest Failed)))
            $global:OZOCode | Should -Be 1
            @(Get-OZOChildCall) | Should -BeNullOrEmpty
            @(Get-OZOChildMarkerCall) | Should -BeNullOrEmpty
            Get-OZOChildEvent | Should -Match "1002 .*C: failed the BitLocker hardware test"
        }
        It "H2 protectors in place but no hardware test pending: starts the test with the protectors it has, and exits 3010" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -HardwareTest None)))
            $global:OZOCode | Should -Be 3010
            Get-OZOChildCall | Should -Be @("Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {RECOVERYPASSWORD-C-2}", "Invoke-CimMethod C: EncryptAfterHardwareTest")
        }
        It "H3 the same with TPM+PIN keeps the PIN: nothing removed, nothing added" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @("TpmPin", "RecoveryPassword") -HardwareTest None)))
            $global:OZOCode | Should -Be 3010
            Get-OZOChildCall | Should -Be @("Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {RECOVERYPASSWORD-C-2}", "Invoke-CimMethod C: EncryptAfterHardwareTest")
        }
        It "H4 a hardware test status that can't be read counts as pending, as before: exits 3010" {
            $Machine = New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off))
            $Machine.Fail["Invoke-CimMethod-GetHardwareTestStatus"] = @("*")
            Invoke-OZOSut -Machine $Machine
            $global:OZOCode | Should -Be 3010
            Get-OZOChildCall | Should -Be @("Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {RECOVERYPASSWORD-C-2}")
        }
    }

    Context "Remembering a started hardware test across the restart (D8)" {
        BeforeAll {
            Function Get-OZOMarkedMachine {
                # An OS volume in the state a failed test leaves after the restart cleared the status, with the marker an earlier run wrote
                Param ([Hashtable] $Volume = @{ Status = "FullyDecrypted"; Protection = "Off"; Protectors = @(); HardwareTest = "None" })
                $Machine = New-OZOFakeMachine -Volume @((New-OZOVolume @Volume))
                $Machine.Marker = @{ MountPoint = "C:"; Started = "2026-12-13T10:00:00Z" }
                return $Machine
            }
        }
        It "H5 starting the hardware test records the marker (volume and UTC time) and exits 3010" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @())))
            $global:OZOCode | Should -Be 3010
            (Get-OZOChildCall)[-1] | Should -Be "Invoke-CimMethod C: EncryptAfterHardwareTest"
            @(Get-OZOChildMarkerCall) | Should -Be @("Set C:")
            $global:OZOMachine.Marker.Started | Should -Match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$'
        }
        It "H6 -WhatIf records no marker (guard; 1.2.0 before D8 never wrote one either)" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @()))) -Extra @("-WhatIf")
            $global:OZOCode | Should -Be 0
            @(Get-OZOChildMarkerCall) | Should -BeNullOrEmpty
        }
        It "H7 marker present, still decrypted with no protectors, status cleared by the restart: exits 1 and changes nothing, even with -Restart" {
            Invoke-OZOSut -Machine (Get-OZOMarkedMachine) -Extra @("-Restart")
            $global:OZOCode | Should -Be 1
            @(Get-OZOChildCall) | Should -BeNullOrEmpty
            @(Get-OZOChildMarkerCall) | Should -BeNullOrEmpty
            Get-OZOChildEvent | Should -Match "1002 .*C: most likely failed the BitLocker hardware test.*-RetryHardwareTest"
        }
        It "H8 -RetryHardwareTest starts the test again and replaces the marker only once it has started, with no removal first: exits 3010 (H6, D10)" {
            Invoke-OZOSut -Machine (Get-OZOMarkedMachine) -Extra @("-RetryHardwareTest")
            $global:OZOCode | Should -Be 3010
            Get-OZOChildCall | Should -Contain "Invoke-CimMethod C: EncryptAfterHardwareTest"
            @(Get-OZOChildMarkerCall) | Should -Be @("Set C:")
            $global:OZOMachine.Marker.Started | Should -Not -Be "2026-12-13T10:00:00Z" -Because "the new test has a new start time"
        }
        It "H8b a refused retry keeps the marker: live Failed status with -RetryHardwareTest -Restart exits 1, no calls, no sleep (H5, H6, D10)" {
            Invoke-OZOSut -Machine (Get-OZOMarkedMachine -Volume @{ Status = "FullyDecrypted"; Protection = "Off"; Protectors = @(); HardwareTest = "Failed" }) -Extra @("-RetryHardwareTest", "-Restart")
            $global:OZOCode | Should -Be 1
            @(Get-OZOChildCall) | Should -BeNullOrEmpty
            @(Get-OZOChildCall | Where-Object { $_ -like "Start-Sleep*" }) | Should -BeNullOrEmpty
            @(Get-OZOChildMarkerCall) | Should -BeNullOrEmpty
            $global:OZOMachine.Marker.MountPoint | Should -Be "C:"
            $global:OZOMachine.Marker.Started | Should -Be "2026-12-13T10:00:00Z"
            Get-OZOChildEvent | Should -Match "1002 .*C: failed the BitLocker hardware test"
        }
        It "H8c a declined retry keeps the marker: -Confirm -RetryHardwareTest with No to the first step changes nothing, exits 0 (P7, H6, D10)" {
            # Answer order: the first prompt is adding the recovery password; the Yes answers after the No would show a later step that ran anyway
            Invoke-OZOSut -Machine (Get-OZOMarkedMachine) -Extra @("-Confirm", "-RetryHardwareTest") -Answer @("N", "Y", "Y", "Y", "Y", "Y")
            $global:OZOCode | Should -Be 0
            @(Get-OZOChildCall) | Should -BeNullOrEmpty
            @(Get-OZOChildMarkerCall) | Should -BeNullOrEmpty
            $global:OZOMachine.Marker.MountPoint | Should -Be "C:"
            Get-OZOChildEvent | Should -Match "1001 .*Stopped changing C:, because a step was declined\."
        }
        It "H8d a retry whose EncryptAfterHardwareTest fails keeps the marker: exits 1 (H6, D10)" {
            $Machine = Get-OZOMarkedMachine
            $Machine.Fail["Invoke-CimMethod-EncryptAfterHardwareTest"] = @("C:")
            Invoke-OZOSut -Machine $Machine -Extra @("-RetryHardwareTest")
            $global:OZOCode | Should -Be 1
            @(Get-OZOChildMarkerCall) | Should -BeNullOrEmpty
            $global:OZOMachine.Marker.MountPoint | Should -Be "C:"
        }
        It "H8e a retry on an OS volume found encrypted removes the marker: exits 0 (D10)" {
            Invoke-OZOSut -Machine (Get-OZOMarkedMachine -Volume @{}) -Extra @("-RetryHardwareTest")
            $global:OZOCode | Should -Be 0
            @(Get-OZOChildMarkerCall) | Should -Be @("Remove")
            $global:OZOMachine.Marker | Should -BeNullOrEmpty
        }
        It "H9 -RetryHardwareTest -WhatIf keeps the marker, reports the steps and exits 0" {
            Invoke-OZOSut -Machine (Get-OZOMarkedMachine) -Extra @("-RetryHardwareTest", "-WhatIf")
            $global:OZOCode | Should -Be 0
            @(Get-OZOChildCall) | Should -BeNullOrEmpty
            @(Get-OZOChildMarkerCall) | Should -BeNullOrEmpty
            $global:OZOMachine.Marker.MountPoint | Should -Be "C:"
            Get-OZOChildEvent | Should -Match "C: is not encrypted; encrypting"
        }
        It "H10 marker present and the OS volume <Name>: the marker is removed" -ForEach @(
            @{ Name = "encrypting"; Volume = @{ Status = "EncryptionInProgress"; Protection = "On" }; Code = 0 }
            @{ Name = "fully encrypted"; Volume = @{}; Code = 0 }
        ) {
            Invoke-OZOSut -Machine (Get-OZOMarkedMachine -Volume $Volume)
            $global:OZOCode | Should -Be $Code
            @(Get-OZOChildMarkerCall) | Should -Be @("Remove")
            $global:OZOMachine.Marker | Should -BeNullOrEmpty
        }
        It "H11 a marker that can't be read counts as absent, with a warning: a first-time enable goes ahead" {
            $Machine = New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @()))
            $Machine.Throw["Get-OZOHardwareTestMarker"] = $true
            Invoke-OZOSut -Machine $Machine
            $global:OZOCode | Should -Be 3010
            Get-OZOChildCall | Should -Contain "Invoke-CimMethod C: EncryptAfterHardwareTest"
            Get-OZOChildEvent | Should -Match "1001 .*Unable to read the record of an earlier BitLocker hardware test"
        }
        It "H12 a marker that can't be written gives a warning, and the run carries on: exits 3010" {
            $Machine = New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @()))
            $Machine.Throw["Set-OZOHardwareTestMarker"] = $true
            Invoke-OZOSut -Machine $Machine
            $global:OZOCode | Should -Be 3010
            Get-OZOChildEvent | Should -Match "1001 .*Unable to record that the BitLocker hardware test was started on C:"
        }
        It "H13 a marker that can't be removed gives a warning, and the result stays: exits 0" {
            $Machine = Get-OZOMarkedMachine -Volume @{}
            $Machine.Throw["Remove-OZOHardwareTestMarker"] = $true
            Invoke-OZOSut -Machine $Machine
            $global:OZOCode | Should -Be 0
            Get-OZOChildEvent | Should -Match "1001 .*Unable to remove the record of the earlier BitLocker hardware test"
        }
        It "H14 the whole cycle: start, failed test, restart, retry, passed test; no loop and no extra recovery password in between" {
            # Run 1: a fresh machine; the test is started
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @()))) -Extra @("-Restart")
            $global:OZOCode | Should -Be 0
            Get-OZOChildCall | Should -Contain "Restart-Computer"
            # Run 2: the test failed at the restart; Windows removed every protector
            Invoke-OZOSut -Machine (Invoke-OZOFakeRestart -Machine $global:OZOMachine -HardwareTest Fail) -Extra @("-Restart")
            $global:OZOCode | Should -Be 1
            @(Get-OZOChildCall) | Should -BeNullOrEmpty
            # Run 3: another restart cleared the failed status; the marker remembers
            Invoke-OZOSut -Machine (Invoke-OZOFakeRestart -Machine $global:OZOMachine) -Extra @("-Restart")
            $global:OZOCode | Should -Be 1
            @(Get-OZOChildCall) | Should -BeNullOrEmpty
            # Run 4: the operator fixed the cause and retries
            Invoke-OZOSut -Machine (Invoke-OZOFakeRestart -Machine $global:OZOMachine) -Extra @("-RetryHardwareTest")
            $global:OZOCode | Should -Be 3010
            Get-OZOChildCall | Should -Contain "Invoke-CimMethod C: EncryptAfterHardwareTest"
            @(Get-OZOChildMarkerCall) | Should -Be @("Set C:")
            # Run 5: the test passed; encryption is under way and the marker goes
            Invoke-OZOSut -Machine (Invoke-OZOFakeRestart -Machine $global:OZOMachine -HardwareTest Pass)
            $global:OZOCode | Should -Be 0
            $global:OZOMachine.Marker | Should -BeNullOrEmpty
            @(Get-OZOChildMarkerCall) | Should -Be @("Remove")
        }
        It "H15 a marker for another drive is ignored: C: unencrypted with no protectors starts the test, overwrites the marker for C: and exits 3010 (H1, B1)" {
            $Machine = Get-OZOMarkedMachine
            $Machine.Marker = @{ MountPoint = "D:"; Started = "2026-12-13T10:00:00Z" }
            Invoke-OZOSut -Machine $Machine
            $global:OZOCode | Should -Be 3010
            Get-OZOChildCall | Should -Contain "Invoke-CimMethod C: EncryptAfterHardwareTest"
            @(Get-OZOChildMarkerCall) | Should -Be @("Set C:")
        }
        It "H16 a marker for another drive is kept: a compliant machine exits 0 and doesn't touch it (H1, B3)" {
            $Machine = New-OZOFakeMachine
            $Machine.Marker = @{ MountPoint = "D:"; Started = "2026-12-13T10:00:00Z" }
            Invoke-OZOSut -Machine $Machine
            $global:OZOCode | Should -Be 0
            @(Get-OZOChildMarkerCall) | Should -BeNullOrEmpty
            $global:OZOMachine.Marker.MountPoint | Should -Be "D:"
        }
        It "H17 a marker with some protector left (a recovery password) is not a failed test: encrypts, rewrites the marker and exits 3010 (H7, B2)" {
            Invoke-OZOSut -Machine (Get-OZOMarkedMachine -Volume @{ Status = "FullyDecrypted"; Protection = "Off"; Protectors = @("RecoveryPassword"); HardwareTest = "None" })
            $global:OZOCode | Should -Be 3010
            Get-OZOChildCall | Should -Be @("Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {RECOVERYPASSWORD-C-1}", "Invoke-CimMethod C: ProtectKeyWithTPM", "Invoke-CimMethod C: EncryptAfterHardwareTest")
            @(Get-OZOChildMarkerCall) | Should -Be @("Set C:")
        }
    }

    Context "Other states (SF7, SF4)" {
        It "O1 a decrypting OS volume is reported, left alone, and exits 1" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status DecryptionInProgress -Protection Off)))
            @(Get-OZOChildCall) | Should -BeNullOrEmpty
            Get-OZOChildEvent | Should -Match "1002 .*C: is DecryptionInProgress"
            $global:OZOCode | Should -Be 1
        }
        It "O2 a locked data volume is reported and exits 1" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume), (New-OZOVolume -MountPoint "D:" -Type Data -Protection Unknown -Lock Locked)))
            @(Get-OZOChildCall | Where-Object { $_ -like "*D:*" }) | Should -BeNullOrEmpty
            $global:OZOCode | Should -Be 1
        }
        It "O3 paused encryption is resumed, and exits 0" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status EncryptionSuspended -Protection Off)))
            Get-OZOChildCall | Should -Be @("Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {RECOVERYPASSWORD-C-2}", "Invoke-CimMethod C: ResumeConversion")
            $global:OZOCode | Should -Be 0
        }
        It "O4 encryption in progress with the right protectors changes nothing but the backup, and exits 0" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status EncryptionInProgress -Protection Off)))
            Get-OZOChildCall | Should -Be @("Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {RECOVERYPASSWORD-C-2}")
            Get-OZOChildEvent | Should -Match "C: is encrypting \(42%\)"
            $global:OZOCode | Should -Be 0
        }
        It "O5 a volume mounted in a folder is skipped with a warning and never changed (SF4)" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume), (New-OZOVolume -MountPoint "C:\Mount\Data" -Type Data -Status FullyDecrypted -Protection Off -Protectors @())))
            @(Get-OZOChildCall | Where-Object { $_ -like "*Mount*" }) | Should -BeNullOrEmpty
            Get-OZOChildEvent | Should -Match "1001 .*C:\\Mount\\Data is a volume mounted in a folder; skipping"
            $global:OZOCode | Should -Be 0
        }
        It "O6 a removable data volume is skipped with a warning" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume), (New-OZOVolume -MountPoint "E:" -Type Data -Status FullyDecrypted -Protection Off -Protectors @() -DriveType Removable)))
            @(Get-OZOChildCall | Where-Object { $_ -like "*E:*" }) | Should -BeNullOrEmpty
            Get-OZOChildEvent | Should -Match "1001 .*E: is a Removable volume; skipping"
            $global:OZOCode | Should -Be 0
        }
        It "O7 no operating system volume is an error: nothing changed, exits 1 (D5, F5)" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -MountPoint "D:" -Type Data)))
            $global:OZOCode | Should -Be 1
            @(Get-OZOChildCall) | Should -BeNullOrEmpty
            Get-OZOChildEvent | Should -Match "1002 .*No operating system volume found\."
        }
        It "O8 paused encryption whose backup fails isn't resumed, and exits 1 (D4, F6)" {
            $Machine = New-OZOFakeMachine -Volume @((New-OZOVolume -Status EncryptionSuspended -Protection Off))
            $Machine.Fail["Invoke-CimMethod-BackupRecoveryInformationToActiveDirectory"] = @("*")
            Invoke-OZOSut -Machine $Machine
            $global:OZOCode | Should -Be 1
            Get-OZOChildCall | Should -Not -Contain "Invoke-CimMethod C: ResumeConversion"
        }
        It "O9 paused encryption without a recovery password gets one, backed up, before it resumes; exits 0 (F6)" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status EncryptionSuspended -Protection Off -Protectors @("Tpm"))))
            $global:OZOCode | Should -Be 0
            Get-OZOChildCall | Should -Be @("Invoke-CimMethod C: ProtectKeyWithNumericalPassword", "Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {ADDED-1}", "Invoke-CimMethod C: ResumeConversion")
        }
        It "O10 activating an OS volume whose protection won't turn on exits 1 (F6)" {
            $Machine = New-OZOFakeMachine -Volume @((New-OZOVolume -Protection Off -Protectors @()))
            $Machine.Fail["Invoke-CimMethod-EnableKeyProtectors"] = @("C:")
            Invoke-OZOSut -Machine $Machine
            $global:OZOCode | Should -Be 1
            Get-OZOChildEvent | Should -Match "1002 .*Error turning on BitLocker protection for C:"
        }
        It "O11 a data volume waiting for activation gets a recovery password, backed up, protection on and auto-unlock; exits 0 (F6)" {
            Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume), (New-OZOVolume -MountPoint "D:" -Type Data -Protection Off -Protectors @())))
            $global:OZOCode | Should -Be 0
            @(Get-OZOChildCall | Where-Object { $_ -like "*D:*" }) | Should -Be @("Invoke-CimMethod D: ProtectKeyWithNumericalPassword", "Invoke-CimMethod D: BackupRecoveryInformationToActiveDirectory {ADDED-1}", "Invoke-CimMethod D: EnableKeyProtectors", "Invoke-CimMethod D: ProtectKeyWithExternalKey", "Invoke-CimMethod D: EnableAutoUnlock")
        }
    }
}

Describe "Preconditions exit 1 (MF3, MF5, MF8, SF3)" {
    It "P1 Secure Boot off fails the check: nothing is read or changed, exits 1 (MF3)" {
        $Machine = New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @()))
        $Machine.SecureBoot = "false"
        Invoke-OZOSut -Machine $Machine
        Get-OZOChildEvent | Should -Match "1002 .*UEFI Secure Boot is off"
        Get-OZOChildEvent | Should -Not -Match "Found 1 OperatingSystem"
        @(Get-OZOChildCall) | Should -BeNullOrEmpty
        $global:OZOCode | Should -Be 1
    }
    It "P2 Secure Boot off is ignored with -SkipSecureBootCheck" {
        $Machine = New-OZOFakeMachine
        $Machine.SecureBoot = "false"
        Invoke-OZOSut -Machine $Machine -Extra @("-SkipSecureBootCheck")
        $global:OZOCode | Should -Be 0
    }
    It "P3 a computer without UEFI Secure Boot support exits 1" {
        $Machine = New-OZOFakeMachine
        $Machine.SecureBoot = "throw"
        Invoke-OZOSut -Machine $Machine
        $global:OZOCode | Should -Be 1
    }
    It "P4 a GPO that isn't applied exits 1 (MF5)" {
        $Machine = New-OZOFakeMachine
        $Machine.Gpo[0].Name = "Some Other GPO"
        Invoke-OZOSut -Machine $Machine
        Get-OZOChildEvent | Should -Match "1002 .*OZO BitLocker not found\."
        $global:OZOCode | Should -Be 1
    }
    It "P5 a GPO filtered out by its WMI filter exits 1 (SF3)" {
        $Machine = New-OZOFakeMachine
        $Machine.Gpo[0].FilterAllowed = "false"
        Invoke-OZOSut -Machine $Machine
        Get-OZOChildEvent | Should -Match "1002 .*filtered out by its WMI filter"
        $global:OZOCode | Should -Be 1
    }
    It "P6 an access-denied GPO exits 1" {
        $Machine = New-OZOFakeMachine
        $Machine.Gpo[0].AccessDenied = "true"
        Invoke-OZOSut -Machine $Machine
        Get-OZOChildEvent | Should -Match "1002 .*Access is denied to OZO BitLocker\."
        $global:OZOCode | Should -Be 1
    }
    It "P7 an RSoP file that can't be read exits 1 and says so (MF8)" {
        $Machine = New-OZOFakeMachine
        $Machine.RSoPInvalid = $true
        Invoke-OZOSut -Machine $Machine
        Get-OZOChildEvent | Should -Match "1002 .*Unable to read the RSoP"
        $global:OZOCode | Should -Be 1
    }
    It "P8 gpresult failing exits 1 (SF3)" {
        $Machine = New-OZOFakeMachine
        $Machine.GpresultExit = 1
        Invoke-OZOSut -Machine $Machine
        Get-OZOChildEvent | Should -Match "1002 .*gpresult\.exe exited with code 1"
        $global:OZOCode | Should -Be 1
    }
    It "P9 a TPM that isn't ready exits 1 (MF5)" {
        $Machine = New-OZOFakeMachine
        $Machine.Tpm.TpmReady = $false
        Invoke-OZOSut -Machine $Machine
        Get-OZOChildEvent | Should -Match "1002 .*TPM 2\.0 is not present and ready"
        $global:OZOCode | Should -Be 1
    }
    It "P10 an unexpected exception exits 1, not 0 (MF5)" {
        Invoke-OZOSut -Machine (New-OZOFakeMachine) -ActionThrows
        Get-OZOChildEvent | Should -Match "1002 .*Unexpected error: Fake unexpected failure"
        $global:OZOCode | Should -Be 1
    }
}

Describe "Recovery passwords never reach an output stream (MF7, H1, D4)" {
    It "R0 positive control: a recovery password printed on the warning stream during the run reaches the captured output (G6)" {
        $Machine = New-OZOFakeMachine -Volume @((New-OZOVolume -Protectors @("Tpm")))
        $Machine.PrintRecoveryPassword = $true
        Invoke-OZOSut -Machine $Machine
        (Get-OZOChildCall) -match "ProtectKeyWithNumericalPassword" | Should -Not -BeNullOrEmpty
        $global:OZOOut | Should -Match $script:OZORecoveryPasswordPattern
    }
    It "R<Name> no recovery password in stdout, stderr or any event" -ForEach @(
        @{ Name = "1 adding a recovery password to an encrypted volume"; Volumes = @{ Protectors = @("Tpm") }; Extra = @() },
        @{ Name = "2 enabling BitLocker on an unencrypted volume"; Volumes = @{ Status = "FullyDecrypted"; Protection = "Off"; Protectors = @() }; Extra = @() },
        @{ Name = "3 enabling with -Verbose and -Debug"; Volumes = @{ Status = "FullyDecrypted"; Protection = "Off"; Protectors = @() }; Extra = @("-Verbose", "-Debug") }
    ) {
        Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume @Volumes))) -Extra $Extra
        # The run added a recovery password (Windows generated it); the CIM route prints none, and R0 shows the capture would see one that was printed
        (Get-OZOChildCall) -match "ProtectKeyWithNumericalPassword" | Should -Not -BeNullOrEmpty
        $global:OZOOut | Should -Not -Match $script:OZORecoveryPasswordPattern
        Get-OZOChildEvent | Should -Not -Match $script:OZORecoveryPasswordPattern
    }
}

Describe "Recovery passwords never enter PowerShell, so module logging can't record them (N1, D6)" {
    It "K<Name>: no BitLocker module command reads one and no Win32_EncryptableVolume method returns one" -ForEach @(
        @{ Name = "1 compliant OS and data volumes, backed up"; Volumes = @(@{}, @{ MountPoint = "D:"; Type = "Data"; Protectors = @("RecoveryPassword", "ExternalKey"); AutoUnlock = $true }); Extra = @() }
        @{ Name = "2 encrypting an unencrypted OS volume"; Volumes = @(@{ Status = "FullyDecrypted"; Protection = "Off"; Protectors = @() }); Extra = @() }
        @{ Name = "3 an unencrypted OS volume with a stray TPM protector"; Volumes = @(@{ Status = "FullyDecrypted"; Protection = "Off"; Protectors = @("Tpm") }); Extra = @() }
        @{ Name = "4 fixing protectors in place"; Volumes = @(@{ Protectors = @("Tpm") }, @{ MountPoint = "D:"; Type = "Data"; Protectors = @("Password") }); Extra = @() }
        @{ Name = "5 encrypting a data volume"; Volumes = @(@{}, @{ MountPoint = "D:"; Type = "Data"; Status = "FullyDecrypted"; Protection = "Off"; Protectors = @() }); Extra = @() }
        @{ Name = "6 activating a clear-key volume"; Volumes = @(@{ Protection = "Off"; Protectors = @() }); Extra = @() }
        @{ Name = "7 resuming paused encryption"; Volumes = @(@{ Status = "EncryptionSuspended"; Protection = "Off" }); Extra = @() }
        @{ Name = "8 waiting for the hardware-test restart, with -Restart"; Volumes = @(@{ Status = "FullyDecrypted"; Protection = "Off" }); Extra = @("-Restart") }
    ) {
        Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @($Volumes | ForEach-Object { New-OZOVolume @_ })) -Extra $Extra
        @(Get-OZOChildSecretRead) | Should -BeNullOrEmpty
        @(Get-OZOChildCall | Where-Object { $_ -like "*GetKeyProtectorNumericalPassword*" }) | Should -BeNullOrEmpty
        $global:OZOOut | Should -Not -Match $script:OZORecoveryPasswordPattern
        Get-OZOChildEvent | Should -Not -Match $script:OZORecoveryPasswordPattern
    }
}

Describe "Answers at a -Confirm prompt (N3, G2)" {
    # The child runs without -NonInteractive, with its answers on stdin. Extra Yes answers follow each No, so a step that carried on after the No would make a change.
    # The answers are matched to the prompts by order alone. A missing or extra prompt shifts them and turns the exact call lists red (never falsely green), so a change that adds or removes a prompt must update these lists (and H8c above, and the wrapper tests in Functions.Tests.ps1).
    It "C1 No to adding the recovery password: nothing changes, the volume stops with a warning, exits 0" {
        Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @()))) -Extra @("-Confirm") -Answer @("N", "Y", "Y", "Y", "Y", "Y")
        @(Get-OZOChildCall) | Should -BeNullOrEmpty
        Get-OZOChildEvent | Should -Match "1001 .*Stopped changing C:, because a step was declined\."
        $global:OZOCode | Should -Be 0
    }
    It "C2 Yes to adding the recovery password, No to backing it up: only the recovery password is added, the volume stops with a warning, exits 0" {
        Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @()))) -Extra @("-Confirm") -Answer @("Y", "N", "Y", "Y", "Y", "Y")
        Get-OZOChildCall | Should -Be @("Invoke-CimMethod C: ProtectKeyWithNumericalPassword")
        Get-OZOChildEvent | Should -Match "1001 .*Stopped changing C:, because a step was declined\."
        $global:OZOCode | Should -Be 0
    }
    It "C3 FixProtectors, No to adding the TPM protector after the backup: the volume stops with a warning, exits 0" {
        Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Protectors @("RecoveryPassword")))) -Extra @("-Confirm") -Answer @("Y", "N", "Y", "Y", "Y")
        Get-OZOChildCall | Should -Be @("Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {RECOVERYPASSWORD-C-1}")
        Get-OZOChildEvent | Should -Match "1001 .*Stopped changing C:, because a step was declined\."
        $global:OZOCode | Should -Be 0
    }
    It "C4 positive control: Yes to every step encrypts as without -Confirm and exits 3010" {
        Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @()))) -Extra @("-Confirm") -Answer @("Y", "Y", "Y", "Y", "Y", "Y")
        Get-OZOChildCall | Should -Be @("Invoke-CimMethod C: ProtectKeyWithNumericalPassword", "Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {ADDED-1}", "Invoke-CimMethod C: ProtectKeyWithTPM", "Invoke-CimMethod C: EncryptAfterHardwareTest")
        Get-OZOChildEvent | Should -Not -Match "because a step was declined"
        $global:OZOCode | Should -Be 3010
    }
}

Describe "Active Directory backup refused by Group Policy (S_FALSE) (G5)" {
    It "G5 an unencrypted OS volume: the backup returns S_FALSE, nothing else changes, the event names the GPO as the likely cause, exits 1" {
        $Machine = New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @()))
        $Machine.AdBackupForbidden = $true
        Invoke-OZOSut -Machine $Machine -Extra @("-Restart")
        Get-OZOChildCall | Should -Be @("Invoke-CimMethod C: ProtectKeyWithNumericalPassword", "Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {ADDED-1}")
        Get-OZOChildEvent | Should -Match "1002 .*returned 0x00000001 \(S_FALSE\): Group Policy doesn't permit storing BitLocker recovery information in Active Directory\. The likely cause is the BitLocker GPO"
        $global:OZOCode | Should -Be 1
    }
}

Describe "-WhatIf (MF4, D4)" {
    It "W<Name> changes nothing, still reads the volumes, and exits 0" -ForEach @(
        @{ Name = "1 powershell.exe -File ... -WhatIf, unencrypted"; Mode = "File"; Volumes = @{ Status = "FullyDecrypted"; Protection = "Off"; Protectors = @() } },
        @{ Name = "2 & script -WhatIf, unencrypted"; Mode = "Command"; Volumes = @{ Status = "FullyDecrypted"; Protection = "Off"; Protectors = @() } },
        @{ Name = "3 powershell.exe -File ... -WhatIf, TPM+PIN"; Mode = "File"; Volumes = @{ Protectors = @("TpmPin", "RecoveryPassword") } },
        @{ Name = "4 & script -WhatIf, TPM+PIN"; Mode = "Command"; Volumes = @{ Protectors = @("TpmPin", "RecoveryPassword") } },
        @{ Name = "5 & script -WhatIf, suspended"; Mode = "Command"; Volumes = @{ Protection = "Off" } },
        @{ Name = "6 & script -WhatIf -Restart, waiting for the hardware-test restart"; Mode = "Command"; Volumes = @{ Status = "FullyDecrypted"; Protection = "Off" } }
        @{ Name = "7a powershell.exe -File ... -WhatIf, unencrypted with only a stray TPM protector (F1)"; Mode = "File"; Volumes = @{ Status = "FullyDecrypted"; Protection = "Off"; Protectors = @("Tpm") } }
        @{ Name = "7b & script -WhatIf, unencrypted with only a stray TPM protector (F1)"; Mode = "Command"; Volumes = @{ Status = "FullyDecrypted"; Protection = "Off"; Protectors = @("Tpm") } }
        @{ Name = "9 powershell.exe -File ... -WhatIf -Restart, waiting for the hardware-test restart"; Mode = "File"; Volumes = @{ Status = "FullyDecrypted"; Protection = "Off" } }
    ) {
        Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume @Volumes))) -Extra @("-WhatIf", "-Restart") -Mode $Mode
        $global:OZOCode | Should -Be 0
        @(Get-OZOChildCall) | Should -BeNullOrEmpty
        Get-OZOChildEvent | Should -Match "Found 1 OperatingSystem volumes"
        Get-OZOChildEvent | Should -Not -Match "1002 "
    }
    It "W8 powershell.exe -File ... -WhatIf with an unencrypted data volume changes nothing and exits 0" {
        Invoke-OZOSut -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume), (New-OZOVolume -MountPoint "D:" -Type Data -Status FullyDecrypted -Protection Off -Protectors @()))) -Extra @("-WhatIf")
        @(Get-OZOChildCall) | Should -BeNullOrEmpty
        Get-OZOChildEvent | Should -Match "Found 1 OperatingSystem volumes and 1 Data volumes"
        Get-OZOChildEvent | Should -Not -Match "1002 "
        $global:OZOCode | Should -Be 0
    }
}

Describe "From 32-bit Windows PowerShell on 64-bit Windows (MF6)" {
    BeforeAll {
        $script:Has32 = [Environment]::Is64BitOperatingSystem -and (Test-Path -LiteralPath $script:PowerShell32 -PathType Leaf)
    }
    It "W64a relaunches in 64-bit Windows PowerShell, which does the work, and exits 0" {
        If (-not $script:Has32) { Set-ItResult -Skipped -Because "this machine has no 32-bit Windows PowerShell" }
        Invoke-OZOChild -Target $script:Target -Machine (New-OZOFakeMachine) -PowerShell $script:PowerShell32 -KeepWindir
        $global:OZOOut | Should -Match "STUB Is64=True GPOName=\[OZO BitLocker\]"
        Get-OZOChildCall | Should -Contain "Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {RECOVERYPASSWORD-C-2}"
        $global:OZOCode | Should -Be 0
    }
    It "W64b passes on the 64-bit child's exit code 1" {
        If (-not $script:Has32) { Set-ItResult -Skipped -Because "this machine has no 32-bit Windows PowerShell" }
        $Machine = New-OZOFakeMachine
        $Machine.Gpo[0].Name = "Some Other GPO"
        Invoke-OZOChild -Target $script:Target -Machine $Machine -PowerShell $script:PowerShell32 -KeepWindir
        $global:OZOOut | Should -Match "STUB Is64=True"
        $global:OZOCode | Should -Be 1
    }
    It "W64c passes on the 64-bit child's exit code 3010" {
        If (-not $script:Has32) { Set-ItResult -Skipped -Because "this machine has no 32-bit Windows PowerShell" }
        Invoke-OZOChild -Target $script:Target -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off))) -PowerShell $script:PowerShell32 -KeepWindir
        $global:OZOCode | Should -Be 3010
    }
    It "W64d -GPOName <Value> reaches the 64-bit child unchanged, with -Restart and -SkipSecureBootCheck intact" -ForEach @(
        @{ Value = 'OZO BitLocker' },
        @{ Value = 'Share\Policies\' },
        @{ Value = 'Say "hi" policy' },
        @{ Value = 'a\"b' }
    ) {
        If (-not $script:Has32) { Set-ItResult -Skipped -Because "this machine has no 32-bit Windows PowerShell" }
        $Machine = New-OZOFakeMachine
        $Machine.Gpo[0].Name = $Value
        Invoke-OZOChild -Target $script:Target -Machine $Machine -PowerShell $script:PowerShell32 -KeepWindir -Argument @("-GPOName", $Value, "-Restart", "-SkipSecureBootCheck")
        $global:OZOOut | Should -Match ([Regex]::Escape("STUB Is64=True GPOName=[" + $Value + "] Restart=True Skip=True"))
        $global:OZOCode | Should -Be 0
    }
}
