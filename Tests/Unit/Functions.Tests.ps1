# Function tests: the script's functions, loaded from its syntax tree, against the fake BitLocker module (Tests\Support\FakeBitLocker) and a fake machine in TestDrive.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'Tests that set the global WhatIfPreference, as powershell.exe -File script -WhatIf does.')]
Param ()

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath "..\Support\OZOTestSupport.ps1")
    # The fake module's functions win over the real BitLocker, TPM, Secure Boot, CIM and event-log commands for as long as it's imported
    Import-Module -Name $script:OZOFakeModule -Force
    . (Get-OZOFunctionScriptBlock -Path $script:OZOScriptPath)

    Function Get-OZOEventText {
        # The events written to the fake machine, joined with newlines
        return ((@((Get-OZOFakeMachineState).Events) | ForEach-Object { [String]$_ }) -join "`n")
    }
    Function Get-OZOCallList {
        # The changing calls made on the fake machine
        return @((Get-OZOFakeMachineState).Calls | ForEach-Object { [String]$_ })
    }
    Function ConvertTo-OZOSnapshot {
        # A snapshot as Get-OZOBitLockerVolume returns it, from New-OZOVolume's arguments
        Param ([Hashtable] $Arguments = @{})
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume @Arguments)))
        return @(Get-OZOBitLockerVolume)[0]
    }
}

AfterAll {
    Remove-Module -Name FakeBitLocker -ErrorAction SilentlyContinue
    Remove-Item -Path Env:\OZO_BL_MACHINE -ErrorAction SilentlyContinue
}

Describe "Get-OZOVolumeAction: the state table (SF7, MF1, MF2, D4)" {
    It "<Type> <Status>/<Protection>/<Lock> with [<Protectors>] on a <Drive> drive: <Expected>" -ForEach @(
        @{ Type = "OperatingSystem"; Status = "FullyDecrypted"; Protection = "Off"; Protectors = @(); Lock = "Unlocked"; Drive = "Fixed"; Expected = "Encrypt" }
        @{ Type = "OperatingSystem"; Status = "FullyDecrypted"; Protection = "Off"; Protectors = @("RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "Encrypt" }
        @{ Type = "OperatingSystem"; Status = "FullyDecrypted"; Protection = "Off"; Protectors = @("Tpm"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "Encrypt" }
        @{ Type = "OperatingSystem"; Status = "FullyDecrypted"; Protection = "Off"; Protectors = @("Tpm", "RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "PendingRestart" }
        @{ Type = "OperatingSystem"; Status = "FullyDecrypted"; Protection = "Off"; Protectors = @("TpmPin", "RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "PendingRestart" }
        @{ Type = "OperatingSystem"; Status = "FullyEncrypted"; Protection = "On"; Protectors = @("Tpm", "RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "Compliant" }
        @{ Type = "OperatingSystem"; Status = "FullyEncrypted"; Protection = "On"; Protectors = @("TpmPin", "RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "Compliant" }
        @{ Type = "OperatingSystem"; Status = "FullyEncrypted"; Protection = "On"; Protectors = @("TpmStartupKey", "RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "Compliant" }
        @{ Type = "OperatingSystem"; Status = "FullyEncrypted"; Protection = "On"; Protectors = @("TpmPinStartupKey", "RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "Compliant" }
        @{ Type = "OperatingSystem"; Status = "FullyEncrypted"; Protection = "On"; Protectors = @("RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "FixProtectors" }
        @{ Type = "OperatingSystem"; Status = "FullyEncrypted"; Protection = "On"; Protectors = @("Tpm"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "FixProtectors" }
        @{ Type = "OperatingSystem"; Status = "FullyEncrypted"; Protection = "On"; Protectors = @("Password", "RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "FixProtectors" }
        @{ Type = "OperatingSystem"; Status = "FullyEncrypted"; Protection = "Off"; Protectors = @("Tpm", "RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "Suspended" }
        @{ Type = "OperatingSystem"; Status = "FullyEncrypted"; Protection = "Off"; Protectors = @(); Lock = "Unlocked"; Drive = "Fixed"; Expected = "Activate" }
        @{ Type = "OperatingSystem"; Status = "FullyEncryptedWipeInProgress"; Protection = "On"; Protectors = @("Tpm", "RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "Compliant" }
        @{ Type = "OperatingSystem"; Status = "FullyEncryptedWipeSuspended"; Protection = "On"; Protectors = @("Tpm"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "FixProtectors" }
        @{ Type = "OperatingSystem"; Status = "EncryptionInProgress"; Protection = "Off"; Protectors = @("Tpm", "RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "InProgress" }
        @{ Type = "OperatingSystem"; Status = "EncryptionInProgress"; Protection = "Off"; Protectors = @("Tpm"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "FixProtectors" }
        @{ Type = "OperatingSystem"; Status = "EncryptionSuspended"; Protection = "Off"; Protectors = @("Tpm", "RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "ResumeEncryption" }
        @{ Type = "OperatingSystem"; Status = "DecryptionInProgress"; Protection = "Off"; Protectors = @("Tpm", "RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "Refuse" }
        @{ Type = "OperatingSystem"; Status = "DecryptionSuspended"; Protection = "Off"; Protectors = @("Tpm", "RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "Refuse" }
        @{ Type = "OperatingSystem"; Status = "SomethingNew"; Protection = "On"; Protectors = @("Tpm", "RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "Refuse" }
        @{ Type = "Data"; Status = "FullyEncrypted"; Protection = "Unknown"; Protectors = @("RecoveryPassword"); Lock = "Locked"; Drive = "Fixed"; Expected = "Refuse" }
        @{ Type = "Data"; Status = "FullyEncrypted"; Protection = "Unknown"; Protectors = @("RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "Refuse" }
        @{ Type = "Data"; Status = "FullyDecrypted"; Protection = "Off"; Protectors = @(); Lock = "Unlocked"; Drive = "Fixed"; Expected = "Encrypt" }
        @{ Type = "Data"; Status = "FullyDecrypted"; Protection = "Off"; Protectors = @("RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "Encrypt" }
        @{ Type = "Data"; Status = "FullyEncrypted"; Protection = "On"; Protectors = @("RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "Compliant" }
        @{ Type = "Data"; Status = "FullyEncrypted"; Protection = "On"; Protectors = @("Password"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "FixProtectors" }
        @{ Type = "Data"; Status = "FullyEncrypted"; Protection = "Off"; Protectors = @("RecoveryPassword", "ExternalKey"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "Suspended" }
        @{ Type = "Data"; Status = "FullyEncrypted"; Protection = "Off"; Protectors = @(); Lock = "Unlocked"; Drive = "Fixed"; Expected = "Activate" }
        @{ Type = "Data"; Status = "FullyDecrypted"; Protection = "Off"; Protectors = @(); Lock = "Unlocked"; Drive = "Removable"; Expected = "Skip" }
    ) {
        $Volume = [PSCustomObject]@{ MountPoint = "C:"; VolumeType = $Type; VolumeStatus = $Status; ProtectionStatus = $Protection; LockStatus = $Lock; EncryptionPercentage = 0; AutoUnlockEnabled = $false; DriveType = $Drive; Protectors = @($Protectors | ForEach-Object { [PSCustomObject]@{ Type = $_; Id = "{X}" } }) }
        Get-OZOVolumeAction -Volume $Volume | Should -BeExactly $Expected
    }
}

Describe "Get-OZOBitLockerVolume (MF4, MF7, SF4)" {
    It "returns snapshots with the protector types and IDs, and never a recovery password (MF7)" {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine)
        $Snapshot = @(Get-OZOBitLockerVolume)
        $Snapshot.Count | Should -Be 1
        $Snapshot[0].MountPoint | Should -Be "C:"
        $Snapshot[0].DriveType | Should -Be "Fixed"
        @($Snapshot[0].Protectors | ForEach-Object { $_.Type }) | Should -Be @("Tpm", "RecoveryPassword")
        ($Snapshot | ConvertTo-Json -Depth 5) | Should -Not -Match $script:OZORecoveryPasswordPattern
    }
    It "keeps drive-letter volumes, skips volumes without one quietly, and a folder mount point with a warning (SF4)" {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume), (New-OZOVolume -MountPoint "\\?\Volume{1234}\" -Type Data), (New-OZOVolume -MountPoint "C:\Mount\Data" -Type Data), (New-OZOVolume -MountPoint "D:\" -Type Data)))
        @(Get-OZOBitLockerVolume | ForEach-Object { $_.MountPoint }) | Should -Be @("C:", "D:")
        Get-OZOEventText | Should -Match "1001 .*C:\\Mount\\Data is a volume mounted in a folder; skipping"
        Get-OZOEventText | Should -Not -Match "Volume\{1234\}"
    }
    It "still reads the volumes under a global -WhatIf, as powershell.exe -File script -WhatIf sets it, and restores it (MF4)" {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine)
        $Saved = $global:WhatIfPreference
        Try {
            $global:WhatIfPreference = $true
            @(Get-BitLockerVolume).Count | Should -Be 0 -Because "positive control: the fake goes blind under a global -WhatIf, as the real module does"
            @(Get-OZOBitLockerVolume).Count | Should -Be 1
            $global:WhatIfPreference | Should -BeTrue
        } Finally {
            $global:WhatIfPreference = $Saved
        }
    }
}

Describe "Test-OZOGPOApplied (MF5, SF3)" {
    BeforeAll {
        Function Get-OZORSoPDocument {
            # An RSoP document from the fake machine's GPO list
            Param ([Object[]] $Gpo)
            $Machine = New-OZOFakeMachine
            $Machine.Gpo = New-Object -TypeName System.Collections.ArrayList (, @($Gpo))
            Set-OZOFakeMachine -Machine $Machine
            $Path = Join-Path -Path (Get-OZOTestDriveRoot) -ChildPath ([Guid]::NewGuid().ToString() + ".xml")
            Write-FakeBLRSoP -Path $Path
            $Xml = New-Object -TypeName System.Xml.XmlDocument
            $Xml.Load($Path)
            return , $Xml
        }
    }
    It "<Name>" -ForEach @(
        @{ Name = "is true for an applied GPO"; Gpo = @(@{ Name = "OZO BitLocker"; AccessDenied = "false"; FilterAllowed = "true"; IsValid = "true" }); Expected = $true; Message = "" }
        @{ Name = "matches the name without regard to case, as version 1.1.0 did"; Gpo = @(@{ Name = "ozo bitlocker"; AccessDenied = "false"; FilterAllowed = "true"; IsValid = "true" }); Expected = $true; Message = "" }
        @{ Name = "is false for a GPO that isn't listed"; Gpo = @(@{ Name = "Other"; AccessDenied = "false"; FilterAllowed = "true"; IsValid = "true" }); Expected = $false; Message = "OZO BitLocker not found\." }
        @{ Name = "is false when access is denied"; Gpo = @(@{ Name = "OZO BitLocker"; AccessDenied = "true"; FilterAllowed = "true"; IsValid = "true" }); Expected = $false; Message = "Access is denied to OZO BitLocker\." }
        @{ Name = "is false when the WMI filter excludes the computer (SF3)"; Gpo = @(@{ Name = "OZO BitLocker"; AccessDenied = "false"; FilterAllowed = "false"; IsValid = "true" }); Expected = $false; Message = "filtered out by its WMI filter" }
        @{ Name = "is false when the GPO isn't valid (SF3)"; Gpo = @(@{ Name = "OZO BitLocker"; AccessDenied = "false"; FilterAllowed = "true"; IsValid = "false" }); Expected = $false; Message = "is not valid" }
        @{ Name = "is true when one of two links applies"; Gpo = @(@{ Name = "OZO BitLocker"; AccessDenied = "true"; FilterAllowed = "true"; IsValid = "true" }, @{ Name = "OZO BitLocker"; AccessDenied = "false"; FilterAllowed = "true"; IsValid = "true" }); Expected = $true; Message = "" }
    ) {
        $Xml = Get-OZORSoPDocument -Gpo $Gpo
        Test-OZOGPOApplied -Xml $Xml -GPOName "OZO BitLocker" | Should -Be $Expected
        If ($Message -ne "") { Get-OZOEventText | Should -Match ("1002 .*" + $Message) }
    }
}

Describe "Get-OZORSoPXml (MF8, SF3, L1)" {
    BeforeEach {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine)
        $script:XmlPath = Join-Path -Path (Get-OZOTestDriveRoot) -ChildPath ([Guid]::NewGuid().ToString() + "-RSoP.xml")
        Mock Get-OZORSoPPath { $script:XmlPath }
    }
    It "runs gpresult from System32 for the computer, returns the document whole, and deletes the file" {
        Mock Invoke-OZOProcess { Write-FakeBLRSoP -Path $script:XmlPath; return 0 }
        $Xml = Get-OZORSoPXml
        $Xml | Should -BeOfType ([System.Xml.XmlDocument])
        Should -Invoke Invoke-OZOProcess -Times 1 -Exactly -ParameterFilter { $FilePath -eq (Join-Path -Path ([Environment]::SystemDirectory) -ChildPath "gpresult.exe") -and $Arguments -eq ('/scope computer /x "' + $script:XmlPath + '"') }
        Test-Path -LiteralPath $script:XmlPath | Should -BeFalse
    }
    It "returns null and logs the exit code when gpresult fails (SF3)" {
        Mock Invoke-OZOProcess { return 1 }
        Get-OZORSoPXml | Should -BeNullOrEmpty
        Get-OZOEventText | Should -Match "1002 .*gpresult\.exe exited with code 1"
    }
    It "returns null and says so when the file can't be read, and still deletes it (MF8)" {
        Mock Invoke-OZOProcess { [System.IO.File]::WriteAllText($script:XmlPath, "not XML"); return 0 }
        Get-OZORSoPXml | Should -BeNullOrEmpty
        Get-OZOEventText | Should -Match "1002 .*Unable to read the RSoP XML results file"
        Test-Path -LiteralPath $script:XmlPath | Should -BeFalse
    }
    It "returns null when gpresult can't be started" {
        Mock Invoke-OZOProcess { throw [System.ComponentModel.Win32Exception]::new(2) }
        Get-OZORSoPXml | Should -BeNullOrEmpty
        Get-OZOEventText | Should -Match "1002 .*Unable to run .*gpresult\.exe"
    }
}

Describe "Get-OZORSoPPath (L1)" {
    It "uses the Windows folder, not the windir variable" {
        $Saved = $env:windir
        Try {
            $env:windir = Get-OZOTestDriveRoot
            Get-OZORSoPPath | Should -BeLike ((Join-Path -Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)) -ChildPath "Temp") + "\*-RSoP.xml")
        } Finally {
            $env:windir = $Saved
        }
    }
}

Describe "Test-OZOSecureBoot (MF3)" {
    It "<Name>" -ForEach @(
        @{ Name = "passes when Secure Boot is on"; State = "true"; Skip = $false; Expected = $true; Message = "" }
        @{ Name = "fails when Confirm-SecureBootUEFI returns false, Secure Boot off (MF3)"; State = "false"; Skip = $false; Expected = $false; Message = "UEFI Secure Boot is off" }
        @{ Name = "fails when the computer doesn't support Secure Boot"; State = "throw"; Skip = $false; Expected = $false; Message = "Unable to confirm that UEFI Secure Boot is on" }
        @{ Name = "passes when skipped, without reading the state"; State = "throw"; Skip = $true; Expected = $true; Message = "" }
    ) {
        $Machine = New-OZOFakeMachine
        $Machine.SecureBoot = $State
        Set-OZOFakeMachine -Machine $Machine
        Test-OZOSecureBoot -Skip $Skip | Should -Be $Expected
        If ($Message -ne "") { Get-OZOEventText | Should -Match ("1002 .*" + $Message) }
    }
}

Describe "Test-OZOTpm (SF1)" {
    It "<Name>" -ForEach @(
        @{ Name = "passes a ready TPM 2.0"; Spec = "2.0, 0, 1.59"; Tpm = @{ TpmPresent = $true; TpmReady = $true; TpmEnabled = $true; TpmActivated = $true }; Expected = $true }
        @{ Name = "fails a TPM 2.0 that isn't ready"; Spec = "2.0, 0, 1.59"; Tpm = @{ TpmPresent = $true; TpmReady = $false; TpmEnabled = $true; TpmActivated = $true }; Expected = $false }
        @{ Name = "fails a TPM 2.0 that isn't enabled"; Spec = "2.0, 0, 1.59"; Tpm = @{ TpmPresent = $true; TpmReady = $true; TpmEnabled = $false; TpmActivated = $true }; Expected = $false }
        @{ Name = "fails a TPM 2.0 that isn't activated"; Spec = "2.0, 0, 1.59"; Tpm = @{ TpmPresent = $true; TpmReady = $true; TpmEnabled = $true; TpmActivated = $false }; Expected = $false }
        @{ Name = "passes a present, ready TPM 1.2"; Spec = "1.2, 2, 3"; Tpm = @{ TpmPresent = $true; TpmReady = $true; TpmEnabled = $false; TpmActivated = $false }; Expected = $true }
        @{ Name = "fails a TPM 1.2 that isn't present"; Spec = "1.2, 2, 3"; Tpm = @{ TpmPresent = $false; TpmReady = $true; TpmEnabled = $true; TpmActivated = $true }; Expected = $false }
        @{ Name = "fails when there is no TPM"; Spec = "2.0, 0, 1.59"; Tpm = "throw"; Expected = $false }
    ) {
        $Machine = New-OZOFakeMachine
        $Machine.SpecVersion = $Spec
        $Machine.Tpm = $Tpm
        Set-OZOFakeMachine -Machine $Machine
        Test-OZOTpm | Should -Be $Expected
    }
}

Describe "The change wrappers (MF4, MF7, MF8)" {
    It "<Name> returns Skipped under -WhatIf and changes nothing (MF4)" -ForEach @(
        @{ Name = "Add-OZORecoveryPassword"; Call = { Add-OZORecoveryPassword -MountPoint "C:" -WhatIf } }
        @{ Name = "Add-OZOTpmProtector"; Call = { Add-OZOTpmProtector -MountPoint "C:" -WhatIf } }
        @{ Name = "Backup-OZORecoveryPassword"; Call = { Backup-OZORecoveryPassword -MountPoint "C:" -WhatIf } }
        @{ Name = "Remove-OZOKeyProtector"; Call = { Remove-OZOKeyProtector -MountPoint "C:" -KeyProtectorId "{TPM-C-1}" -WhatIf } }
        @{ Name = "Enable-OZOBitLocker"; Call = { Enable-OZOBitLocker -MountPoint "C:" -WhatIf } }
        @{ Name = "Start-OZOConversion"; Call = { Start-OZOConversion -MountPoint "C:" -Method "Encrypt" -WhatIf } }
        @{ Name = "Resume-OZOBitLocker"; Call = { Resume-OZOBitLocker -MountPoint "C:" -WhatIf } }
        @{ Name = "Enable-OZOAutoUnlock"; Call = { Enable-OZOAutoUnlock -MountPoint "C:" -WhatIf } }
        @{ Name = "Restart-OZOComputer"; Call = { Restart-OZOComputer -WhatIf } }
    ) {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine)
        & $Call | Should -Be "Skipped"
        Get-OZOCallList | Should -BeNullOrEmpty
    }
    It "<Name> writes no recovery password to any stream, though the BitLocker command printed one (MF7, H1)" -ForEach @(
        @{ Name = "Add-OZORecoveryPassword"; Status = "FullyEncrypted"; Protectors = @("Tpm"); Call = { Add-OZORecoveryPassword -MountPoint "C:" } }
        @{ Name = "Enable-OZOBitLocker"; Status = "FullyDecrypted"; Protectors = @("RecoveryPassword"); Call = { Enable-OZOBitLocker -MountPoint "C:" } }
    ) {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status $Status -Protection Off -Protectors $Protectors)))
        $Streams = @(& $Call *>&1)
        Get-OZOCallList | Should -Not -BeNullOrEmpty -Because "positive control: the BitLocker command ran and printed a recovery password"
        ($Streams | ForEach-Object { [String]$_ }) -join "`n" | Should -Not -Match $script:OZORecoveryPasswordPattern
        $Streams[-1] | Should -Be "Done"
        Get-OZOEventText | Should -Not -Match $script:OZORecoveryPasswordPattern
    }
    It "Add-OZORecoveryPassword returns Failed and logs the error when the BitLocker command fails (MF8)" {
        $Machine = New-OZOFakeMachine
        $Machine.Fail["Add-BitLockerKeyProtector-RecoveryPasswordProtector"] = @("C:")
        Set-OZOFakeMachine -Machine $Machine
        Add-OZORecoveryPassword -MountPoint "C:" | Should -Be "Failed"
        Get-OZOEventText | Should -Match "1002 .*Error adding a recovery password protector to C:\. Fake: adding"
    }
    It "Backup-OZORecoveryPassword backs up every recovery password, returns Failed when any fails, and still tries the rest (MF8, SF2)" {
        $Machine = New-OZOFakeMachine -Volume @((New-OZOVolume -Protectors @("Tpm", "RecoveryPassword", "RecoveryPassword")))
        $Machine.Fail["Backup-BitLockerKeyProtector"] = @("{RECOVERYPASSWORD-C-2}")
        Set-OZOFakeMachine -Machine $Machine
        Backup-OZORecoveryPassword -MountPoint "C:" | Should -Be "Failed"
        Get-OZOCallList | Should -Be @("Backup-BitLockerKeyProtector C: {RECOVERYPASSWORD-C-2}", "Backup-BitLockerKeyProtector C: {RECOVERYPASSWORD-C-3}")
        Get-OZOEventText | Should -Match "1002 .*Error backing up recovery password protector \{RECOVERYPASSWORD-C-2\} for C: to AD\. Fake: backing up"
    }
    It "Backup-OZORecoveryPassword returns Failed when there is no recovery password, and Skipped when that's because -WhatIf skipped adding one (MF8)" {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Protectors @("Tpm"))))
        Backup-OZORecoveryPassword -MountPoint "C:" | Should -Be "Failed"
        Get-OZOEventText | Should -Match "1002 .*No recovery password protector on C:"
        Backup-OZORecoveryPassword -MountPoint "C:" -Simulated | Should -Be "Skipped"
    }
    It "Remove-OZOKeyProtector never removes a volume's last protector" {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Protectors @("Tpm"))))
        Remove-OZOKeyProtector -MountPoint "C:" -KeyProtectorId "{TPM-C-1}" | Should -Be "Failed"
        Get-OZOCallList | Should -BeNullOrEmpty
        Get-OZOEventText | Should -Match "1002 .*because it is the volume's only protector"
    }
    It "Remove-OZOKeyProtector reports a failed removal as Failed, not Removed (MF8)" {
        $Machine = New-OZOFakeMachine
        $Machine.Fail["Remove-BitLockerKeyProtector"] = @("*")
        Set-OZOFakeMachine -Machine $Machine
        Remove-OZOKeyProtector -MountPoint "C:" -KeyProtectorId "{TPM-C-1}" | Should -Be "Failed"
        Get-OZOEventText | Should -Not -Match "Removed key protector"
    }
    It "Start-OZOConversion calls <Method> and returns Done" -ForEach @(@{ Method = "Encrypt" }, @{ Method = "ResumeConversion" }) {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off)))
        Start-OZOConversion -MountPoint "C:" -Method $Method | Should -Be "Done"
        Get-OZOCallList | Should -Be @("Invoke-CimMethod C: " + $Method)
    }
    It "Start-OZOConversion returns Failed, with the code in hexadecimal, when the method returns an error" {
        $Machine = New-OZOFakeMachine
        $Machine.Fail["Invoke-CimMethod-Encrypt"] = @("C:")
        Set-OZOFakeMachine -Machine $Machine
        Start-OZOConversion -MountPoint "C:" -Method "Encrypt" | Should -Be "Failed"
        Get-OZOEventText | Should -Match "0x80310000"
    }
    It "Restart-OZOComputer warns, waits 30 seconds, then restarts" {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine)
        Restart-OZOComputer | Should -Be "Done"
        Get-OZOCallList | Should -Be @("Start-Sleep 30", "Restart-Computer")
        Get-OZOEventText | Should -Match "1001 .*Computer will restart in 30 seconds\."
    }
}

Describe "Repair-OZOVolumeProtector: in place, in Linny's order (MF2, D4)" {
    It "adds a recovery password, backs it up, then adds TPM, when an encrypted OS volume has neither" {
        $Snapshot = ConvertTo-OZOSnapshot -Arguments @{ Protectors = @("Password") }
        Repair-OZOVolumeProtector -Volume $Snapshot | Should -Be "Done"
        Get-OZOCallList | Should -Be @("Add-BitLockerKeyProtector C: RecoveryPasswordProtector", "Backup-BitLockerKeyProtector C: {ADDED-1}", "Add-BitLockerKeyProtector C: TpmProtector")
    }
    It "keeps a TPM+PIN protector: adds nothing TPM-related" {
        $Snapshot = ConvertTo-OZOSnapshot -Arguments @{ Protectors = @("TpmPin") }
        Repair-OZOVolumeProtector -Volume $Snapshot | Should -Be "Done"
        Get-OZOCallList | Should -Be @("Add-BitLockerKeyProtector C: RecoveryPasswordProtector", "Backup-BitLockerKeyProtector C: {ADDED-1}")
    }
    It "stops after a failed backup: no TPM protector is added" {
        $Snapshot = ConvertTo-OZOSnapshot -Arguments @{ Protectors = @("RecoveryPassword") }
        $Machine = Get-OZOFakeMachineState
        $Machine.Fail["Backup-BitLockerKeyProtector"] = @("*")
        Set-OZOFakeMachine -Machine $Machine
        Repair-OZOVolumeProtector -Volume $Snapshot | Should -Be "Failed"
        Get-OZOCallList | Should -Not -Contain "Add-BitLockerKeyProtector C: TpmProtector"
    }
    It "under -WhatIf changes nothing and reports Skipped" {
        $Snapshot = ConvertTo-OZOSnapshot -Arguments @{ Protectors = @() ; Protection = "Off" }
        $WhatIfPreference = $true
        Repair-OZOVolumeProtector -Volume $Snapshot | Should -Be "Skipped"
        $WhatIfPreference = $false
        Get-OZOCallList | Should -BeNullOrEmpty
    }
}

Describe "Relaunch arguments (MF6)" {
    It "ConvertTo-OZOQuotedArgument quotes <Value> as <Expected>" -ForEach @(
        @{ Value = 'OZO BitLocker'; Expected = '"OZO BitLocker"' }
        @{ Value = 'Share\Policies\'; Expected = '"Share\Policies\\"' }
        @{ Value = 'Say "hi" policy'; Expected = '"Say \"hi\" policy"' }
        @{ Value = 'a\"b'; Expected = '"a\\\"b"' }
        @{ Value = ''; Expected = '""' }
    ) {
        ConvertTo-OZOQuotedArgument -Value $Value | Should -BeExactly $Expected
    }
    It "runs the script by its quoted path with -NoProfile, passing -GPOName quoted" {
        Get-OZORelaunchArgument -ScriptPath "C:\My Scripts\x.ps1" -BoundParameters @{ GPOName = 'Share\Policies\' } -HostArgument @("powershell.exe") | Should -BeExactly '-NoProfile -ExecutionPolicy Bypass -File "C:\My Scripts\x.ps1" -GPOName "Share\Policies\\"'
    }
    It "passes on the switches that are set, and leaves out the ones set to false" {
        $Arguments = Get-OZORelaunchArgument -ScriptPath "C:\x.ps1" -BoundParameters @{ GPOName = "G"; Restart = [Switch]$true; SkipSecureBootCheck = [Switch]$true; WhatIf = [Switch]$true; Confirm = [Switch]$false; Verbose = [Switch]$true; Debug = [Switch]$true } -HostArgument @("powershell.exe")
        $Arguments | Should -BeExactly '-NoProfile -ExecutionPolicy Bypass -File "C:\x.ps1" -GPOName "G" -Restart -SkipSecureBootCheck -WhatIf -Verbose -Debug'
    }
    It "passes on -NonInteractive only when the host was started with it (<Given>)" -ForEach @(@{ Given = "-NonInteractive"; Expected = $true }, @{ Given = "-noni"; Expected = $true }, @{ Given = "-NoProfile"; Expected = $false }) {
        (Get-OZORelaunchArgument -ScriptPath "C:\x.ps1" -BoundParameters @{ GPOName = "G" } -HostArgument @("powershell.exe", $Given)) -match ' -NonInteractive ' | Should -Be $Expected
    }
}

Describe "Invoke-OZO64BitRelaunch (MF6)" {
    BeforeEach {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine)
        $script:Sut = Join-Path -Path (Get-OZOTestDriveRoot) -ChildPath "x.ps1"
        [System.IO.File]::WriteAllText($script:Sut, "exit 0")
    }
    It "R1 runs 64-bit Windows PowerShell through Sysnative, marks the child, and passes on exit code <Code>" -ForEach @(@{ Code = 0 }, @{ Code = 1 }, @{ Code = 3010 }) {
        $script:Seen = $null
        Mock Invoke-OZOProcess { $script:Seen = [PSCustomObject]@{ FilePath = $FilePath; Arguments = $Arguments; Marker = [Environment]::GetEnvironmentVariable("OZO_BL_RELAUNCHED", "Process") }; return $Code }
        Invoke-OZO64BitRelaunch -ScriptPath $script:Sut -BoundParameters @{ GPOName = "G" } | Should -Be $Code
        $script:Seen.FilePath | Should -Be (Join-Path -Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)) -ChildPath "Sysnative\WindowsPowerShell\v1.0\powershell.exe")
        $script:Seen.Arguments | Should -BeLike ('*-File "' + $script:Sut + '" -GPOName "G"')
        $script:Seen.Marker | Should -Be "1"
        [Environment]::GetEnvironmentVariable("OZO_BL_RELAUNCHED", "Process") | Should -BeNullOrEmpty
    }
    It "R4 refuses to relaunch again from a relaunched process, and returns 1" {
        Mock Invoke-OZOProcess { return 0 }
        [Environment]::SetEnvironmentVariable("OZO_BL_RELAUNCHED", "1", "Process")
        Try {
            Invoke-OZO64BitRelaunch -ScriptPath $script:Sut -BoundParameters @{} | Should -Be 1
        } Finally {
            [Environment]::SetEnvironmentVariable("OZO_BL_RELAUNCHED", $null, "Process")
        }
        Should -Invoke Invoke-OZOProcess -Times 0 -Exactly
        Get-OZOEventText | Should -Match "Still running in 32-bit PowerShell after relaunching"
    }
    It "R5 returns 1 with a clear message when 64-bit Windows PowerShell can't be started, and removes the mark" {
        Mock Invoke-OZOProcess { throw [System.ComponentModel.Win32Exception]::new(2) }
        Invoke-OZO64BitRelaunch -ScriptPath $script:Sut -BoundParameters @{} | Should -Be 1
        Get-OZOEventText | Should -Match "Unable to start .*Sysnative.*run this script from 64-bit Windows PowerShell"
        [Environment]::GetEnvironmentVariable("OZO_BL_RELAUNCHED", "Process") | Should -BeNullOrEmpty
    }
    It "R6 returns 1 when there is no script file to relaunch" {
        Mock Invoke-OZOProcess { return 0 }
        Invoke-OZO64BitRelaunch -ScriptPath "" -BoundParameters @{} | Should -Be 1
        Should -Invoke Invoke-OZOProcess -Times 0 -Exactly
    }
}

Describe "Import-OZOBitLockerModule" {
    It "returns false and logs which module failed" {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine)
        Mock Import-Module { throw "Fake: module not found." } -ParameterFilter { $Name -eq "TrustedPlatformModule" }
        Mock Import-Module { } -ParameterFilter { $Name -eq "BitLocker" }
        Import-OZOBitLockerModule | Should -BeFalse
        Get-OZOEventText | Should -Match "1002 .*Error importing the TrustedPlatformModule module"
    }
    It "imports with -WhatIf off, globally too, and restores the global preference (MF4)" {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine)
        $script:SeenWhatIf = @()
        Mock Import-Module { $script:SeenWhatIf += [Boolean]$global:WhatIfPreference } -ParameterFilter { $Name -eq "BitLocker" -or $Name -eq "TrustedPlatformModule" }
        $Saved = $global:WhatIfPreference
        Try {
            $global:WhatIfPreference = $true
            Import-OZOBitLockerModule | Should -BeTrue
            $global:WhatIfPreference | Should -BeTrue
        } Finally {
            $global:WhatIfPreference = $Saved
        }
        $script:SeenWhatIf | Should -Be @($false, $false)
    }
}

Describe "Write-OZOProvider (SF5)" {
    BeforeEach {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine)
    }
    It "writes <Level> as event <Id> with the script name and the message" -ForEach @(@{ Level = "Information"; Id = 1000 }, @{ Level = "Warning"; Id = 1001 }, @{ Level = "Error"; Id = 1002 }) {
        Write-OZOProvider -Message "Hello" -Level $Level
        Get-OZOEventText | Should -Be ([String]$Id + " ozo-ad-windows-enable-bitlocker.ps1 | Hello")
    }
    It "rejects a level it doesn't know" {
        { Write-OZOProvider -Message "Hello" -Level "Loud" } | Should -Throw
    }
    It "falls back to the PowerShell provider's event 4100 when One Zero One isn't registered" {
        Mock New-WinEvent { throw "Fake: provider not registered." } -ParameterFilter { $ProviderName -eq "One Zero One" }
        Mock New-WinEvent { $script:Fallback = @($ProviderName, $Id, ($Payload -join " | ")) } -ParameterFilter { $ProviderName -eq "Microsoft-Windows-PowerShell" }
        Write-OZOProvider -Message "Hello" -Level "Warning"
        $script:Fallback | Should -Be @("Microsoft-Windows-PowerShell", 4100, "ozo-ad-windows-enable-bitlocker.ps1 | Script output. | Hello")
    }
    It "warns instead of throwing when neither log accepts the message" {
        Mock New-WinEvent { throw "Fake: no event log." }
        $Warnings = Write-OZOProvider -Message "Hello" 3>&1
        [String]$Warnings | Should -Be "Unable to write to the event log: Hello"
    }
}
