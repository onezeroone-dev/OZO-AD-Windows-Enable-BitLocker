# Function tests: the script's functions, loaded from its syntax tree, against the fake BitLocker module (Tests\Support\FakeBitLocker) and a fake machine in TestDrive.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'Tests that set the global WhatIfPreference, as powershell.exe -File script -WhatIf does.')]
Param ()

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath "..\Support\OZOTestSupport.ps1")
    # The fake module's functions win over the real BitLocker, TPM, Secure Boot, CIM and event-log commands for as long as it's imported
    Import-Module -Name $script:OZOFakeModule -Force
    . (Get-OZOFunctionScriptBlock -Path $script:OZOScriptPath)
    # The registry helpers (D8) are replaced by fakes that keep the marker on the fake machine, so no test touches the real HKLM; the helpers' own tests load the real ones
    . ([ScriptBlock]::Create($script:OZOMarkerStub))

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
        # L1 (lab, 2026-12-13): an activation that stopped after the recovery password (backup refused, or a step declined) left the clear key; without a TPM-type protector it isn't a suspension
        @{ Type = "OperatingSystem"; Status = "FullyEncrypted"; Protection = "Off"; Protectors = @("RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "Activate" }
        @{ Type = "OperatingSystem"; Status = "FullyEncrypted"; Protection = "Off"; Protectors = @("Password", "RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "Activate" }
        @{ Type = "OperatingSystem"; Status = "FullyEncrypted"; Protection = "Off"; Protectors = @("Tpm"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "Suspended" }
        @{ Type = "OperatingSystem"; Status = "FullyEncrypted"; Protection = "Off"; Protectors = @("TpmPin", "RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "Suspended" }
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
        @{ Type = "Data"; Status = "FullyEncrypted"; Protection = "Off"; Protectors = @("ExternalKey"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "Activate" }
        @{ Type = "Data"; Status = "FullyEncrypted"; Protection = "Off"; Protectors = @("RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Expected = "Suspended" }
        @{ Type = "Data"; Status = "FullyDecrypted"; Protection = "Off"; Protectors = @(); Lock = "Unlocked"; Drive = "Removable"; Expected = "Skip" }
        # F3: locked with protection On, so only the lock test can refuse it
        @{ Type = "Data"; Status = "FullyEncrypted"; Protection = "On"; Protectors = @("RecoveryPassword"); Lock = "Locked"; Drive = "Fixed"; Expected = "Refuse" }
        # N2: the hardware test status decides between waiting for the restart, failing and starting the test again
        # G1, D8: Windows removes every key protector when the hardware test fails, so the status is read before the protectors
        @{ Type = "OperatingSystem"; Status = "FullyDecrypted"; Protection = "Off"; Protectors = @(); Lock = "Unlocked"; Drive = "Fixed"; Test = "Failed"; Expected = "HardwareTestFailed" }
        # D8: the failed status clears at the next restart; the marker an earlier run left remembers that the test was started
        @{ Type = "OperatingSystem"; Status = "FullyDecrypted"; Protection = "Off"; Protectors = @(); Lock = "Unlocked"; Drive = "Fixed"; Test = "None"; Marker = $true; Expected = "HardwareTestFailed" }
        @{ Type = "OperatingSystem"; Status = "FullyDecrypted"; Protection = "Off"; Protectors = @(); Lock = "Unlocked"; Drive = "Fixed"; Test = "None"; Marker = $false; Expected = "Encrypt" }
        @{ Type = "OperatingSystem"; Status = "FullyDecrypted"; Protection = "Off"; Protectors = @("RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Test = "None"; Marker = $true; Expected = "Encrypt" }
        @{ Type = "OperatingSystem"; Status = "FullyDecrypted"; Protection = "Off"; Protectors = @("Tpm", "RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Test = "Pending"; Marker = $true; Expected = "PendingRestart" }
        @{ Type = "OperatingSystem"; Status = "EncryptionInProgress"; Protection = "On"; Protectors = @("Tpm", "RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Test = "None"; Marker = $true; Expected = "InProgress" }
        @{ Type = "Data"; Status = "FullyDecrypted"; Protection = "Off"; Protectors = @(); Lock = "Unlocked"; Drive = "Fixed"; Test = "None"; Marker = $true; Expected = "Encrypt" }
        @{ Type = "OperatingSystem"; Status = "FullyDecrypted"; Protection = "Off"; Protectors = @("TpmPin", "RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Test = "None"; Expected = "Encrypt" }
        @{ Type = "OperatingSystem"; Status = "FullyDecrypted"; Protection = "Off"; Protectors = @("Tpm", "RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Test = "Unknown"; Expected = "PendingRestart" }
        @{ Type = "OperatingSystem"; Status = "FullyEncrypted"; Protection = "On"; Protectors = @("Tpm", "RecoveryPassword"); Lock = "Unlocked"; Drive = "Fixed"; Test = "Failed"; Expected = "Compliant" }
    ) {
        # The hardware test status is Pending unless the row names one
        $HardwareTest = "Pending"
        If ($null -ne (Get-Variable -Name Test -Scope Local -ErrorAction SilentlyContinue)) { $HardwareTest = $Test }
        # No hardware test marker unless the row names one (D8)
        $Started = $false
        If ($null -ne (Get-Variable -Name Marker -Scope Local -ErrorAction SilentlyContinue)) { $Started = $Marker }
        $Volume = [PSCustomObject]@{ MountPoint = "C:"; VolumeType = $Type; VolumeStatus = $Status; ProtectionStatus = $Protection; LockStatus = $Lock; EncryptionPercentage = 0; AutoUnlockEnabled = $false; DriveType = $Drive; HardwareTest = $HardwareTest; HardwareTestError = "0x00000000"; Protectors = @($Protectors | ForEach-Object { [PSCustomObject]@{ Type = $_; Id = "{X}" } }) }
        Get-OZOVolumeAction -Volume $Volume -HardwareTestStarted $Started | Should -BeExactly $Expected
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
        @($Snapshot[0].Protectors | ForEach-Object { $_.Id }) | Should -Be @("{TPM-C-1}", "{RECOVERYPASSWORD-C-2}")
        ($Snapshot | ConvertTo-Json -Depth 5) | Should -Not -Match $script:OZORecoveryPasswordPattern
    }
    It "reads through Win32_EncryptableVolume only: no recovery password ever enters PowerShell (N1)" {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume), (New-OZOVolume -MountPoint "D:" -Type Data -Protectors @("RecoveryPassword", "RecoveryPassword", "ExternalKey") -AutoUnlock)))
        @(Get-OZOBitLockerVolume).Count | Should -Be 2
        @((Get-OZOFakeMachineState).SecretReads) | Should -BeNullOrEmpty
        Get-OZOCallList | Should -BeNullOrEmpty -Because "reading changes nothing"
    }
    It "reports <Status>, protection <Protection>, lock <Lock> and hardware test <Test> as Windows' numbers mean them (N1, N2)" -ForEach @(
        @{ Status = "FullyDecrypted"; Protection = "Off"; Lock = "Unlocked"; Test = "Pending"; Type = "OperatingSystem" }
        @{ Status = "FullyDecrypted"; Protection = "Off"; Lock = "Unlocked"; Test = "Failed"; Type = "OperatingSystem" }
        @{ Status = "FullyEncrypted"; Protection = "On"; Lock = "Unlocked"; Test = "None"; Type = "OperatingSystem" }
        @{ Status = "EncryptionInProgress"; Protection = "Off"; Lock = "Unlocked"; Test = "None"; Type = "OperatingSystem" }
        @{ Status = "DecryptionInProgress"; Protection = "Off"; Lock = "Unlocked"; Test = "None"; Type = "OperatingSystem" }
        @{ Status = "EncryptionSuspended"; Protection = "Off"; Lock = "Unlocked"; Test = "None"; Type = "OperatingSystem" }
        @{ Status = "DecryptionSuspended"; Protection = "Off"; Lock = "Unlocked"; Test = "None"; Type = "OperatingSystem" }
        @{ Status = "FullyEncryptedWipeInProgress"; Protection = "On"; Lock = "Unlocked"; Test = "None"; Type = "OperatingSystem" }
        @{ Status = "FullyEncryptedWipeSuspended"; Protection = "On"; Lock = "Unlocked"; Test = "None"; Type = "OperatingSystem" }
        @{ Status = ""; Protection = "Unknown"; Lock = "Locked"; Test = "None"; Type = "Data" }
    ) {
        # The operating system volume is on the System32 drive (C: here), as Windows decides it; a data volume is D:
        # A failed hardware test leaves no key protectors (G1)
        $Protectors = @("Tpm", "RecoveryPassword")
        If ($Test -eq "Failed") { $Protectors = @() }
        $Volumes = @((New-OZOVolume -MountPoint "C:" -Type $Type -Status $Status -Protection $Protection -Lock $Lock -HardwareTest $Test -Protectors $Protectors))
        If ($Type -eq "Data") { $Volumes = @((New-OZOVolume), (New-OZOVolume -MountPoint "D:" -Type $Type -Status $Status -Protection $Protection -Lock $Lock -HardwareTest $Test)) }
        $Volume = $Volumes[-1]
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine -Volume $Volumes)
        $Snapshot = @(Get-OZOBitLockerVolume | Where-Object { $_.MountPoint -eq $Volume.MountPoint })[0]
        $Snapshot.VolumeType | Should -BeExactly $Type
        $Snapshot.VolumeStatus | Should -BeExactly $Status
        $Snapshot.ProtectionStatus | Should -BeExactly $Protection
        $Snapshot.LockStatus | Should -BeExactly $Lock
        $Snapshot.HardwareTest | Should -BeExactly $Test
    }
    It "reports the operating system volume by the System32 drive, data volumes' auto-unlock, and an unreadable hardware test as Unknown (N1, N2)" {
        $Machine = New-OZOFakeMachine -Volume @((New-OZOVolume), (New-OZOVolume -MountPoint "D:" -Type Data -Protectors @("RecoveryPassword", "ExternalKey") -AutoUnlock), (New-OZOVolume -MountPoint "E:" -Type Data -Protectors @("RecoveryPassword")))
        $Machine.Fail["Invoke-CimMethod-GetHardwareTestStatus"] = @("*")
        Set-OZOFakeMachine -Machine $Machine
        $Snapshots = @(Get-OZOBitLockerVolume)
        @($Snapshots | ForEach-Object { $_.VolumeType }) | Should -Be @("OperatingSystem", "Data", "Data")
        @($Snapshots | ForEach-Object { $_.AutoUnlockEnabled }) | Should -Be @($false, $true, $false)
        $Snapshots[0].HardwareTest | Should -BeExactly "Unknown"
        $Snapshots[0].EncryptionPercentage | Should -Be 100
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
            @(Invoke-CimMethod -InputObject @(Get-CimInstance -Namespace "root\CIMV2\Security\MicrosoftVolumeEncryption" -ClassName "Win32_EncryptableVolume")[0] -MethodName "GetLockStatus").Count | Should -Be 0 -Because "positive control: Invoke-CimMethod goes blind under a global -WhatIf, as the real one does"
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
    It "positive control: a recovery password printed on the warning stream by a call the wrapper makes is caught by the capture below (G6)" {
        $Machine = New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyEncrypted -Protection Off -Protectors @("Tpm")))
        $Machine.PrintRecoveryPassword = $true
        Set-OZOFakeMachine -Machine $Machine
        $Streams = @(Add-OZORecoveryPassword -MountPoint "C:" *>&1)
        ($Streams | ForEach-Object { [String]$_ }) -join "`n" | Should -Match $script:OZORecoveryPasswordPattern
    }
    It "<Name> writes no recovery password to any stream or event: the CIM route prints none, unlike the BitLocker module's commands (MF7, H1, G6)" -ForEach @(
        @{ Name = "Add-OZORecoveryPassword"; Status = "FullyEncrypted"; Protectors = @("Tpm"); Call = { Add-OZORecoveryPassword -MountPoint "C:" } }
        @{ Name = "Enable-OZOBitLocker"; Status = "FullyDecrypted"; Protectors = @("RecoveryPassword"); Call = { Enable-OZOBitLocker -MountPoint "C:" } }
    ) {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status $Status -Protection Off -Protectors $Protectors)))
        $Streams = @(& $Call *>&1)
        Get-OZOCallList | Should -Not -BeNullOrEmpty -Because "the wrapper made its change (a recovery password exists on the volume)"
        ($Streams | ForEach-Object { [String]$_ }) -join "`n" | Should -Not -Match $script:OZORecoveryPasswordPattern
        $Streams[-1] | Should -Be "Done"
        Get-OZOEventText | Should -Not -Match $script:OZORecoveryPasswordPattern
    }
    It "<Name> never lets a recovery password into PowerShell (N1)" -ForEach @(
        @{ Name = "Add-OZORecoveryPassword"; Volume = @{ Protectors = @("Tpm") }; Call = { Add-OZORecoveryPassword -MountPoint "C:" } }
        @{ Name = "Backup-OZORecoveryPassword"; Volume = @{}; Call = { Backup-OZORecoveryPassword -MountPoint "C:" } }
        @{ Name = "Add-OZOTpmProtector"; Volume = @{ Protectors = @("RecoveryPassword") }; Call = { Add-OZOTpmProtector -MountPoint "C:" } }
        @{ Name = "Remove-OZOKeyProtector"; Volume = @{ Status = "FullyDecrypted"; Protection = "Off" }; Call = { Remove-OZOKeyProtector -MountPoint "C:" -KeyProtectorId "{TPM-C-1}" } }
        @{ Name = "Enable-OZOBitLocker"; Volume = @{ Status = "FullyDecrypted"; Protection = "Off"; Protectors = @("RecoveryPassword") }; Call = { Enable-OZOBitLocker -MountPoint "C:" } }
        @{ Name = "Resume-OZOBitLocker"; Volume = @{ Protection = "Off" }; Call = { Resume-OZOBitLocker -MountPoint "C:" } }
        @{ Name = "Enable-OZOAutoUnlock"; Volume = @{ MountPoint = "C:"; Type = "Data"; Protectors = @("RecoveryPassword") }; Call = { Enable-OZOAutoUnlock -MountPoint "C:" } }
    ) {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume @Volume)))
        & $Call | Should -Be "Done"
        Get-OZOCallList | Should -Not -BeNullOrEmpty -Because "positive control: the change ran"
        @((Get-OZOFakeMachineState).SecretReads) | Should -BeNullOrEmpty
    }
    It "Enable-OZOBitLocker adds a TPM protector only when the volume has no TPM-type protector, then starts encryption after the hardware test (N2)" -ForEach @(
        @{ Protectors = @("RecoveryPassword"); Expected = @("Invoke-CimMethod C: ProtectKeyWithTPM", "Invoke-CimMethod C: EncryptAfterHardwareTest") }
        @{ Protectors = @("TpmPin", "RecoveryPassword"); Expected = @("Invoke-CimMethod C: EncryptAfterHardwareTest") }
    ) {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors $Protectors -HardwareTest None)))
        Enable-OZOBitLocker -MountPoint "C:" | Should -Be "Done"
        Get-OZOCallList | Should -Be $Expected
        (Get-OZOFakeMachineState).Volumes[0].HardwareTest | Should -Be "Pending"
    }
    It "Enable-OZOBitLocker records the hardware test marker for the volume once the test is started (D8)" {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @("RecoveryPassword") -HardwareTest None)))
        Enable-OZOBitLocker -MountPoint "C:" | Should -Be "Done"
        $State = Get-OZOFakeMachineState
        $State.Marker.MountPoint | Should -BeExactly "C:"
        $State.Marker.Started | Should -Match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$'
        @($State.MarkerCalls) | Should -Be @("Set C:")
    }
    It "Enable-OZOBitLocker records no marker under -WhatIf, nor when EncryptAfterHardwareTest fails (D8)" {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @("RecoveryPassword") -HardwareTest None)))
        Enable-OZOBitLocker -MountPoint "C:" -WhatIf | Should -Be "Skipped"
        $Machine = New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @("RecoveryPassword") -HardwareTest None))
        $Machine.Fail["Invoke-CimMethod-EncryptAfterHardwareTest"] = @("C:")
        Set-OZOFakeMachine -Machine $Machine
        Enable-OZOBitLocker -MountPoint "C:" | Should -Be "Failed"
        @((Get-OZOFakeMachineState).MarkerCalls) | Should -BeNullOrEmpty
    }
    It "Enable-OZOBitLocker warns and still returns Done when the marker can't be written (D8)" {
        $Machine = New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @("RecoveryPassword") -HardwareTest None))
        $Machine.Throw["Set-OZOHardwareTestMarker"] = $true
        Set-OZOFakeMachine -Machine $Machine
        Enable-OZOBitLocker -MountPoint "C:" | Should -Be "Done"
        Get-OZOCallList | Should -Contain "Invoke-CimMethod C: EncryptAfterHardwareTest"
        Get-OZOEventText | Should -Match "1001 .*Unable to record that the BitLocker hardware test was started on C:"
    }
    It "the fake machine reports a failed hardware test only as Windows does: no key protectors left, FullyDecrypted, operating system volume (G1)" {
        { New-OZOVolume -Status FullyDecrypted -Protection Off -HardwareTest Failed } | Should -Throw "FAKE GUARD*"
        { New-OZOVolume -HardwareTest Failed -Protectors @() } | Should -Throw "FAKE GUARD*"
        (New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @() -HardwareTest Failed).HardwareTest | Should -Be "Failed"
        $Machine = Invoke-OZOFakeRestart -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @("Tpm", "RecoveryPassword")))) -HardwareTest Fail
        @($Machine.Volumes[0].KeyProtector).Count | Should -Be 0
        $Machine.Volumes[0].HardwareTest | Should -Be "Failed"
        (Invoke-OZOFakeRestart -Machine $Machine).Volumes[0].HardwareTest | Should -Be "None" -Because "the failed status clears at the next restart"
    }
    It "in-process tests use the fake marker helpers, never the registry (D8 test safety)" {
        (Get-Command -Name Get-OZOHardwareTestMarker).ScriptBlock.ToString() | Should -Match "Get-FakeBLMarker"
        (Get-Command -Name Set-OZOHardwareTestMarker).ScriptBlock.ToString() | Should -Match "Set-FakeBLMarker"
        (Get-Command -Name Remove-OZOHardwareTestMarker).ScriptBlock.ToString() | Should -Match "Remove-FakeBLMarker"
    }
    It "Get-OZOSkipResult tells -WhatIf (Skipped) from a No at a -Confirm prompt (Declined) (N3)" {
        Get-OZOSkipResult -Reason ([System.Management.Automation.ShouldProcessReason]::WhatIf) | Should -BeExactly "Skipped"
        Get-OZOSkipResult -Reason ([System.Management.Automation.ShouldProcessReason]::None) | Should -BeExactly "Declined"
    }
    It "Add-OZORecoveryPassword returns Failed and logs the error when the BitLocker command fails (MF8)" {
        $Machine = New-OZOFakeMachine
        $Machine.Fail["Invoke-CimMethod-ProtectKeyWithNumericalPassword"] = @("C:")
        Set-OZOFakeMachine -Machine $Machine
        Add-OZORecoveryPassword -MountPoint "C:" | Should -Be "Failed"
        Get-OZOEventText | Should -Match "1002 .*Error adding a recovery password protector to C:\. Win32_EncryptableVolume\.ProtectKeyWithNumericalPassword returned 0x80310000"
    }
    It "Backup-OZORecoveryPassword backs up every recovery password, returns Failed when any fails, and still tries the rest (MF8, SF2)" {
        $Machine = New-OZOFakeMachine -Volume @((New-OZOVolume -Protectors @("Tpm", "RecoveryPassword", "RecoveryPassword")))
        $Machine.Fail["Invoke-CimMethod-BackupRecoveryInformationToActiveDirectory"] = @("{RECOVERYPASSWORD-C-2}")
        Set-OZOFakeMachine -Machine $Machine
        Backup-OZORecoveryPassword -MountPoint "C:" | Should -Be "Failed"
        Get-OZOCallList | Should -Be @("Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {RECOVERYPASSWORD-C-2}", "Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {RECOVERYPASSWORD-C-3}")
        Get-OZOEventText | Should -Match "1002 .*Error backing up recovery password protector \{RECOVERYPASSWORD-C-2\} for C: to AD\. Win32_EncryptableVolume\.BackupRecoveryInformationToActiveDirectory returned 0x80310000"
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
        $Machine.Fail["Invoke-CimMethod-DeleteKeyProtector"] = @("*")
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
        Get-OZOCallList | Should -Be @("Invoke-CimMethod C: ProtectKeyWithNumericalPassword", "Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {ADDED-1}", "Invoke-CimMethod C: ProtectKeyWithTPM")
    }
    It "keeps a TPM+PIN protector: adds nothing TPM-related" {
        $Snapshot = ConvertTo-OZOSnapshot -Arguments @{ Protectors = @("TpmPin") }
        Repair-OZOVolumeProtector -Volume $Snapshot | Should -Be "Done"
        Get-OZOCallList | Should -Be @("Invoke-CimMethod C: ProtectKeyWithNumericalPassword", "Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {ADDED-1}")
    }
    It "stops after a failed backup: no TPM protector is added" {
        $Snapshot = ConvertTo-OZOSnapshot -Arguments @{ Protectors = @("RecoveryPassword") }
        $Machine = Get-OZOFakeMachineState
        $Machine.Fail["Invoke-CimMethod-BackupRecoveryInformationToActiveDirectory"] = @("*")
        Set-OZOFakeMachine -Machine $Machine
        Repair-OZOVolumeProtector -Volume $Snapshot | Should -Be "Failed"
        Get-OZOCallList | Should -Not -Contain "Invoke-CimMethod C: ProtectKeyWithTPM"
    }
    It "under -WhatIf changes nothing and reports Skipped" {
        $Snapshot = ConvertTo-OZOSnapshot -Arguments @{ Protectors = @() ; Protection = "Off" }
        $WhatIfPreference = $true
        Repair-OZOVolumeProtector -Volume $Snapshot | Should -Be "Skipped"
        $WhatIfPreference = $false
        Get-OZOCallList | Should -BeNullOrEmpty
    }
}

Describe "Invoke-OZOVolumeAction: a step declined at a -Confirm prompt stops that volume's later steps (N3, D6)" {
    It "<Name>" -ForEach @(
        @{ Name = "Encrypt, OS: recovery password declined, so no backup, no TPM protector, no encryption"; Declined = "Add-OZORecoveryPassword"; Volume = @{ Status = "FullyDecrypted"; Protection = "Off"; Protectors = @() }; Action = "Encrypt" }
        @{ Name = "Encrypt, data: recovery password declined, so no Encrypt and no auto-unlock"; Declined = "Add-OZORecoveryPassword"; Volume = @{ MountPoint = "D:"; Type = "Data"; Status = "FullyDecrypted"; Protection = "Off"; Protectors = @() }; Action = "Encrypt" }
        @{ Name = "Encrypt, OS: backup declined, so the stray TPM protector stays and nothing is enabled"; Declined = "Backup-OZORecoveryPassword"; Volume = @{ Status = "FullyDecrypted"; Protection = "Off"; Protectors = @("Tpm", "Password") }; Action = "Encrypt" }
        @{ Name = "Encrypt, OS: removing the stray TPM protector declined, so nothing is enabled"; Declined = "Remove-OZOKeyProtector"; Volume = @{ Status = "FullyDecrypted"; Protection = "Off"; Protectors = @("Tpm") }; Action = "Encrypt" }
        @{ Name = "Encrypt, data: Encrypt declined, so no auto-unlock"; Declined = "Start-OZOConversion"; Volume = @{ MountPoint = "D:"; Type = "Data"; Status = "FullyDecrypted"; Protection = "Off"; Protectors = @("RecoveryPassword") }; Action = "Encrypt" }
        @{ Name = "ResumeEncryption: backup declined, so encryption isn't resumed"; Declined = "Backup-OZORecoveryPassword"; Volume = @{ Status = "EncryptionSuspended"; Protection = "Off" }; Action = "ResumeEncryption" }
        @{ Name = "FixProtectors: recovery password declined, so no TPM protector"; Declined = "Add-OZORecoveryPassword"; Volume = @{ Protectors = @("Password") }; Action = "FixProtectors" }
        @{ Name = "FixProtectors, OS: TPM protector declined, so the volume stops with the warning (G2, A3)"; Declined = "Add-OZOTpmProtector"; Volume = @{ Protectors = @("RecoveryPassword") }; Action = "FixProtectors" }
        @{ Name = "FixProtectors, data: auto-unlock declined, so the volume stops with the warning (G2, A10)"; Declined = "Enable-OZOAutoUnlock"; Volume = @{ MountPoint = "D:"; Type = "Data"; Protectors = @("Password") }; Action = "FixProtectors" }
        @{ Name = "Activate, data: protection declined, so no auto-unlock"; Declined = "Resume-OZOBitLocker"; Volume = @{ MountPoint = "D:"; Type = "Data"; Protection = "Off"; Protectors = @() }; Action = "Activate" }
    ) {
        $Snapshot = ConvertTo-OZOSnapshot -Arguments $Volume
        Mock $Declined { "Declined" }
        Invoke-OZOVolumeAction -Volume $Snapshot -Action $Action | Should -Be "Done"
        Should -Invoke $Declined -Times 1 -Exactly
        $After = @(Get-OZOCallList)
        # Nothing after the declined step ran; the steps before it may have
        @($After | Where-Object { $_ -match "EncryptAfterHardwareTest|ProtectKeyWithTPM| Encrypt$|ResumeConversion|EnableAutoUnlock|ProtectKeyWithExternalKey" }) | Should -BeNullOrEmpty
        If ($Declined -eq "Add-OZORecoveryPassword") { $After | Should -BeNullOrEmpty }
        If ($Declined -eq "Backup-OZORecoveryPassword") { @($After | Where-Object { $_ -like "*DeleteKeyProtector*" }) | Should -BeNullOrEmpty }
        Get-OZOEventText | Should -Match ("1001 .*Stopped changing " + $Snapshot.MountPoint + ", because a step was declined")
    }
}

Describe "Invoke-OZOVolumeAction: a failed hardware test (D8, H4)" {
    # Windows documents that a failed test removes every protector, so the fake machine can't hold a recovery password with a Failed status (FAKE GUARD); the snapshot is edited by hand here to reach the backup branch. The lab decides whether the state is real.
    It "HardwareTestFailed (<Test>) with a recovery password left backs it up, changes nothing else, and returns Failed" -ForEach @(
        @{ Test = "Failed"; Message = "1002 .*C: failed the BitLocker hardware test" }
        @{ Test = "None"; Message = "1002 .*C: most likely failed the BitLocker hardware test" }
    ) {
        $Snapshot = ConvertTo-OZOSnapshot -Arguments @{ Status = "FullyDecrypted"; Protection = "Off"; Protectors = @("RecoveryPassword"); HardwareTest = "None" }
        $Snapshot.HardwareTest = $Test
        Invoke-OZOVolumeAction -Volume $Snapshot -Action "HardwareTestFailed" | Should -Be "Failed"
        Get-OZOCallList | Should -Be @("Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {RECOVERYPASSWORD-C-1}")
        Get-OZOEventText | Should -Match $Message
    }
    It "HardwareTestFailed with no protector left backs up nothing and returns Failed (guard)" {
        $Snapshot = ConvertTo-OZOSnapshot -Arguments @{ Status = "FullyDecrypted"; Protection = "Off"; Protectors = @(); HardwareTest = "Failed" }
        Invoke-OZOVolumeAction -Volume $Snapshot -Action "HardwareTestFailed" | Should -Be "Failed"
        Get-OZOCallList | Should -BeNullOrEmpty
    }
}

Describe "Invoke-OZOEnableBitLocker: the restart's outcome (F4, D5)" {
    BeforeEach {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Status FullyDecrypted -Protection Off -Protectors @())))
        Mock Import-OZOBitLockerModule { $true }
        Mock Get-OZORSoPXml { return , (New-Object -TypeName System.Xml.XmlDocument) }
        Mock Test-OZOGPOApplied { $true }
        Mock Test-OZOSecureBoot { $true }
        Mock Test-OZOTpm { $true }
    }
    It "exits <Expected> when the restart returns <Outcome>" -ForEach @(
        @{ Outcome = "Done"; Expected = 0 }
        @{ Outcome = "Failed"; Expected = 1 }
        @{ Outcome = "Declined"; Expected = 3010 }
    ) {
        Mock Restart-OZOComputer { $Outcome }
        Invoke-OZOEnableBitLocker -GPOName "OZO BitLocker" -Restart $true -SkipSecureBootCheck $false | Should -Be $Expected
        Should -Invoke Restart-OZOComputer -Times 1 -Exactly
    }
    It "exits 3010 without asking for a restart when -Restart isn't given" {
        Mock Restart-OZOComputer { "Done" }
        Invoke-OZOEnableBitLocker -GPOName "OZO BitLocker" -Restart $false -SkipSecureBootCheck $false | Should -Be 3010
        Should -Invoke Restart-OZOComputer -Times 0 -Exactly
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
        $Arguments = Get-OZORelaunchArgument -ScriptPath "C:\x.ps1" -BoundParameters @{ GPOName = "G"; Restart = [Switch]$true; SkipSecureBootCheck = [Switch]$true; RetryHardwareTest = [Switch]$true; WhatIf = [Switch]$true; Confirm = [Switch]$false; Verbose = [Switch]$true; Debug = [Switch]$true } -HostArgument @("powershell.exe")
        $Arguments | Should -BeExactly '-NoProfile -ExecutionPolicy Bypass -File "C:\x.ps1" -GPOName "G" -Restart -SkipSecureBootCheck -RetryHardwareTest -WhatIf -Verbose -Debug'
    }
    It "passes on -NonInteractive only when the host was started with it (<Given>)" -ForEach @(@{ Given = "-NonInteractive"; Expected = $true }, @{ Given = "-noni"; Expected = $true }, @{ Given = "-NoProfile"; Expected = $false }) {
        (Get-OZORelaunchArgument -ScriptPath "C:\x.ps1" -BoundParameters @{ GPOName = "G" } -HostArgument @("powershell.exe", $Given)) -match ' -NonInteractive ' | Should -Be $Expected
    }
}

Describe "The hardware test marker's registry helpers (D8)" {
    BeforeAll {
        # The real helpers, for this block only; every registry cmdlet they call is mocked, so nothing reaches the real HKLM
        . (Get-OZOFunctionScriptBlock -Path $script:OZOScriptPath -Name @("Get-OZOHardwareTestMarker", "Set-OZOHardwareTestMarker", "Remove-OZOHardwareTestMarker"))
        $script:MarkerKey = "HKLM:\SOFTWARE\OneZeroOne\OZO-AD-Windows-Enable-BitLocker"
    }
    BeforeEach {
        Mock Test-Path { $true }
        Mock Get-ItemProperty { [PSCustomObject]@{ HardwareTestVolume = "C:"; HardwareTestStarted = "2026-12-13T10:00:00Z" } }
        Mock New-Item { }
        Mock New-ItemProperty { }
        Mock Remove-ItemProperty { }
    }
    It "the real helpers are loaded here (canary)" {
        (Get-Command -Name Get-OZOHardwareTestMarker).ScriptBlock.ToString() | Should -Not -Match "FakeBL"
    }
    It "Get-OZOHardwareTestMarker returns the volume and the start time from the script's key" {
        $Marker = Get-OZOHardwareTestMarker
        $Marker.MountPoint | Should -BeExactly "C:"
        $Marker.Started | Should -BeExactly "2026-12-13T10:00:00Z"
        Should -Invoke Get-ItemProperty -Times 1 -Exactly -ParameterFilter { $LiteralPath -eq $script:MarkerKey }
    }
    It "Get-OZOHardwareTestMarker returns nothing when the key or the volume value is missing" {
        Mock Test-Path { $false }
        Get-OZOHardwareTestMarker | Should -BeNullOrEmpty
        Should -Invoke Get-ItemProperty -Times 0 -Exactly
        Mock Test-Path { $true }
        Mock Get-ItemProperty { [PSCustomObject]@{ Other = 1 } }
        Get-OZOHardwareTestMarker | Should -BeNullOrEmpty
    }
    It "Get-OZOHardwareTestMarker returns nothing when the volume value is empty (H3)" {
        Mock Get-ItemProperty { [PSCustomObject]@{ HardwareTestVolume = ""; HardwareTestStarted = "2026-12-13T10:00:00Z" } }
        Get-OZOHardwareTestMarker | Should -BeNullOrEmpty
    }
    It "Get-OZOHardwareTestMarker throws when the key can't be read" {
        Mock Get-ItemProperty { throw [System.Security.SecurityException]::new("Requested registry access is not allowed.") }
        { Get-OZOHardwareTestMarker -ErrorAction Stop } | Should -Throw "*not allowed*"
    }
    It "Set-OZOHardwareTestMarker creates the key only when it's missing (New-Item -Force on an existing key would wipe its values), then writes the volume and the UTC start time" {
        Mock Test-Path { $false }
        Set-OZOHardwareTestMarker -MountPoint "C:"
        Should -Invoke New-Item -Times 1 -Exactly -ParameterFilter { $Path -eq $script:MarkerKey -and $Force -eq $true }
        Should -Invoke New-ItemProperty -Times 1 -Exactly -ParameterFilter { $LiteralPath -eq $script:MarkerKey -and $Name -eq "HardwareTestVolume" -and $Value -eq "C:" -and $PropertyType -eq "String" }
        Should -Invoke New-ItemProperty -Times 1 -Exactly -ParameterFilter { $LiteralPath -eq $script:MarkerKey -and $Name -eq "HardwareTestStarted" -and $Value -match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$' }
        Mock Test-Path { $true }
        Set-OZOHardwareTestMarker -MountPoint "C:"
        Should -Invoke New-Item -Times 1 -Exactly
    }
    It "Set-OZOHardwareTestMarker writes the start time in UTC, not local time (H2; can't tell on a computer whose time zone is UTC)" {
        Mock New-ItemProperty { $script:Written = $Value } -ParameterFilter { $Name -eq "HardwareTestStarted" }
        $script:Written = $null
        Set-OZOHardwareTestMarker -MountPoint "C:"
        $Parsed = [DateTime]::ParseExact([String]$script:Written, "yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
        [Math]::Abs(($Parsed - [DateTime]::UtcNow).TotalMinutes) | Should -BeLessThan 5
    }
    It "Set-OZOHardwareTestMarker and Remove-OZOHardwareTestMarker change nothing under -WhatIf" {
        Set-OZOHardwareTestMarker -MountPoint "C:" -WhatIf
        Remove-OZOHardwareTestMarker -WhatIf
        Should -Invoke New-Item -Times 0 -Exactly
        Should -Invoke New-ItemProperty -Times 0 -Exactly
        Should -Invoke Remove-ItemProperty -Times 0 -Exactly
    }
    It "Remove-OZOHardwareTestMarker removes only the marker's values that exist, by literal name" {
        Remove-OZOHardwareTestMarker
        Should -Invoke Remove-ItemProperty -Times 2 -Exactly -ParameterFilter { $LiteralPath -eq $script:MarkerKey }
        Should -Invoke Remove-ItemProperty -Times 1 -Exactly -ParameterFilter { $Name -eq "HardwareTestVolume" }
        Should -Invoke Remove-ItemProperty -Times 1 -Exactly -ParameterFilter { $Name -eq "HardwareTestStarted" }
        Mock Get-ItemProperty { [PSCustomObject]@{ HardwareTestStarted = "x" } }
        Remove-OZOHardwareTestMarker
        Should -Invoke Remove-ItemProperty -Times 3 -Exactly
        Mock Test-Path { $false }
        Remove-OZOHardwareTestMarker
        Should -Invoke Remove-ItemProperty -Times 3 -Exactly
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
        Mock Import-Module { throw "Fake: module not found." } -ParameterFilter { $Name -like "*\TrustedPlatformModule" }
        Mock Import-Module { } -ParameterFilter { $Name -notlike "*\TrustedPlatformModule" }
        Import-OZOBitLockerModule | Should -BeFalse
        Get-OZOEventText | Should -Match "1002 .*Error importing the TrustedPlatformModule module"
    }
    It "imports with -WhatIf off, globally too, and restores the global preference (MF4)" {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine)
        $script:SeenWhatIf = @()
        Mock Import-Module { $script:SeenWhatIf += [Boolean]$global:WhatIfPreference }
        $Saved = $global:WhatIfPreference
        Try {
            $global:WhatIfPreference = $true
            Import-OZOBitLockerModule | Should -BeTrue
            $global:WhatIfPreference | Should -BeTrue
        } Finally {
            $global:WhatIfPreference = $Saved
        }
        $script:SeenWhatIf | Should -Be @($false, $false, $false, $false, $false)
    }
    It "L3: imports with confirmation off, so a -Confirm run doesn't ask about each alias the modules set (the AD lab's console showed a Set Alias prompt for each CimCmdlets alias first)" {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine)
        $script:SeenConfirm = @()
        Mock Import-Module { $script:SeenConfirm += [String]$ConfirmPreference }
        # The caller's preference, as -Confirm on the script sets it
        $ConfirmPreference = "Low"
        Import-OZOBitLockerModule | Should -BeTrue
        $script:SeenConfirm | Should -Be @("None", "None", "None", "None", "None")
        $ConfirmPreference | Should -Be "Low"
    }
    It "imports CimCmdlets, BitLocker, TrustedPlatformModule, SecureBoot and Storage by full path from System32, never through PSModulePath (N4; L2: CimCmdlets loaded here, with -WhatIf off, prints no What if lines for its aliases)" {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine)
        $script:SeenName = @()
        Mock Import-Module { $script:SeenName += [String]$Name }
        Import-OZOBitLockerModule | Should -BeTrue
        $Root = Join-Path -Path ([Environment]::SystemDirectory) -ChildPath "WindowsPowerShell\v1.0\Modules"
        $script:SeenName | Should -Be @("CimCmdlets", "BitLocker", "TrustedPlatformModule", "SecureBoot", "Storage" | ForEach-Object { Join-Path -Path $Root -ChildPath $_ })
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

Describe "The change wrappers answer a No at a -Confirm prompt with Declined (N3, G2)" {
    # A real ShouldProcess decline can't be faked in-process, so each call runs in a child powershell.exe with -Confirm and its answers on stdin (Invoke-OZOWrapperChild).
    # Extra Yes answers follow the No, so a wrapper that carried on after the No would make a change, and the call list would show it.
    # The answers are matched to the prompts by order alone. A missing or extra prompt shifts them and turns the result or call list red (never falsely green), so a wrapper that gains or loses a prompt must update its answer list.
    It "<Call> returns Declined and changes nothing" -ForEach @(
        @{ Call = 'Add-OZORecoveryPassword -MountPoint "C:"' }
        @{ Call = 'Backup-OZORecoveryPassword -MountPoint "C:"' }
        @{ Call = 'Add-OZOTpmProtector -MountPoint "C:"' }
        @{ Call = 'Remove-OZOKeyProtector -MountPoint "C:" -KeyProtectorId "{TPM-C-1}"' }
        @{ Call = 'Enable-OZOBitLocker -MountPoint "C:"' }
        @{ Call = 'Start-OZOConversion -MountPoint "C:" -Method "Encrypt"' }
        @{ Call = 'Resume-OZOBitLocker -MountPoint "C:"' }
        @{ Call = 'Enable-OZOAutoUnlock -MountPoint "C:"' }
        @{ Call = 'Restart-OZOComputer' }
    ) {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine)
        Invoke-OZOWrapperChild -Call $Call -Answer @("N", "Y", "Y", "Y") | Should -Be "Declined"
        Get-OZOCallList | Should -BeNullOrEmpty
        (Get-OZOFakeMachineState).MarkerCalls | Should -BeNullOrEmpty
    }
    It "positive control: the same child, answered Yes, makes the change and returns Done" {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Protectors @("Tpm"))))
        Invoke-OZOWrapperChild -Call 'Add-OZORecoveryPassword -MountPoint "C:"' -Answer @("Y") | Should -Be "Done"
        Get-OZOCallList | Should -Be @("Invoke-CimMethod C: ProtectKeyWithNumericalPassword")
    }
    It "Backup-OZORecoveryPassword returns Declined when one of two backups is declined, after backing up the other" {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Protectors @("Tpm", "RecoveryPassword", "RecoveryPassword"))))
        Invoke-OZOWrapperChild -Call 'Backup-OZORecoveryPassword -MountPoint "C:"' -Answer @("Y", "N", "Y") | Should -Be "Declined"
        Get-OZOCallList | Should -Be @("Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {RECOVERYPASSWORD-C-2}")
    }
}

Describe "Active Directory backup refused by Group Policy (S_FALSE) (G5)" {
    It "Backup-OZORecoveryPassword returns Failed and names Group Policy and the GPO as the likely cause" {
        $Machine = New-OZOFakeMachine
        $Machine.AdBackupForbidden = $true
        Set-OZOFakeMachine -Machine $Machine
        Backup-OZORecoveryPassword -MountPoint "C:" | Should -Be "Failed"
        Get-OZOCallList | Should -Be @("Invoke-CimMethod C: BackupRecoveryInformationToActiveDirectory {RECOVERYPASSWORD-C-2}")
        Get-OZOEventText | Should -Match ("1002 .*Error backing up recovery password protector \{RECOVERYPASSWORD-C-2\} for C: to AD\. " + [Regex]::Escape("Win32_EncryptableVolume.BackupRecoveryInformationToActiveDirectory returned 0x00000001 (S_FALSE): Group Policy doesn't permit storing BitLocker recovery information in Active Directory. The likely cause is the BitLocker GPO: check that it turns on backup of recovery information to AD DS for this drive type."))
    }
    It "Invoke-OZOVolumeMethod treats S_FALSE from any other method as an error without the Group Policy hint" {
        Mock Invoke-CimMethod { [PSCustomObject]@{ ReturnValue = [UInt32]1 } }
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine)
        { Invoke-OZOVolumeMethod -MountPoint "C:" -MethodName "EnableKeyProtectors" } | Should -Throw -ExpectedMessage "Win32_EncryptableVolume.EnableKeyProtectors returned 0x00000001."
    }
}

Describe "The fake CIM layer refuses what Windows refuses (G3, G4)" {
    BeforeEach {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine)
    }
    It "Get-CimInstance <Class> in namespace [<Namespace>] throws a FAKE GUARD" -ForEach @(
        @{ Class = "Win32_EncryptableVolume"; Namespace = "root\CIMV2" }
        @{ Class = "Win32_EncryptableVolume"; Namespace = "" }
        @{ Class = "Win32_EncryptableVolume"; Namespace = "root\CIMV2\Security\MicrosoftTpm" }
        @{ Class = "Win32_Tpm"; Namespace = "root\CIMV2" }
        @{ Class = "Win32_Tpm"; Namespace = "root\CIMV2\Security\MicrosoftVolumeEncryption" }
        @{ Class = "Win32_Volume"; Namespace = "root\CIMV2\Security\MicrosoftVolumeEncryption" }
    ) {
        $Call = @{ ClassName = $Class }
        If ($Namespace -ne "") { $Call["Namespace"] = $Namespace }
        { Get-CimInstance @Call } | Should -Throw -ExpectedMessage "FAKE GUARD*namespace*"
    }
    It "Get-CimInstance <Class> in namespace [<Namespace>] is accepted, in any letter case" -ForEach @(
        @{ Class = "Win32_EncryptableVolume"; Namespace = "root\CIMV2\Security\MicrosoftVolumeEncryption" }
        @{ Class = "Win32_EncryptableVolume"; Namespace = "ROOT\cimv2\security\microsoftvolumeencryption" }
        @{ Class = "Win32_Tpm"; Namespace = "root\CIMV2\Security\MicrosoftTpm" }
        @{ Class = "Win32_Volume"; Namespace = "root\cimv2" }
        @{ Class = "Win32_Volume"; Namespace = "" }
    ) {
        $Call = @{ ClassName = $Class }
        If ($Namespace -ne "") { $Call["Namespace"] = $Namespace }
        { $null = Get-CimInstance @Call } | Should -Not -Throw
    }
    It "Invoke-CimMethod <Method> with arguments [<Names>] throws a FAKE GUARD" -ForEach @(
        @{ Method = "EncryptAfterHardwareTest"; Arguments = @{ EncryptionMethd = [UInt32]0; EncryptionFlags = [UInt32]0 }; Names = "EncryptionMethd, EncryptionFlags" }
        @{ Method = "ProtectKeyWithNumericalPassword"; Arguments = @{ FriendlyName = $null; Password = $null }; Names = "FriendlyName, Password" }
        @{ Method = "ProtectKeyWithTPM"; Arguments = @{ FriendlyName = $null; PlatformValidationProfil = $null }; Names = "FriendlyName, PlatformValidationProfil" }
        @{ Method = "BackupRecoveryInformationToActiveDirectory"; Arguments = @{}; Names = "none, VolumeKeyProtectorID missing" }
        @{ Method = "BackupRecoveryInformationToActiveDirectory"; Arguments = @{ KeyProtectorID = "{RECOVERYPASSWORD-C-2}" }; Names = "KeyProtectorID" }
        @{ Method = "DeleteKeyProtector"; Arguments = @{}; Names = "none, VolumeKeyProtectorID missing" }
        @{ Method = "EnableAutoUnlock"; Arguments = @{}; Names = "none, VolumeKeyProtectorID missing" }
        @{ Method = "GetKeyProtectorType"; Arguments = @{}; Names = "none, VolumeKeyProtectorID missing" }
        @{ Method = "EnableKeyProtectors"; Arguments = @{ Force = $true }; Names = "Force" }
        @{ Method = "GetLockStatus"; Arguments = @{ VolumeKeyProtectorID = "{TPM-C-1}" }; Names = "VolumeKeyProtectorID" }
    ) {
        $Volume = @(Get-CimInstance -Namespace "root\CIMV2\Security\MicrosoftVolumeEncryption" -ClassName "Win32_EncryptableVolume")[0]
        { Invoke-CimMethod -InputObject $Volume -MethodName $Method -Arguments $Arguments -WhatIf:$false -Confirm:$false } | Should -Throw -ExpectedMessage "FAKE GUARD*argument*"
        Get-OZOCallList | Should -BeNullOrEmpty
    }
    It "Invoke-CimMethod accepts every argument set the script passes" {
        $Volume = @(Get-CimInstance -Namespace "root\CIMV2\Security\MicrosoftVolumeEncryption" -ClassName "Win32_EncryptableVolume")[0]
        { $null = Invoke-CimMethod -InputObject $Volume -MethodName "GetKeyProtectors" -WhatIf:$false -Confirm:$false } | Should -Not -Throw
        { $null = Invoke-CimMethod -InputObject $Volume -MethodName "GetKeyProtectors" -Arguments @{ KeyProtectorType = [UInt32]3 } -WhatIf:$false -Confirm:$false } | Should -Not -Throw
        { $null = Invoke-CimMethod -InputObject $Volume -MethodName "GetKeyProtectorType" -Arguments @{ VolumeKeyProtectorID = "{TPM-C-1}" } -WhatIf:$false -Confirm:$false } | Should -Not -Throw
        { $null = Invoke-CimMethod -InputObject $Volume -MethodName "BackupRecoveryInformationToActiveDirectory" -Arguments @{ VolumeKeyProtectorID = "{RECOVERYPASSWORD-C-2}" } -WhatIf:$false -Confirm:$false } | Should -Not -Throw
        { $null = Invoke-CimMethod -InputObject $Volume -MethodName "ProtectKeyWithNumericalPassword" -Arguments @{ FriendlyName = $null; NumericalPassword = $null } -WhatIf:$false -Confirm:$false } | Should -Not -Throw
        { $null = Invoke-CimMethod -InputObject $Volume -MethodName "EnableKeyProtectors" -WhatIf:$false -Confirm:$false } | Should -Not -Throw
    }
}

Describe "Get-OZOKeyProtector: an empty GetKeyProtectors result (K1, J3)" {
    It "returns no protectors and reads no protector type when Windows returns VolumeKeyProtectorID <Name>" -ForEach @(
        @{ Name = "as null"; Ids = $null }
        @{ Name = "as one empty string"; Ids = [String[]]@("") }
    ) {
        Mock Get-OZOVolumeProperty -ParameterFilter { $MethodName -eq "GetKeyProtectors" } -MockWith { [PSCustomObject]@{ ReturnValue = [UInt32]0; VolumeKeyProtectorID = $Ids } }
        Mock Get-OZOVolumeProperty -ParameterFilter { $MethodName -eq "GetKeyProtectorType" } -MockWith { [PSCustomObject]@{ ReturnValue = [UInt32]0; KeyProtectorType = [UInt32]1 } }
        @(Get-OZOKeyProtector -Volume ([PSCustomObject]@{ DriveLetter = "C:" })) | Should -BeNullOrEmpty
        Should -Invoke Get-OZOVolumeProperty -ParameterFilter { $MethodName -eq "GetKeyProtectorType" } -Times 0 -Exactly
    }
}

Describe "The fake allows one Tpm protector, beside any other TPM type, as Windows does (J4)" {
    It "<Command> on a volume with <Existing> <Outcome>" -ForEach @(
        @{ Command = "ProtectKeyWithTPM"; Existing = "TpmPin, RecoveryPassword"; Protectors = @("TpmPin", "RecoveryPassword"); Refused = $false; Outcome = "adds a Tpm" }
        @{ Command = "ProtectKeyWithTPM"; Existing = "Tpm, RecoveryPassword"; Protectors = @("Tpm", "RecoveryPassword"); Refused = $true; Outcome = "is refused with FVE_E_PROTECTOR_EXISTS" }
        @{ Command = "Enable-BitLocker -TpmProtector"; Existing = "TpmPin, RecoveryPassword"; Protectors = @("TpmPin", "RecoveryPassword"); Refused = $false; Outcome = "adds a Tpm" }
        @{ Command = "Enable-BitLocker -TpmProtector"; Existing = "Tpm, RecoveryPassword"; Protectors = @("Tpm", "RecoveryPassword"); Refused = $true; Outcome = "is refused with FVE_E_PROTECTOR_EXISTS" }
    ) {
        Set-OZOFakeMachine -Machine (New-OZOFakeMachine -Volume @((New-OZOVolume -Protectors $Protectors)))
        If ($Command -eq "ProtectKeyWithTPM") {
            $Volume = @(Get-CimInstance -Namespace "root\CIMV2\Security\MicrosoftVolumeEncryption" -ClassName "Win32_EncryptableVolume")[0]
            $Return = (Invoke-CimMethod -InputObject $Volume -MethodName "ProtectKeyWithTPM" -Arguments @{ FriendlyName = $null; PlatformValidationProfile = $null } -WhatIf:$false -Confirm:$false).ReturnValue
            $Expected = [UInt32]0; If ($Refused) { $Expected = [UInt32]2150694961 }
            $Return | Should -Be $Expected
        } Else {
            $Errors = $null
            $null = Enable-BitLocker -MountPoint "C:" -TpmProtector -WhatIf:$false -Confirm:$false -ErrorAction SilentlyContinue -ErrorVariable Errors
            # Only the fake's own errors; in 5.1, -ErrorVariable also collects the StopUpstreamCommandsException that Select-Object -First raises inside the fake
            $Fake = @($Errors | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] -and $_.Exception.Message -like "Fake:*" } | ForEach-Object { $_.Exception.Message })
            If ($Refused) { $Fake -join "`n" | Should -Match "0x80310031" } Else { $Fake | Should -BeNullOrEmpty }
        }
        # Either way the volume ends with exactly one Tpm: the new one beside the TpmPin, or the existing one alone
        $Types = @((Get-OZOFakeMachineState).Volumes[0].KeyProtector | ForEach-Object { [String]$_.KeyProtectorType })
        @($Types | Where-Object { $_ -eq "Tpm" }).Count | Should -Be 1
        $Expected = $Protectors.Count + 1; If ($Refused) { $Expected = $Protectors.Count }
        $Types.Count | Should -Be $Expected
    }
}
