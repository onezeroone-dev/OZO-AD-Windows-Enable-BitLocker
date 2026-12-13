# A fake of the commands ozo-ad-windows-enable-bitlocker.ps1 calls that read or change BitLocker, the TPM, Secure Boot, the event log or the computer.
# It is a script module on purpose: Microsoft's BitLocker module is one too, so -WhatIf reaches these fakes exactly as it reaches the real commands
# (a global $WhatIfPreference from "powershell.exe -File script -WhatIf", nothing from "& script -WhatIf").
# The fake machine is a hashtable in a CliXml file named by $env:OZO_BL_MACHINE, so a child process and the test that started it share it.
# Every call that changes something is appended to Machine.Calls; every event to Machine.Events. Nothing here touches the real computer.
# Every time a recovery password enters PowerShell (a BitLocker module command that reads or prints one, or the Win32_EncryptableVolume method
# GetKeyProtectorNumericalPassword), it is appended to Machine.SecretReads: with PowerShell module logging on, any of these puts the password in the event log (N1).
# Win32_EncryptableVolume is faked from the same volumes, with the numbers Windows uses (https://learn.microsoft.com/windows/win32/secprov/win32-encryptablevolume).
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Fakes that change only the fake machine file.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSShouldProcess', '', Justification = 'The fakes declare SupportsShouldProcess like the real commands, and some only record.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'Fakes of built-in cmdlets, by design.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Fakes accept the real commands parameters.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWMICmdlet', '', Justification = 'Fake of Get-WmiObject, which version 1.1.0 calls.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Child processes echo calls and events to the console on purpose, so a failing test shows them.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '', Justification = 'Fake recovery passwords, printed the way the real module prints them, so tests can prove the script hides them.')]
Param ()

$script:TpmTypes = @("Tpm", "TpmPin", "TpmStartupKey", "TpmPinStartupKey")
# Win32_EncryptableVolume numbers: key protector types (GetKeyProtectorType), conversion status (GetConversionStatus), protection status, hardware test status
$script:TypeNumber = @{ Unknown = 0; Tpm = 1; ExternalKey = 2; RecoveryPassword = 3; TpmPin = 4; TpmStartupKey = 5; TpmPinStartupKey = 6; PublicKey = 7; Password = 8; TpmNetworkKey = 9; AdAccountOrGroup = 10 }
$script:ConversionNumber = @{ FullyDecrypted = 0; FullyEncrypted = 1; EncryptionInProgress = 2; DecryptionInProgress = 3; EncryptionSuspended = 4; DecryptionSuspended = 5; FullyEncryptedWipeInProgress = 1; FullyEncryptedWipeSuspended = 1 }
$script:WipingNumber = @{ FullyEncryptedWipeInProgress = 2; FullyEncryptedWipeSuspended = 3 }
$script:ProtectionNumber = @{ Off = 0; On = 1; Unknown = 2 }
$script:TestNumber = @{ None = 0; Failed = 1; Pending = 2 }
# Errors the fake returns: FVE_E_LOCKED_VOLUME (also the generic failure), FVE_E_PROTECTOR_EXISTS, FVE_E_KEY_REQUIRED
$script:ErrorGeneric = [UInt32]2150694912
$script:ErrorProtectorExists = [UInt32]2150694961
$script:ErrorKeyRequired = [UInt32]2150694941
# The only namespace each class lives in (G3); Win32_Volume is in root\cimv2, the default when -Namespace is left out
$script:ClassNamespace = @{ Win32_EncryptableVolume = "root\CIMV2\Security\MicrosoftVolumeEncryption"; Win32_Tpm = "root\CIMV2\Security\MicrosoftTpm"; Win32_Volume = "root\cimv2" }
# Each Win32_EncryptableVolume method's documented in-parameters (the method pages on Learn, read 2026-12-13), and those it can't work without (G4).
# Learn marks GetConversionStatus's PrecisionFactor as required, but Microsoft's BitLocker.psm1 calls the method without it, so it counts as optional here.
$script:MethodArgument = @{
    GetLockStatus                              = @{ Allowed = @(); Required = @() }
    GetConversionStatus                        = @{ Allowed = @("PrecisionFactor"); Required = @() }
    GetProtectionStatus                        = @{ Allowed = @(); Required = @() }
    GetKeyProtectors                           = @{ Allowed = @("KeyProtectorType"); Required = @() }
    GetKeyProtectorType                        = @{ Allowed = @("VolumeKeyProtectorID"); Required = @("VolumeKeyProtectorID") }
    IsAutoUnlockEnabled                        = @{ Allowed = @(); Required = @() }
    GetHardwareTestStatus                      = @{ Allowed = @(); Required = @() }
    GetKeyProtectorNumericalPassword           = @{ Allowed = @("VolumeKeyProtectorID"); Required = @("VolumeKeyProtectorID") }
    ProtectKeyWithNumericalPassword            = @{ Allowed = @("FriendlyName", "NumericalPassword"); Required = @() }
    BackupRecoveryInformationToActiveDirectory = @{ Allowed = @("VolumeKeyProtectorID"); Required = @("VolumeKeyProtectorID") }
    ProtectKeyWithTPM                          = @{ Allowed = @("FriendlyName", "PlatformValidationProfile"); Required = @() }
    DeleteKeyProtector                         = @{ Allowed = @("VolumeKeyProtectorID"); Required = @("VolumeKeyProtectorID") }
    EncryptAfterHardwareTest                   = @{ Allowed = @("EncryptionMethod", "EncryptionFlags"); Required = @() }
    Encrypt                                    = @{ Allowed = @("EncryptionMethod", "EncryptionFlags"); Required = @() }
    ResumeConversion                           = @{ Allowed = @(); Required = @() }
    EnableKeyProtectors                        = @{ Allowed = @(); Required = @() }
    ProtectKeyWithExternalKey                  = @{ Allowed = @("FriendlyName", "ExternalKey"); Required = @() }
    EnableAutoUnlock                           = @{ Allowed = @("VolumeKeyProtectorID"); Required = @("VolumeKeyProtectorID") }
}

Function Get-FakeBLMachine {
    # Reads the fake machine; refuses a machine file outside TEMP
    If ([String]::IsNullOrEmpty($env:OZO_BL_MACHINE) -or $env:OZO_BL_MACHINE.StartsWith([System.IO.Path]::GetTempPath(), [System.StringComparison]::OrdinalIgnoreCase) -eq $false) { throw "FAKE GUARD: OZO_BL_MACHINE isn't a file under TEMP." }
    return (Import-Clixml -LiteralPath $env:OZO_BL_MACHINE)
}

Function Save-FakeBLMachine {
    Param ($Machine)
    $Machine | Export-Clixml -LiteralPath $env:OZO_BL_MACHINE -Depth 10 -WhatIf:$false -Confirm:$false
}

Function Add-FakeBLCall {
    # Records a call on the fake machine and, in a child process, echoes it
    Param ($Machine, [String] $Text)
    $Machine.Calls.Add($Text) | Out-Null
    If ($env:OZO_BL_ECHO -eq "1") { [Console]::WriteLine("CALL " + $Text) }
}

Function Test-FakeBLFail {
    # True when the machine is set to fail this command for one of the keys (a mount point, a protector ID, or *)
    Param ($Machine, [String] $Command, [String[]] $Key)
    If ($Machine.Fail.ContainsKey($Command) -eq $false) { return $false }
    ForEach ($Item in @($Machine.Fail[$Command])) { If ($Item -eq "*" -or $Key -contains $Item) { return $true } }
    return $false
}

Function Get-FakeBLVolumeEntry {
    Param ($Machine, [String] $MountPoint)
    $Point = ([String]$MountPoint).TrimEnd("\")
    ForEach ($Volume in $Machine.Volumes) { If ($Volume.MountPoint.TrimEnd("\") -eq $Point) { return $Volume } }
    throw ("Fake: no volume " + $MountPoint)
}

Function New-FakeBLRecoveryPassword {
    # A recovery password in the real 48-digit format, unique within the machine
    Param ($Machine)
    $Machine.Counter = [Int32]$Machine.Counter + 1
    return ("111111-222222-333333-444444-555555-666666-777777-" + ([String]$Machine.Counter).PadLeft(6, "0"))
}

Function Add-FakeBLSecretRead {
    # Records that a recovery password entered PowerShell (the caller saves the machine)
    Param ($Machine, [String] $Text)
    If ($Machine.ContainsKey("SecretReads") -eq $false) { $Machine.SecretReads = New-Object -TypeName System.Collections.ArrayList }
    $null = $Machine.SecretReads.Add($Text)
}

Function ConvertTo-FakeBLVolume {
    # The object Get-BitLockerVolume returns: the real properties, recovery passwords included, as the real one does (each one read is recorded; the caller saves the machine)
    Param ($Machine, $Entry)
    ForEach ($Protector in @($Entry.KeyProtector | Where-Object { $_.KeyProtectorType -eq "RecoveryPassword" })) { Add-FakeBLSecretRead -Machine $Machine -Text ("Get-BitLockerVolume " + $Entry.MountPoint + " " + $Protector.KeyProtectorId) }
    return [PSCustomObject]@{
        ComputerName         = "FAKE"
        MountPoint           = $Entry.MountPoint
        VolumeType           = $Entry.VolumeType
        VolumeStatus         = $Entry.VolumeStatus
        ProtectionStatus     = $Entry.ProtectionStatus
        LockStatus           = $Entry.LockStatus
        EncryptionPercentage = $Entry.EncryptionPercentage
        AutoUnlockEnabled    = $Entry.AutoUnlockEnabled
        KeyProtector         = @($Entry.KeyProtector | ForEach-Object { [PSCustomObject]@{ KeyProtectorId = $_.KeyProtectorId; KeyProtectorType = $_.KeyProtectorType; RecoveryPassword = $_.RecoveryPassword } })
    }
}

Function Write-FakeBLRSoP {
    # Writes the RSoP that gpresult /x would write, UTF-16 with the real namespace, for the GPOs on the fake machine; refuses paths outside TEMP
    Param ([String] $Path)
    If ([System.IO.Path]::GetFullPath($Path).StartsWith([System.IO.Path]::GetTempPath(), [System.StringComparison]::OrdinalIgnoreCase) -eq $false) { throw ("FAKE GUARD: refusing to write the RSoP to " + $Path) }
    $Machine = Get-FakeBLMachine
    If ($Machine.RSoPInvalid -eq $true) { [System.IO.File]::WriteAllText($Path, "this is not XML", [System.Text.Encoding]::Unicode); return }
    $Gpos = ForEach ($Gpo in @($Machine.Gpo)) {
        "<GPO><Name>" + [System.Security.SecurityElement]::Escape($Gpo.Name) + "</Name><Enabled>true</Enabled><IsValid>" + $Gpo.IsValid + "</IsValid><FilterAllowed>" + $Gpo.FilterAllowed + "</FilterAllowed><AccessDenied>" + $Gpo.AccessDenied + "</AccessDenied></GPO>"
    }
    $Text = '<?xml version="1.0" encoding="utf-16"?>' + "`r`n" + '<Rsop xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns="http://www.microsoft.com/GroupPolicy/Rsop"><ComputerResults><Name>FAKE\PC$</Name>' + ($Gpos -join "") + '</ComputerResults></Rsop>'
    [System.IO.File]::WriteAllText($Path, $Text, [System.Text.Encoding]::Unicode)
}

Function Write-FakeBLRequiredAction {
    # The real module writes the recovery password in a warning ("ACTIONS REQUIRED: 1. Save this numerical recovery password ...")
    Param ($Machine, [String] $Password)
    Add-FakeBLSecretRead -Machine $Machine -Text "Write-Warning recovery password"
    Save-FakeBLMachine $Machine
    Write-Warning -Message ("ACTIONS REQUIRED:`r`n`r`n1. Save this numerical recovery password in a secure location away from your computer:`r`n`r`n" + $Password)
}

# --- BitLocker ---
Function Get-BitLockerVolume {
    [CmdletBinding()]
    Param ([Parameter(Position = 0)][String[]] $MountPoint)
    $Machine = Get-FakeBLMachine
    If ($Machine.Throw.ContainsKey("Get-BitLockerVolume")) { throw "Fake: Get-BitLockerVolume failed." }
    # The real command reads everything through Invoke-CimMethod, which a global -WhatIf skips (Inferred from BitLocker.psm1): nothing comes back
    If ($WhatIfPreference -eq $true) { return }
    If ($null -eq $MountPoint -or $MountPoint.Count -eq 0) { $Result = ForEach ($Entry in $Machine.Volumes) { ConvertTo-FakeBLVolume -Machine $Machine -Entry $Entry } } Else { $Result = ForEach ($Point in $MountPoint) { ConvertTo-FakeBLVolume -Machine $Machine -Entry (Get-FakeBLVolumeEntry -Machine $Machine -MountPoint $Point) } }
    Save-FakeBLMachine $Machine
    $Result
}

Function Add-BitLockerKeyProtector {
    [CmdletBinding(SupportsShouldProcess = $true)]
    Param ([Parameter(Position = 0)][String[]] $MountPoint, [Switch] $RecoveryPasswordProtector, [Switch] $TpmProtector)
    $Machine = Get-FakeBLMachine
    If ($PSCmdlet.ShouldProcess([String]$MountPoint) -eq $false) { return }
    $Kind = "RecoveryPasswordProtector"; If ($TpmProtector) { $Kind = "TpmProtector" }
    Add-FakeBLCall -Machine $Machine -Text ("Add-BitLockerKeyProtector " + $MountPoint + " " + $Kind)
    $Entry = Get-FakeBLVolumeEntry -Machine $Machine -MountPoint $MountPoint[0]
    If (Test-FakeBLFail -Machine $Machine -Command ("Add-BitLockerKeyProtector-" + $Kind) -Key @($MountPoint)) { Save-FakeBLMachine $Machine; Write-Error -Message ("Fake: adding a " + $Kind + " to " + $MountPoint + " failed."); return }
    $Machine.Counter = [Int32]$Machine.Counter + 1
    $Id = "{ADDED-" + $Machine.Counter + "}"
    If ($TpmProtector) {
        If (@($Entry.KeyProtector | Where-Object { $_.KeyProtectorType -eq "Tpm" }).Count -gt 0) { Save-FakeBLMachine $Machine; Write-Error -Message "Fake: FVE_E_PROTECTOR_EXISTS (0x80310031)."; return }
        # The real module adds the TPM protector, then deletes the other TPM-type protectors (Add-TpmProtectorInternal)
        $Kept = New-Object -TypeName System.Collections.ArrayList
        ForEach ($Protector in $Entry.KeyProtector) { If ($script:TpmTypes -notcontains $Protector.KeyProtectorType) { $null = $Kept.Add($Protector) } }
        $null = $Kept.Add(@{ KeyProtectorId = $Id; KeyProtectorType = "Tpm"; RecoveryPassword = "" })
        $Entry.KeyProtector = $Kept
        Save-FakeBLMachine $Machine
    } Else {
        $Password = New-FakeBLRecoveryPassword -Machine $Machine
        $null = $Entry.KeyProtector.Add(@{ KeyProtectorId = $Id; KeyProtectorType = "RecoveryPassword"; RecoveryPassword = $Password })
        Save-FakeBLMachine $Machine
        Write-FakeBLRequiredAction -Machine $Machine -Password $Password
    }
    ConvertTo-FakeBLVolume -Machine $Machine -Entry $Entry
    Save-FakeBLMachine $Machine
}

Function Remove-BitLockerKeyProtector {
    [CmdletBinding(SupportsShouldProcess = $true)]
    Param ([Parameter(Position = 0)][String[]] $MountPoint, [String] $KeyProtectorId)
    $Machine = Get-FakeBLMachine
    If ($PSCmdlet.ShouldProcess([String]$MountPoint) -eq $false) { return }
    Add-FakeBLCall -Machine $Machine -Text ("Remove-BitLockerKeyProtector " + $MountPoint + " " + $KeyProtectorId)
    If (Test-FakeBLFail -Machine $Machine -Command "Remove-BitLockerKeyProtector" -Key @($MountPoint + $KeyProtectorId)) { Save-FakeBLMachine $Machine; Write-Error -Message ("Fake: removing " + $KeyProtectorId + " failed."); return }
    $Entry = Get-FakeBLVolumeEntry -Machine $Machine -MountPoint $MountPoint[0]
    $Kept = New-Object -TypeName System.Collections.ArrayList
    ForEach ($Protector in $Entry.KeyProtector) { If ($Protector.KeyProtectorId -ne $KeyProtectorId) { $null = $Kept.Add($Protector) } }
    $Entry.KeyProtector = $Kept
    # The real module disables the protectors (a clear key) when it deletes the last one of an encrypted volume
    If ($Kept.Count -eq 0 -and $Entry.VolumeStatus -ne "FullyDecrypted") { $Entry.ProtectionStatus = "Off" }
    ConvertTo-FakeBLVolume -Machine $Machine -Entry $Entry
    Save-FakeBLMachine $Machine
}

Function Backup-BitLockerKeyProtector {
    [CmdletBinding(SupportsShouldProcess = $true)]
    Param ([Parameter(Position = 0)][String[]] $MountPoint, [String] $KeyProtectorId)
    $Machine = Get-FakeBLMachine
    If ($PSCmdlet.ShouldProcess([String]$MountPoint) -eq $false) { return }
    Add-FakeBLCall -Machine $Machine -Text ("Backup-BitLockerKeyProtector " + $MountPoint + " " + $KeyProtectorId)
    Save-FakeBLMachine $Machine
    If (Test-FakeBLFail -Machine $Machine -Command "Backup-BitLockerKeyProtector" -Key @($KeyProtectorId, [String]$MountPoint)) { Write-Error -Message ("Fake: backing up " + $KeyProtectorId + " to AD failed."); return }
    ConvertTo-FakeBLVolume -Machine $Machine -Entry (Get-FakeBLVolumeEntry -Machine $Machine -MountPoint $MountPoint[0])
    Save-FakeBLMachine $Machine
}

Function Enable-BitLocker {
    [CmdletBinding(SupportsShouldProcess = $true)]
    Param ([Parameter(Position = 0)][String[]] $MountPoint, [Switch] $TpmProtector, [Switch] $RecoveryPasswordProtector, [Switch] $SkipHardwareTest)
    $Machine = Get-FakeBLMachine
    If ($PSCmdlet.ShouldProcess([String]$MountPoint) -eq $false) { return }
    $Kind = "RecoveryPasswordProtector"; If ($TpmProtector) { $Kind = "TpmProtector" }
    Add-FakeBLCall -Machine $Machine -Text ("Enable-BitLocker " + $MountPoint + " " + $Kind)
    $Entry = Get-FakeBLVolumeEntry -Machine $Machine -MountPoint $MountPoint[0]
    If (Test-FakeBLFail -Machine $Machine -Command "Enable-BitLocker" -Key @($MountPoint)) { Save-FakeBLMachine $Machine; Write-Error -Message ("Fake: enabling BitLocker on " + $MountPoint + " failed."); return }
    $Machine.Counter = [Int32]$Machine.Counter + 1
    If ($TpmProtector) {
        # The same rule as the CIM ProtectKeyWithTPM: at most one Tpm protector; a TpmPin beside it is allowed (AD lab, 2026-12-13)
        If (@($Entry.KeyProtector | Where-Object { $_.KeyProtectorType -eq "Tpm" }).Count -gt 0) { Save-FakeBLMachine $Machine; Write-Error -Message "Fake: FVE_E_PROTECTOR_EXISTS (0x80310031)."; return }
        $null = $Entry.KeyProtector.Add(@{ KeyProtectorId = ("{ENABLE-" + $Machine.Counter + "}"); KeyProtectorType = "Tpm"; RecoveryPassword = "" })
        # The operating system volume waits for the hardware test at the next restart; a data volume starts at once
        If ($Entry.VolumeType -ne "OperatingSystem") { $Entry.VolumeStatus = "EncryptionInProgress" }
    } Else {
        $null = $Entry.KeyProtector.Add(@{ KeyProtectorId = ("{ENABLE-" + $Machine.Counter + "}"); KeyProtectorType = "RecoveryPassword"; RecoveryPassword = (New-FakeBLRecoveryPassword -Machine $Machine) })
        If ($Entry.VolumeType -ne "OperatingSystem") { $Entry.VolumeStatus = "EncryptionInProgress" }
    }
    Save-FakeBLMachine $Machine
    # Show-BitLockerRequiredActionsInternal: the first recovery password, in a warning
    $First = @($Entry.KeyProtector | Where-Object { $_.KeyProtectorType -eq "RecoveryPassword" }) | Select-Object -First 1
    If ($null -ne $First) { Write-FakeBLRequiredAction -Machine $Machine -Password $First.RecoveryPassword }
    ConvertTo-FakeBLVolume -Machine $Machine -Entry $Entry
    Save-FakeBLMachine $Machine
}

Function Disable-BitLocker {
    [CmdletBinding(SupportsShouldProcess = $true)]
    Param ([Parameter(Position = 0)][String[]] $MountPoint)
    $Machine = Get-FakeBLMachine
    If ($PSCmdlet.ShouldProcess([String]$MountPoint) -eq $false) { return }
    Add-FakeBLCall -Machine $Machine -Text ("Disable-BitLocker " + $MountPoint)
    # Decrypts at once, so version 1.1.0's wait loop ends
    $Entry = Get-FakeBLVolumeEntry -Machine $Machine -MountPoint $MountPoint[0]
    $Entry.VolumeStatus = "FullyDecrypted"; $Entry.ProtectionStatus = "Off"; $Entry.KeyProtector = New-Object -TypeName System.Collections.ArrayList
    Save-FakeBLMachine $Machine
}

Function Suspend-BitLocker {
    [CmdletBinding(SupportsShouldProcess = $true)]
    Param ([Parameter(Position = 0)][String[]] $MountPoint, [Int32] $RebootCount)
    $Machine = Get-FakeBLMachine
    If ($PSCmdlet.ShouldProcess([String]$MountPoint) -eq $false) { return }
    Add-FakeBLCall -Machine $Machine -Text ("Suspend-BitLocker " + $MountPoint)
    Save-FakeBLMachine $Machine
}

Function Resume-BitLocker {
    [CmdletBinding(SupportsShouldProcess = $true)]
    Param ([Parameter(Position = 0)][String[]] $MountPoint)
    $Machine = Get-FakeBLMachine
    If ($PSCmdlet.ShouldProcess([String]$MountPoint) -eq $false) { return }
    Add-FakeBLCall -Machine $Machine -Text ("Resume-BitLocker " + $MountPoint)
    $Entry = Get-FakeBLVolumeEntry -Machine $Machine -MountPoint $MountPoint[0]
    If (Test-FakeBLFail -Machine $Machine -Command "Resume-BitLocker" -Key @($MountPoint)) { Save-FakeBLMachine $Machine; Write-Error -Message "Fake: resuming failed."; return }
    $Entry.ProtectionStatus = "On"
    ConvertTo-FakeBLVolume -Machine $Machine -Entry $Entry
    Save-FakeBLMachine $Machine
}

Function Enable-BitLockerAutoUnlock {
    [CmdletBinding(SupportsShouldProcess = $true)]
    Param ([Parameter(Position = 0)][String[]] $MountPoint)
    $Machine = Get-FakeBLMachine
    If ($PSCmdlet.ShouldProcess([String]$MountPoint) -eq $false) { return }
    Add-FakeBLCall -Machine $Machine -Text ("Enable-BitLockerAutoUnlock " + $MountPoint)
    $Entry = Get-FakeBLVolumeEntry -Machine $Machine -MountPoint $MountPoint[0]
    If (Test-FakeBLFail -Machine $Machine -Command "Enable-BitLockerAutoUnlock" -Key @($MountPoint)) { Save-FakeBLMachine $Machine; Write-Error -Message "Fake: auto-unlock failed."; return }
    $Machine.Counter = [Int32]$Machine.Counter + 1
    $null = $Entry.KeyProtector.Add(@{ KeyProtectorId = ("{AUTO-" + $Machine.Counter + "}"); KeyProtectorType = "ExternalKey"; RecoveryPassword = "" })
    $Entry.AutoUnlockEnabled = $true
    # The real command returns Get-BitLockerVolume for the volume
    ConvertTo-FakeBLVolume -Machine $Machine -Entry $Entry
    Save-FakeBLMachine $Machine
}

Function Clear-BitLockerAutoUnlock {
    [CmdletBinding()]
    Param ()
    $Machine = Get-FakeBLMachine
    Add-FakeBLCall -Machine $Machine -Text "Clear-BitLockerAutoUnlock"
    Save-FakeBLMachine $Machine
}

# --- Storage, TPM, Secure Boot, CIM ---
Function Get-Volume {
    [CmdletBinding()]
    Param ($DriveLetter)
    $Machine = Get-FakeBLMachine
    $Letter = ([String]$DriveLetter).Substring(0, 1).ToUpperInvariant()
    ForEach ($Entry in $Machine.Volumes) { If ($Entry.MountPoint.Substring(0, 1).ToUpperInvariant() -eq $Letter) { return [PSCustomObject]@{ DriveLetter = $Letter; DriveType = $Entry.DriveType } } }
    Write-Error -Message ("Fake: no volume with drive letter " + $Letter)
}

Function Get-Tpm {
    [CmdletBinding()]
    Param ()
    $Machine = Get-FakeBLMachine
    If ($Machine.Tpm -is [String] -and $Machine.Tpm -eq "throw") { throw "Fake: no TPM." }
    return [PSCustomObject]$Machine.Tpm
}

Function Get-FakeBLDriveLetter {
    # The drive letter Win32_EncryptableVolume reports (C:), or null for a volume without one
    Param ($Entry)
    If ([String]$Entry.MountPoint -match '^([A-Za-z]:)\\?$') { return $Matches[1].ToUpperInvariant() }
    return $null
}

Function Get-FakeBLDeviceId {
    # The volume's device ID, from its position on the fake machine
    Param ($Machine, $Entry)
    If ([String]$Entry.MountPoint -like "\\?\Volume*") { return [String]$Entry.MountPoint }
    return ("\\?\Volume{FAKE-" + [Array]::IndexOf(@($Machine.Volumes), $Entry) + "}\")
}

Function Get-CimInstance {
    [CmdletBinding()]
    Param ($ClassName, $Namespace, $Filter)
    $Machine = Get-FakeBLMachine
    # Each class exists only in its own namespace (G3); CIM namespace names ignore letter case
    [String] $Asked = "root\cimv2"
    If ([String]::IsNullOrEmpty([String]$Namespace) -eq $false) { $Asked = [String]$Namespace }
    If ($script:ClassNamespace.ContainsKey([String]$ClassName) -and $Asked -ne $script:ClassNamespace[[String]$ClassName]) { throw ("FAKE GUARD: " + $ClassName + " isn't in namespace " + $Asked + "; Windows has it only in " + $script:ClassNamespace[[String]$ClassName] + ".") }
    Switch ($ClassName) {
        "Win32_Tpm" { return [PSCustomObject]@{ SpecVersion = $Machine.SpecVersion } }
        "Win32_EncryptableVolume" {
            If ($Machine.Throw.ContainsKey("Win32_EncryptableVolume")) { throw "Fake: Win32_EncryptableVolume can't be read." }
            $Letter = $null
            If ($null -ne $Filter) {
                If ([String]$Filter -notmatch "^DriveLetter = '([A-Z]:)'$") { throw ("Fake: unexpected filter " + $Filter) }
                $Letter = $Matches[1]
            }
            ForEach ($Entry in $Machine.Volumes) {
                $Drive = Get-FakeBLDriveLetter -Entry $Entry
                If ($null -eq $Letter -or $Drive -eq $Letter) { [PSCustomObject]@{ DriveLetter = $Drive; DeviceID = (Get-FakeBLDeviceId -Machine $Machine -Entry $Entry) } }
            }
            return
        }
        "Win32_Volume" {
            ForEach ($Entry in $Machine.Volumes) {
                $Name = [String]$Entry.MountPoint
                If ($Name.EndsWith("\") -eq $false) { $Name = $Name + "\" }
                [PSCustomObject]@{ DriveLetter = (Get-FakeBLDriveLetter -Entry $Entry); Name = $Name; DeviceID = (Get-FakeBLDeviceId -Machine $Machine -Entry $Entry) }
            }
            return
        }
    }
    throw ("FAKE GUARD: unexpected Get-CimInstance " + $Namespace + " " + $ClassName)
}

Function Invoke-CimMethod {
    # Win32_EncryptableVolume methods on the fake machine. Reads return what Windows returns; changes are recorded in Calls as "Invoke-CimMethod C: Method [ID]".
    # Machine.Fail["Invoke-CimMethod-<Method>"] lists the mount points or protector IDs (or *) for which the method returns an error code.
    [CmdletBinding(SupportsShouldProcess = $true)]
    Param ($InputObject, $MethodName, $Arguments)
    $Machine = Get-FakeBLMachine
    # Like the real cmdlet, -WhatIf skips every method, even a read
    If ($PSCmdlet.ShouldProcess([String]$MethodName) -eq $false) { return }
    # Only the documented argument names, and the ones the method needs (G4); a misspelt name would fail on a real computer
    If ($script:MethodArgument.ContainsKey([String]$MethodName)) {
        [String[]] $Names = @()
        If ($null -ne $Arguments) { $Names = @($Arguments.Keys | ForEach-Object { [String]$_ }) }
        ForEach ($Name in $Names) { If ($script:MethodArgument[[String]$MethodName].Allowed -notcontains $Name) { throw ("FAKE GUARD: Win32_EncryptableVolume." + $MethodName + " has no argument " + $Name + ".") } }
        ForEach ($Name in $script:MethodArgument[[String]$MethodName].Required) { If ($Names -notcontains $Name) { throw ("FAKE GUARD: Win32_EncryptableVolume." + $MethodName + " needs the argument " + $Name + ".") } }
    }
    $Entry = $null
    ForEach ($Item in $Machine.Volumes) { If ((Get-FakeBLDeviceId -Machine $Machine -Entry $Item) -eq [String]$InputObject.DeviceID) { $Entry = $Item } }
    If ($null -eq $Entry) { throw ("Fake: no volume " + $InputObject.DeviceID) }
    $Point = [String](Get-FakeBLDriveLetter -Entry $Entry)
    [String] $Id = ""
    If ($null -ne $Arguments -and $Arguments.ContainsKey("VolumeKeyProtectorID")) { $Id = [String]$Arguments["VolumeKeyProtectorID"] }
    [Boolean] $Fail = Test-FakeBLFail -Machine $Machine -Command ("Invoke-CimMethod-" + $MethodName) -Key @($Point, $Id)
    $Protector = $null
    ForEach ($Item in $Entry.KeyProtector) { If ($Item.KeyProtectorId -eq $Id) { $Protector = $Item } }
    # Reads: nothing is recorded in Calls
    Switch ($MethodName) {
        "GetLockStatus" { If ($Fail) { return [PSCustomObject]@{ ReturnValue = $script:ErrorGeneric } }; return [PSCustomObject]@{ ReturnValue = [UInt32]0; LockStatus = [UInt32]([Int32]($Entry.LockStatus -eq "Locked")) } }
        "GetConversionStatus" {
            If ($Fail -or $Entry.LockStatus -eq "Locked") { return [PSCustomObject]@{ ReturnValue = $script:ErrorGeneric } }
            $Conversion = 99; If ($script:ConversionNumber.ContainsKey([String]$Entry.VolumeStatus)) { $Conversion = $script:ConversionNumber[[String]$Entry.VolumeStatus] }
            $Wiping = 0; If ($script:WipingNumber.ContainsKey([String]$Entry.VolumeStatus)) { $Wiping = $script:WipingNumber[[String]$Entry.VolumeStatus] }
            return [PSCustomObject]@{ ReturnValue = [UInt32]0; ConversionStatus = [UInt32]$Conversion; EncryptionPercentage = [UInt32]$Entry.EncryptionPercentage; EncryptionFlags = [UInt32]0; WipingStatus = [UInt32]$Wiping; WipingPercentage = [UInt32]0 }
        }
        "GetProtectionStatus" { If ($Fail) { return [PSCustomObject]@{ ReturnValue = $script:ErrorGeneric } }; return [PSCustomObject]@{ ReturnValue = [UInt32]0; ProtectionStatus = [UInt32]$script:ProtectionNumber[[String]$Entry.ProtectionStatus] } }
        "GetKeyProtectors" {
            If ($Fail) { return [PSCustomObject]@{ ReturnValue = $script:ErrorGeneric } }
            [String[]] $Ids = @($Entry.KeyProtector | Where-Object { $null -eq $Arguments -or $Arguments.ContainsKey("KeyProtectorType") -eq $false -or $script:TypeNumber[[String]$_.KeyProtectorType] -eq [Int32]$Arguments["KeyProtectorType"] } | ForEach-Object { [String]$_.KeyProtectorId })
            # With no protectors, Windows returns 0 and an empty array (AD lab, 2026-12-13: a never-encrypted volume, a decrypted one and a clear-key one)
            If ($Ids.Count -eq 0) { return [PSCustomObject]@{ ReturnValue = [UInt32]0; VolumeKeyProtectorID = [String[]]@() } }
            return [PSCustomObject]@{ ReturnValue = [UInt32]0; VolumeKeyProtectorID = $Ids }
        }
        "GetKeyProtectorType" { If ($Fail -or $null -eq $Protector) { return [PSCustomObject]@{ ReturnValue = $script:ErrorGeneric } }; return [PSCustomObject]@{ ReturnValue = [UInt32]0; KeyProtectorType = [UInt32]$script:TypeNumber[[String]$Protector.KeyProtectorType] } }
        "IsAutoUnlockEnabled" {
            # The operating system volume has no auto-unlock setting; Windows returns an error for it
            If ($Fail -or $Entry.VolumeType -eq "OperatingSystem") { return [PSCustomObject]@{ ReturnValue = $script:ErrorGeneric } }
            return [PSCustomObject]@{ ReturnValue = [UInt32]0; IsAutoUnlockEnabled = ($Entry.AutoUnlockEnabled -eq $true); VolumeKeyProtectorID = "" }
        }
        "GetHardwareTestStatus" {
            If ($Fail) { return [PSCustomObject]@{ ReturnValue = $script:ErrorGeneric } }
            $Test = "None"; If ($Entry.ContainsKey("HardwareTest") -and [String]::IsNullOrEmpty($Entry.HardwareTest) -eq $false) { $Test = [String]$Entry.HardwareTest }
            $TestError = [UInt32]0; If ($Test -eq "Failed") { $TestError = [UInt32]2150105091 }
            return [PSCustomObject]@{ ReturnValue = [UInt32]0; TestStatus = [UInt32]$script:TestNumber[$Test]; TestError = $TestError }
        }
    }
    # Everything else is recorded
    $Text = "Invoke-CimMethod " + $Point + " " + $MethodName
    If (@("BackupRecoveryInformationToActiveDirectory", "DeleteKeyProtector", "GetKeyProtectorNumericalPassword") -contains $MethodName) { $Text = $Text + " " + $Id }
    Add-FakeBLCall -Machine $Machine -Text $Text
    If ($Fail) { Save-FakeBLMachine $Machine; return [PSCustomObject]@{ ReturnValue = $script:ErrorGeneric } }
    Switch ($MethodName) {
        "GetKeyProtectorNumericalPassword" {
            Add-FakeBLSecretRead -Machine $Machine -Text ("GetKeyProtectorNumericalPassword " + $Point + " " + $Id)
            Save-FakeBLMachine $Machine
            return [PSCustomObject]@{ ReturnValue = [UInt32]0; NumericalPassword = [String]$Protector.RecoveryPassword }
        }
        "ProtectKeyWithNumericalPassword" {
            # A password passed in would have come from PowerShell
            If ($null -ne $Arguments -and [String]::IsNullOrEmpty([String]$Arguments["NumericalPassword"]) -eq $false) { Add-FakeBLSecretRead -Machine $Machine -Text ("ProtectKeyWithNumericalPassword " + $Point) }
            $Machine.Counter = [Int32]$Machine.Counter + 1
            $NewId = "{ADDED-" + $Machine.Counter + "}"
            $Password = New-FakeBLRecoveryPassword -Machine $Machine
            $null = $Entry.KeyProtector.Add(@{ KeyProtectorId = $NewId; KeyProtectorType = "RecoveryPassword"; RecoveryPassword = $Password })
            Save-FakeBLMachine $Machine
            # Test-only positive control (G6): print the password, as the BitLocker module's commands do, to show the tests' capture would see it
            If ($Machine.ContainsKey("PrintRecoveryPassword") -and $Machine.PrintRecoveryPassword -eq $true) { Write-Warning ("Recovery password: " + $Password) }
            return [PSCustomObject]@{ ReturnValue = [UInt32]0; VolumeKeyProtectorID = $NewId }
        }
        "BackupRecoveryInformationToActiveDirectory" {
            Save-FakeBLMachine $Machine
            If ($null -eq $Protector -or $Protector.KeyProtectorType -ne "RecoveryPassword") { return [PSCustomObject]@{ ReturnValue = $script:ErrorGeneric } }
            # S_FALSE (1): "Group Policy does not permit the storage of recovery information to Active Directory." (backuprecoveryinformationtoactivedirectory-win32-encryptablevolume)
            If ($Machine.ContainsKey("AdBackupForbidden") -and $Machine.AdBackupForbidden -eq $true) { return [PSCustomObject]@{ ReturnValue = [UInt32]1 } }
            return [PSCustomObject]@{ ReturnValue = [UInt32]0 }
        }
        "ProtectKeyWithTPM" {
            # At most one Tpm protector per volume (FVE_E_PROTECTOR_EXISTS); a TpmPin beside it is allowed (AD lab, 2026-12-13: Tpm next to TpmPin returned 0, a second Tpm 0x80310031)
            If (@($Entry.KeyProtector | Where-Object { $_.KeyProtectorType -eq "Tpm" }).Count -gt 0) { Save-FakeBLMachine $Machine; return [PSCustomObject]@{ ReturnValue = $script:ErrorProtectorExists } }
            $Machine.Counter = [Int32]$Machine.Counter + 1
            $NewId = "{ADDED-" + $Machine.Counter + "}"
            $null = $Entry.KeyProtector.Add(@{ KeyProtectorId = $NewId; KeyProtectorType = "Tpm"; RecoveryPassword = "" })
            Save-FakeBLMachine $Machine
            return [PSCustomObject]@{ ReturnValue = [UInt32]0; VolumeKeyProtectorID = $NewId }
        }
        "DeleteKeyProtector" {
            If ($null -eq $Protector) { Save-FakeBLMachine $Machine; return [PSCustomObject]@{ ReturnValue = $script:ErrorGeneric } }
            # The last protector of an encrypted volume can't be deleted (FVE_E_KEY_REQUIRED)
            If (@($Entry.KeyProtector).Count -eq 1 -and $Entry.VolumeStatus -ne "FullyDecrypted") { Save-FakeBLMachine $Machine; return [PSCustomObject]@{ ReturnValue = $script:ErrorKeyRequired } }
            $Kept = New-Object -TypeName System.Collections.ArrayList
            ForEach ($Item in $Entry.KeyProtector) { If ($Item.KeyProtectorId -ne $Id) { $null = $Kept.Add($Item) } }
            $Entry.KeyProtector = $Kept
            Save-FakeBLMachine $Machine
            return [PSCustomObject]@{ ReturnValue = [UInt32]0 }
        }
        "EncryptAfterHardwareTest" {
            # Needs a TPM-type protector; the hardware test then waits for the next restart
            If (@($Entry.KeyProtector | Where-Object { $script:TpmTypes -contains $_.KeyProtectorType }).Count -eq 0) { Save-FakeBLMachine $Machine; return [PSCustomObject]@{ ReturnValue = $script:ErrorGeneric } }
            $Entry.HardwareTest = "Pending"
            Save-FakeBLMachine $Machine
            return [PSCustomObject]@{ ReturnValue = [UInt32]0 }
        }
        { @("Encrypt", "ResumeConversion") -contains $_ } {
            $Entry.VolumeStatus = "EncryptionInProgress"
            Save-FakeBLMachine $Machine
            return [PSCustomObject]@{ ReturnValue = [UInt32]0 }
        }
        "EnableKeyProtectors" {
            If (@($Entry.KeyProtector).Count -eq 0) { Save-FakeBLMachine $Machine; return [PSCustomObject]@{ ReturnValue = $script:ErrorGeneric } }
            $Entry.ProtectionStatus = "On"
            Save-FakeBLMachine $Machine
            return [PSCustomObject]@{ ReturnValue = [UInt32]0 }
        }
        "ProtectKeyWithExternalKey" {
            $Machine.Counter = [Int32]$Machine.Counter + 1
            $NewId = "{AUTO-" + $Machine.Counter + "}"
            $null = $Entry.KeyProtector.Add(@{ KeyProtectorId = $NewId; KeyProtectorType = "ExternalKey"; RecoveryPassword = "" })
            Save-FakeBLMachine $Machine
            return [PSCustomObject]@{ ReturnValue = [UInt32]0; VolumeKeyProtectorID = $NewId }
        }
        "EnableAutoUnlock" {
            If ($null -eq $Protector -or $Protector.KeyProtectorType -ne "ExternalKey") { Save-FakeBLMachine $Machine; return [PSCustomObject]@{ ReturnValue = $script:ErrorGeneric } }
            $Entry.AutoUnlockEnabled = $true
            Save-FakeBLMachine $Machine
            return [PSCustomObject]@{ ReturnValue = [UInt32]0 }
        }
    }
    Save-FakeBLMachine $Machine
    throw ("FAKE GUARD: unexpected method " + $MethodName)
}

Function Get-WmiObject {
    Param ($Class, $Namespace)
    $Machine = Get-FakeBLMachine
    return [PSCustomObject]@{ SpecVersion = $Machine.SpecVersion }
}

Function Confirm-SecureBootUEFI {
    [CmdletBinding()]
    Param ()
    $Machine = Get-FakeBLMachine
    If ($Machine.SecureBoot -eq "throw") { throw [System.PlatformNotSupportedException]::new("Cmdlet not supported on this platform.") }
    return ($Machine.SecureBoot -eq "true")
}

# --- Computer, event log, processes ---
Function Restart-Computer {
    [CmdletBinding(SupportsShouldProcess = $true)]
    Param ([Switch] $Force)
    $Machine = Get-FakeBLMachine
    If ($PSCmdlet.ShouldProcess("computer") -eq $false) { return }
    Add-FakeBLCall -Machine $Machine -Text "Restart-Computer"
    Save-FakeBLMachine $Machine
    If ($Machine.Fail.ContainsKey("Restart-Computer")) { Write-Error -Message "Fake: restart failed." }
}

Function Start-Sleep {
    [CmdletBinding()]
    Param ([Int32] $Seconds)
    $Machine = Get-FakeBLMachine
    Add-FakeBLCall -Machine $Machine -Text ("Start-Sleep " + $Seconds)
    Save-FakeBLMachine $Machine
    # Version 1.1.0 can sleep in a loop that never ends; stop it
    If (@($Machine.Calls | Where-Object { $_ -like "Start-Sleep *" }).Count -gt 5) { throw "FAKE GUARD: Start-Sleep called more than 5 times; unbounded loop." }
}

Function New-WinEvent {
    [CmdletBinding()]
    Param ($ProviderName, $Id, $Payload)
    $Machine = Get-FakeBLMachine
    $Text = [String]$Id + " " + (@($Payload) -join " | ")
    $null = $Machine.Events.Add($Text)
    Save-FakeBLMachine $Machine
    If ($env:OZO_BL_ECHO -eq "1") { [Console]::WriteLine("EVENT " + $Text) }
}

Function Start-Process {
    # Version 1.1.0 runs gpresult and the 32-bit relaunch with Start-Process; gpresult is faked, anything else runs for real
    [CmdletBinding()]
    Param ($FilePath, $ArgumentList, [Switch] $NoNewWindow, [Switch] $Wait, [Switch] $PassThru)
    If ([String]$FilePath -like "*\gpresult.exe") {
        $Path = [String]@($ArgumentList)[3]
        Try { Write-FakeBLRSoP -Path $Path } Catch { [Console]::WriteLine([String]$_) }
        return
    }
    Microsoft.PowerShell.Management\Start-Process @PSBoundParameters
}

# --- The script's hardware test marker (D8), kept on the fake machine instead of HKLM; the test stubs' Get/Set/Remove-OZOHardwareTestMarker call these ---
Function Get-FakeBLMarker {
    # Machine.Throw["Get-OZOHardwareTestMarker"] makes the marker unreadable
    $Machine = Get-FakeBLMachine
    If ($Machine.Throw.ContainsKey("Get-OZOHardwareTestMarker")) { throw "Fake: Requested registry access is not allowed." }
    If ($Machine.ContainsKey("Marker") -eq $false -or $null -eq $Machine.Marker) { return $null }
    return [PSCustomObject]@{ MountPoint = [String]$Machine.Marker.MountPoint; Started = [String]$Machine.Marker.Started }
}

Function Add-FakeBLMarkerCall {
    # Records a marker write or removal and, in a child process, echoes it (the caller saves the machine)
    Param ($Machine, [String] $Text)
    If ($Machine.ContainsKey("MarkerCalls") -eq $false) { $Machine.MarkerCalls = New-Object -TypeName System.Collections.ArrayList }
    $null = $Machine.MarkerCalls.Add($Text)
    If ($env:OZO_BL_ECHO -eq "1") { [Console]::WriteLine("MARKER " + $Text) }
}

Function Set-FakeBLMarker {
    # Machine.Throw["Set-OZOHardwareTestMarker"] makes the write fail
    Param ([String] $MountPoint, [String] $Started)
    $Machine = Get-FakeBLMachine
    If ($Machine.Throw.ContainsKey("Set-OZOHardwareTestMarker")) { throw "Fake: Requested registry access is not allowed." }
    $Machine.Marker = @{ MountPoint = $MountPoint; Started = $Started }
    Add-FakeBLMarkerCall -Machine $Machine -Text ("Set " + $MountPoint)
    Save-FakeBLMachine $Machine
}

Function Remove-FakeBLMarker {
    # Machine.Throw["Remove-OZOHardwareTestMarker"] makes the removal fail
    $Machine = Get-FakeBLMachine
    If ($Machine.Throw.ContainsKey("Remove-OZOHardwareTestMarker")) { throw "Fake: Requested registry access is not allowed." }
    $Machine.Marker = $null
    Add-FakeBLMarkerCall -Machine $Machine -Text "Remove"
    Save-FakeBLMachine $Machine
}

Export-ModuleMember -Function @(
    "Get-FakeBLMachine", "Write-FakeBLRSoP", "Get-FakeBLMarker", "Set-FakeBLMarker", "Remove-FakeBLMarker",
    "Get-BitLockerVolume", "Add-BitLockerKeyProtector", "Remove-BitLockerKeyProtector", "Backup-BitLockerKeyProtector", "Enable-BitLocker", "Disable-BitLocker",
    "Suspend-BitLocker", "Resume-BitLocker", "Enable-BitLockerAutoUnlock", "Clear-BitLockerAutoUnlock",
    "Get-Volume", "Get-Tpm", "Get-CimInstance", "Invoke-CimMethod", "Get-WmiObject", "Confirm-SecureBootUEFI",
    "Restart-Computer", "Start-Sleep", "New-WinEvent", "Start-Process"
)
