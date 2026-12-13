# A fake of the commands ozo-ad-windows-enable-bitlocker.ps1 calls that read or change BitLocker, the TPM, Secure Boot, the event log or the computer.
# It is a script module on purpose: Microsoft's BitLocker module is one too, so -WhatIf reaches these fakes exactly as it reaches the real commands
# (a global $WhatIfPreference from "powershell.exe -File script -WhatIf", nothing from "& script -WhatIf").
# The fake machine is a hashtable in a CliXml file named by $env:OZO_BL_MACHINE, so a child process and the test that started it share it.
# Every call that changes something is appended to Machine.Calls; every event to Machine.Events. Nothing here touches the real computer.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Fakes that change only the fake machine file.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSShouldProcess', '', Justification = 'The fakes declare SupportsShouldProcess like the real commands, and some only record.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'Fakes of built-in cmdlets, by design.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Fakes accept the real commands parameters.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWMICmdlet', '', Justification = 'Fake of Get-WmiObject, which version 1.1.0 calls.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Child processes echo calls and events to the console on purpose, so a failing test shows them.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '', Justification = 'Fake recovery passwords, printed the way the real module prints them, so tests can prove the script hides them.')]
Param ()

$script:TpmTypes = @("Tpm", "TpmPin", "TpmStartupKey", "TpmPinStartupKey")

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

Function ConvertTo-FakeBLVolume {
    # The object Get-BitLockerVolume returns: the real properties, recovery passwords included, as the real one does
    Param ($Entry)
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
    Param ([String] $Password)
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
    If ($null -eq $MountPoint -or $MountPoint.Count -eq 0) { ForEach ($Entry in $Machine.Volumes) { ConvertTo-FakeBLVolume -Entry $Entry }; return }
    ForEach ($Point in $MountPoint) { ConvertTo-FakeBLVolume -Entry (Get-FakeBLVolumeEntry -Machine $Machine -MountPoint $Point) }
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
        Write-FakeBLRequiredAction -Password $Password
    }
    ConvertTo-FakeBLVolume -Entry $Entry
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
    Save-FakeBLMachine $Machine
    ConvertTo-FakeBLVolume -Entry $Entry
}

Function Backup-BitLockerKeyProtector {
    [CmdletBinding(SupportsShouldProcess = $true)]
    Param ([Parameter(Position = 0)][String[]] $MountPoint, [String] $KeyProtectorId)
    $Machine = Get-FakeBLMachine
    If ($PSCmdlet.ShouldProcess([String]$MountPoint) -eq $false) { return }
    Add-FakeBLCall -Machine $Machine -Text ("Backup-BitLockerKeyProtector " + $MountPoint + " " + $KeyProtectorId)
    Save-FakeBLMachine $Machine
    If (Test-FakeBLFail -Machine $Machine -Command "Backup-BitLockerKeyProtector" -Key @($KeyProtectorId, [String]$MountPoint)) { Write-Error -Message ("Fake: backing up " + $KeyProtectorId + " to AD failed."); return }
    ConvertTo-FakeBLVolume -Entry (Get-FakeBLVolumeEntry -Machine $Machine -MountPoint $MountPoint[0])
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
        If (@($Entry.KeyProtector | Where-Object { $script:TpmTypes -contains $_.KeyProtectorType }).Count -gt 0) { Save-FakeBLMachine $Machine; Write-Error -Message "Fake: FVE_E_PROTECTOR_EXISTS (0x80310031)."; return }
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
    If ($null -ne $First) { Write-FakeBLRequiredAction -Password $First.RecoveryPassword }
    ConvertTo-FakeBLVolume -Entry $Entry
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
    Save-FakeBLMachine $Machine
    ConvertTo-FakeBLVolume -Entry $Entry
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

Function Get-CimInstance {
    [CmdletBinding()]
    Param ($ClassName, $Namespace, $Filter)
    $Machine = Get-FakeBLMachine
    Switch ($ClassName) {
        "Win32_Tpm" { return [PSCustomObject]@{ SpecVersion = $Machine.SpecVersion } }
        "Win32_EncryptableVolume" {
            If ([String]$Filter -notmatch "DriveLetter = '([A-Z]:)'") { throw ("Fake: unexpected filter " + $Filter) }
            return [PSCustomObject]@{ DriveLetter = $Matches[1] }
        }
    }
    throw ("FAKE GUARD: unexpected Get-CimInstance " + $Namespace + " " + $ClassName)
}

Function Invoke-CimMethod {
    [CmdletBinding(SupportsShouldProcess = $true)]
    Param ($InputObject, $MethodName, $Arguments)
    $Machine = Get-FakeBLMachine
    If ($PSCmdlet.ShouldProcess([String]$MethodName) -eq $false) { return }
    $Point = [String]$InputObject.DriveLetter
    Add-FakeBLCall -Machine $Machine -Text ("Invoke-CimMethod " + $Point + " " + $MethodName)
    $Entry = Get-FakeBLVolumeEntry -Machine $Machine -MountPoint $Point
    If (Test-FakeBLFail -Machine $Machine -Command ("Invoke-CimMethod-" + $MethodName) -Key @($Point)) { Save-FakeBLMachine $Machine; return [PSCustomObject]@{ ReturnValue = [UInt32]2150694912 } }
    If (@("Encrypt", "ResumeConversion") -contains $MethodName) { $Entry.VolumeStatus = "EncryptionInProgress" } Else { throw ("FAKE GUARD: unexpected method " + $MethodName) }
    Save-FakeBLMachine $Machine
    return [PSCustomObject]@{ ReturnValue = [UInt32]0 }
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

Export-ModuleMember -Function @(
    "Get-FakeBLMachine", "Write-FakeBLRSoP",
    "Get-BitLockerVolume", "Add-BitLockerKeyProtector", "Remove-BitLockerKeyProtector", "Backup-BitLockerKeyProtector", "Enable-BitLocker", "Disable-BitLocker",
    "Suspend-BitLocker", "Resume-BitLocker", "Enable-BitLockerAutoUnlock", "Clear-BitLockerAutoUnlock",
    "Get-Volume", "Get-Tpm", "Get-CimInstance", "Invoke-CimMethod", "Get-WmiObject", "Confirm-SecureBootUEFI",
    "Restart-Computer", "Start-Sleep", "New-WinEvent", "Start-Process"
)
