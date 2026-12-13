# Helpers for the ozo-ad-windows-enable-bitlocker unit tests. Dot-source this file in a BeforeAll block.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Test helpers that build fake state in TestDrive; they have no -WhatIf to honour.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'Child-run results live in globals so that every test file and helper can read them; inside a mock, $script: can mean the script under test (powershell-pitfalls.md).')]
Param ()
# Nothing here changes the computer: the fake machine is a file in Pester's TestDrive, and the fake BitLocker module refuses files outside TEMP.

# Paths
$script:OZORepoRoot   = [System.IO.Path]::GetFullPath((Join-Path -Path $PSScriptRoot -ChildPath "..\.."))
$script:OZOScriptName = "ozo-ad-windows-enable-bitlocker.ps1"
$script:OZOScriptPath = Join-Path -Path $script:OZORepoRoot -ChildPath $script:OZOScriptName
$script:OZOFakeModule = Join-Path -Path $PSScriptRoot -ChildPath "FakeBitLocker\FakeBitLocker.psm1"
# Matches any recovery password in the real 48-digit format
$script:OZORecoveryPasswordPattern = '\d{6}(-\d{6}){7}'
# The fake GPO name every machine has applied by default
$script:OZOGPOName = "OZO BitLocker"

Function Get-OZOScriptAst {
    # Parses a script file and returns its AST; throws on parse errors
    Param ([Parameter(Mandatory = $true)][String] $Path)
    $Tokens = $null
    $Errors = $null
    $Ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$Tokens, [ref]$Errors)
    If (@($Errors).Count -gt 0) { throw ("Parse errors in " + $Path + ": " + ($Errors -join "; ")) }
    return $Ast
}

Function Get-OZOFunctionScriptBlock {
    # Returns a script block that defines the script's functions (or only the named ones); dot-source it in the test's scope
    Param ([Parameter(Mandatory = $true)][String] $Path, [String[]] $Name = @())
    $Ast = Get-OZOScriptAst -Path $Path
    $Functions = @($Ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and ($Name.Count -eq 0 -or $Name -contains $_.Name) })
    return [ScriptBlock]::Create((($Functions | ForEach-Object { $_.Extent.Text }) -join "`r`n"))
}

Function Get-OZOTestDriveRoot {
    # Returns the file-system path of Pester's TestDrive, with a trailing backslash
    return ([System.IO.Path]::GetFullPath((Get-PSDrive -Name TestDrive).Root).TrimEnd("\") + "\")
}

Function New-OZOSandboxCopy {
    # Copies the script into a TestDrive folder under its own name without -RunAsAdministrator, so the tests run unelevated, and inserts the stubs just before "# MAIN".
    # Line 1 is "#Requires -RunAsAdministrator" from version 1.2.0 and "#Requires -Version 5.1 -RunAsAdministrator" in version 1.1.0.
    Param (
        [Parameter(Mandatory = $true)][String] $Path,
        [Parameter(Mandatory = $false)][String] $Stub = ""
    )
    $Lines = @(Get-Content -LiteralPath $Path)
    If ($Lines[0] -notmatch '^#Requires .*-RunAsAdministrator') { throw "Line 1 of the script doesn't require elevation; the sandbox copy would drift." }
    If (@($Lines | Select-Object -Skip 1 | Where-Object { $_ -match 'RunAsAdministrator' }).Count -gt 0) { throw "RunAsAdministrator appears after line 1." }
    $First = ($Lines[0] -replace ' ?-RunAsAdministrator', '').Trim()
    $Body = @($Lines[1..($Lines.Count - 1)])
    If ($First -ne "#Requires") { $Body = @($First) + $Body }
    If ($Stub -ne "") {
        $Index = [Array]::IndexOf($Body, "# MAIN")
        If ($Index -lt 0) { throw "No '# MAIN' line to insert the stubs before." }
        $Body = @($Body[0..($Index - 1)]) + @($Stub) + @($Body[$Index..($Body.Count - 1)])
    }
    $Folder = Join-Path -Path (Get-OZOTestDriveRoot) -ChildPath ("sut-" + [Guid]::NewGuid().ToString("N"))
    $null = New-Item -ItemType Directory -Path $Folder
    $Copy = Join-Path -Path $Folder -ChildPath $script:OZOScriptName
    [System.IO.File]::WriteAllText($Copy, (($Body -join "`r`n") + "`r`n"), [System.Text.Encoding]::ASCII)
    return $Copy
}

Function New-OZOVolume {
    # One volume on the fake machine, in the shape Get-BitLockerVolume reports; recovery passwords are 48-digit fakes
    Param (
        [String] $MountPoint = "C:",
        [ValidateSet("OperatingSystem", "Data")][String] $Type = "OperatingSystem",
        [String] $Status = "FullyEncrypted",
        [String] $Protection = "On",
        [String[]] $Protectors = @("Tpm", "RecoveryPassword"),
        [String] $Lock = "Unlocked",
        [String] $DriveType = "Fixed",
        [Switch] $AutoUnlock,
        [Int32] $Percent = -1,
        # The hardware test status GetHardwareTestStatus reports: None, Failed or Pending. By default Pending for an unencrypted operating system volume that has a TPM-type protector (Enable-BitLocker ran and waits for the restart), otherwise None.
        # Failed only in the state Windows documents: "Volume encryption did not start. All key protectors were removed." (gethardwareteststatus-win32-encryptablevolume), so an unencrypted operating system volume with no protectors
        [ValidateSet("", "None", "Failed", "Pending")][String] $HardwareTest = ""
    )
    If ($HardwareTest -eq "Failed" -and ($Type -ne "OperatingSystem" -or $Status -ne "FullyDecrypted" -or @($Protectors).Count -gt 0)) { throw "FAKE GUARD: Windows reports a failed hardware test only on a FullyDecrypted operating system volume with no key protectors." }
    If ($HardwareTest -eq "") { $HardwareTest = "None"; If ($Type -eq "OperatingSystem" -and $Status -eq "FullyDecrypted" -and @($Protectors | Where-Object { @("Tpm", "TpmPin", "TpmStartupKey", "TpmPinStartupKey") -contains $_ }).Count -gt 0) { $HardwareTest = "Pending" } }
    If ($Percent -lt 0) { $Percent = 100; If ($Status -eq "FullyDecrypted") { $Percent = 0 } ElseIf ($Status -like "*InProgress" -or $Status -like "*Suspended") { $Percent = 42 } }
    $List = New-Object -TypeName System.Collections.ArrayList
    $Number = 0
    ForEach ($Protector in $Protectors) {
        $Number++
        $Password = ""
        If ($Protector -eq "RecoveryPassword") { $Password = "999999-888888-777777-666666-555555-444444-333333-" + ([String]([Int32][Char]$MountPoint[0] * 10 + $Number)).PadLeft(6, "0") }
        $null = $List.Add(@{ KeyProtectorId = ("{" + $Protector.ToUpperInvariant() + "-" + $MountPoint.Substring(0, 1) + "-" + $Number + "}"); KeyProtectorType = $Protector; RecoveryPassword = $Password })
    }
    $Auto = $null
    If ($Type -eq "Data") { $Auto = [Boolean]$AutoUnlock }
    return @{ MountPoint = $MountPoint; VolumeType = $Type; VolumeStatus = $Status; ProtectionStatus = $Protection; LockStatus = $Lock; EncryptionPercentage = $Percent; AutoUnlockEnabled = $Auto; DriveType = $DriveType; KeyProtector = $List; HardwareTest = $HardwareTest }
}

Function New-OZOFakeMachine {
    # A compliant computer by default: the GPO applied, Secure Boot on, TPM 2.0 ready, C: encrypted with Tpm and a recovery password
    Param ([Object[]] $Volume = @((New-OZOVolume)))
    $Volumes = New-Object -TypeName System.Collections.ArrayList
    ForEach ($Item in $Volume) { $null = $Volumes.Add($Item) }
    return @{
        Volumes      = $Volumes
        SecureBoot   = "true"
        Tpm          = @{ TpmPresent = $true; TpmReady = $true; TpmEnabled = $true; TpmActivated = $true }
        SpecVersion  = "2.0, 0, 1.59"
        Gpo          = (New-Object -TypeName System.Collections.ArrayList (, @(@{ Name = $script:OZOGPOName; AccessDenied = "false"; FilterAllowed = "true"; IsValid = "true" })))
        GpresultExit = 0
        RSoPInvalid  = $false
        Fail         = @{}
        Throw        = @{}
        # Group Policy doesn't permit storing recovery information in AD: BackupRecoveryInformationToActiveDirectory returns S_FALSE (1), as Windows documents (G5)
        AdBackupForbidden     = $false
        # Test-only positive control (G6): ProtectKeyWithNumericalPassword prints the new recovery password on the warning stream, as the BitLocker module's commands do
        PrintRecoveryPassword = $false
        Calls        = (New-Object -TypeName System.Collections.ArrayList)
        Events       = (New-Object -TypeName System.Collections.ArrayList)
        SecretReads  = (New-Object -TypeName System.Collections.ArrayList)
        Counter      = 0
        # The hardware test marker the script keeps in the registry (D8): $null or @{ MountPoint; Started }; every write and removal is appended to MarkerCalls
        Marker       = $null
        MarkerCalls  = (New-Object -TypeName System.Collections.ArrayList)
    }
}

Function Invoke-OZOFakeRestart {
    # Restarts the fake machine between two runs, as Windows documents it: a pending hardware test passes (encryption starts) or fails (every key protector removed, status Failed);
    # a Failed status clears at the restart (gethardwareteststatus-win32-encryptablevolume). Clears Calls and Events so the next run's lists start empty; keeps the marker.
    Param ([Parameter(Mandatory = $true)][Hashtable] $Machine, [ValidateSet("Pass", "Fail")][String] $HardwareTest = "Pass")
    ForEach ($Volume in @($Machine.Volumes | Where-Object { $_.VolumeType -eq "OperatingSystem" })) {
        If ($Volume.HardwareTest -eq "Failed") {
            $Volume.HardwareTest = "None"
        } ElseIf ($Volume.HardwareTest -eq "Pending" -and $HardwareTest -eq "Pass") {
            $Volume.HardwareTest = "None"; $Volume.VolumeStatus = "EncryptionInProgress"; $Volume.ProtectionStatus = "On"; $Volume.EncryptionPercentage = 1
        } ElseIf ($Volume.HardwareTest -eq "Pending") {
            $Volume.HardwareTest = "Failed"; $Volume.KeyProtector = (New-Object -TypeName System.Collections.ArrayList)
        }
    }
    $Machine.Calls = (New-Object -TypeName System.Collections.ArrayList)
    $Machine.Events = (New-Object -TypeName System.Collections.ArrayList)
    $Machine.MarkerCalls = (New-Object -TypeName System.Collections.ArrayList)
    return $Machine
}

Function Set-OZOFakeMachine {
    # Writes the fake machine to a new file in TestDrive and points the fake module at it (in-process tests)
    Param ([Parameter(Mandatory = $true)][Hashtable] $Machine)
    $Path = Join-Path -Path (Get-OZOTestDriveRoot) -ChildPath ("machine-" + [Guid]::NewGuid().ToString("N") + ".xml")
    $Machine | Export-Clixml -LiteralPath $Path -Depth 10
    $env:OZO_BL_MACHINE = $Path
}

Function Get-OZOFakeMachineState {
    # Reads the fake machine back (in-process tests)
    return (Import-Clixml -LiteralPath $env:OZO_BL_MACHINE)
}

# Replacements for the script's registry helpers (D8): they keep the hardware test marker on the fake machine (FakeBitLocker's *-FakeBLMarker), so no test touches the real HKLM.
# Part of the child-run stubs below, and dot-sourced after the script's functions in Functions.Tests.ps1. They honour -WhatIf like the real helpers.
$script:OZOMarkerStub = @'
Function Get-OZOHardwareTestMarker { [CmdletBinding()] Param () return (Get-FakeBLMarker) }
Function Set-OZOHardwareTestMarker { [CmdletBinding(SupportsShouldProcess = $true)] Param ([String] $MountPoint) If ($PSCmdlet.ShouldProcess($MountPoint, "Record the start of the BitLocker hardware test") -eq $false) { return }; Set-FakeBLMarker -MountPoint $MountPoint -Started ([DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ", [System.Globalization.CultureInfo]::InvariantCulture)) }
Function Remove-OZOHardwareTestMarker { [CmdletBinding(SupportsShouldProcess = $true)] Param () If ($PSCmdlet.ShouldProcess("BitLocker hardware test marker", "Remove") -eq $false) { return }; Remove-FakeBLMarker }
'@

# The stubs for child runs, inserted just before "# MAIN": they import the fake module (whose functions win over the real cmdlets),
# replace Import-Module so the real BitLocker module never loads, and fake gpresult. Anything else runs as written.
$script:OZOStub = @'
# --- TEST STUBS (Tests\Support\OZOTestSupport.ps1) ---
If ([String]::IsNullOrEmpty($env:OZO_TEST_ROOT) -or $env:OZO_TEST_ROOT.StartsWith([System.IO.Path]::GetTempPath(), [System.StringComparison]::OrdinalIgnoreCase) -eq $false) { [Console]::WriteLine("STUB GUARD: OZO_TEST_ROOT isn't under TEMP"); exit 99 }
Microsoft.PowerShell.Core\Import-Module -Name $env:OZO_BL_FAKE -Force -ErrorAction Stop
Function Import-Module { Param ($Name, $ErrorAction, $Verbose) }
Function Get-OZORSoPPath { Join-Path -Path $env:OZO_TEST_ROOT -ChildPath ([Guid]::NewGuid().ToString() + "-RSoP.xml") }
Function Invoke-OZOProcess { Param ([String] $FilePath, [String] $Arguments) If ($FilePath -like "*\gpresult.exe") { [Console]::WriteLine("GPRESULT " + $FilePath); If ($Arguments -match '/x "([^"]+)"') { Write-FakeBLRSoP -Path $Matches[1] }; return [Int32](Get-FakeBLMachine).GpresultExit }; $StartInfo = New-Object -TypeName System.Diagnostics.ProcessStartInfo -ArgumentList $FilePath, $Arguments; $StartInfo.UseShellExecute = $false; $Child = [System.Diagnostics.Process]::Start($StartInfo); $Child.WaitForExit(); $Code = $Child.ExitCode; $Child.Dispose(); return $Code }
If ($env:OZO_ACTION_THROWS -eq "1") { Function Get-OZOVolumeAction { throw [System.InvalidOperationException]::new("Fake unexpected failure.") } }
[Console]::WriteLine("STUB Is64=" + [Environment]::Is64BitProcess + " GPOName=[" + $GPOName + "] Restart=" + [Boolean]$Restart + " Skip=" + [Boolean]$SkipSecureBootCheck)
'@ + "`r`n" + $script:OZOMarkerStub + "`r`n# --- END TEST STUBS ---"

Function ConvertTo-OZOTestArgument {
    # Quotes one argument for a Windows command line (an independent copy of the rules, so the tests don't trust the script's own quoting)
    Param ([AllowEmptyString()][String] $Value)
    $Builder = New-Object -TypeName System.Text.StringBuilder
    $null = $Builder.Append('"')
    $Slashes = 0
    ForEach ($Character in $Value.ToCharArray()) {
        If ($Character -eq '\') { $Slashes++; continue }
        If ($Character -eq '"') { $null = $Builder.Append([Char]'\', (2 * $Slashes + 1)).Append('"') } Else { $null = $Builder.Append([Char]'\', $Slashes).Append($Character) }
        $Slashes = 0
    }
    $null = $Builder.Append([Char]'\', (2 * $Slashes)).Append('"')
    return $Builder.ToString()
}

Function Send-OZOChildAnswer {
    # Writes answers for -Confirm prompts to a child powershell.exe's redirected stdin, then closes it. With stdin redirected the host shows no prompt but reads one line per answer.
    # The first line is a dummy ("x"): 5.1 can prefix stdin with a byte order mark, which spoils the first line, and "x" is no valid answer either way, so the host asks again
    # and reads the first real answer (powershell-pitfalls.md, "Testing prompts and mocks"). Never send an empty line: it means the default, Yes.
    Param ([Parameter(Mandatory = $true)][System.Diagnostics.Process] $Process, [Parameter(Mandatory = $true)][String[]] $Answer)
    ForEach ($Line in @("x") + $Answer) { $Process.StandardInput.WriteLine($Line) }
    $Process.StandardInput.Close()
}

Function Invoke-OZOWrapperChild {
    # Runs one call of the script's functions with -Confirm in a child powershell.exe against the current fake machine ($env:OZO_BL_MACHINE), answering the prompts from Answer;
    # returns what the call returned, as a string. A real ShouldProcess decline can't be faked in-process, so this is how a wrapper's answer to a No is tested (N3, G2).
    Param ([Parameter(Mandatory = $true)][String] $Call, [Parameter(Mandatory = $true)][String[]] $Answer)
    $Folder = Join-Path -Path (Get-OZOTestDriveRoot) -ChildPath ("wrapper-" + [Guid]::NewGuid().ToString("N"))
    $null = New-Item -ItemType Directory -Path $Folder
    $Harness = Join-Path -Path $Folder -ChildPath "harness.ps1"
    $Lines = @(
        '$ErrorActionPreference = "Stop"'
        ('. ''' + (Join-Path -Path $PSScriptRoot -ChildPath "OZOTestSupport.ps1").Replace("'", "''") + '''')
        'Microsoft.PowerShell.Core\Import-Module -Name $script:OZOFakeModule -Force'
        '. (Get-OZOFunctionScriptBlock -Path $script:OZOScriptPath)'
        '. ([ScriptBlock]::Create($script:OZOMarkerStub))'
        ('$Result = ' + $Call + ' -Confirm')
        '[Console]::WriteLine("RESULT=" + [String]$Result)'
    )
    [System.IO.File]::WriteAllText($Harness, (($Lines -join "`r`n") + "`r`n"), [System.Text.Encoding]::ASCII)
    $StartInfo = New-Object -TypeName System.Diagnostics.ProcessStartInfo -ArgumentList (Join-Path -Path $PSHOME -ChildPath "powershell.exe"), ("-NoProfile -ExecutionPolicy Bypass -File " + (ConvertTo-OZOTestArgument -Value $Harness))
    $StartInfo.UseShellExecute = $false
    $StartInfo.RedirectStandardOutput = $true
    $StartInfo.RedirectStandardError = $true
    $StartInfo.RedirectStandardInput = $true
    $Process = [System.Diagnostics.Process]::Start($StartInfo)
    Try {
        $ErrorTask = $Process.StandardError.ReadToEndAsync()
        Send-OZOChildAnswer -Process $Process -Answer $Answer
        $Output = $Process.StandardOutput.ReadToEnd()
        $Process.WaitForExit()
        $ErrorText = $ErrorTask.Result
    } Finally {
        $Process.Dispose()
    }
    $Line = @($Output -split "`r?`n" | Where-Object { $_ -like "RESULT=*" })
    If ($Line.Count -ne 1) { throw ("The wrapper child printed no single RESULT line. Output: " + $Output + " Errors: " + $ErrorText) }
    return $Line[0].Substring(7)
}

Function Invoke-OZOChild {
    # Runs a stubbed sandbox copy of the script in a child powershell.exe against a fake machine; sets $global:OZOOut, $global:OZOCode and $global:OZOMachine.
    # Mode File runs "powershell.exe -File copy args", as deployment tools do; Mode Command runs "& 'copy' args" inside -Command, as at a prompt.
    # Answer runs the child without -NonInteractive and writes each answer to its stdin, for -Confirm prompts (see Send-OZOChildAnswer).
    Param (
        [Parameter(Mandatory = $true)][String] $Target,
        [Parameter(Mandatory = $true)][Hashtable] $Machine,
        [String[]] $Argument = @("-GPOName", $script:OZOGPOName),
        [String] $PowerShell = (Join-Path -Path $PSHOME -ChildPath "powershell.exe"),
        [ValidateSet("File", "Command")][String] $Mode = "File",
        [Switch] $KeepWindir,
        [Switch] $ActionThrows,
        [String[]] $Answer = @()
    )
    $Copy = New-OZOSandboxCopy -Path $Target -Stub $script:OZOStub
    $Root = Join-Path -Path (Get-OZOTestDriveRoot) -ChildPath ("child-" + [Guid]::NewGuid().ToString("N"))
    $null = New-Item -ItemType Directory -Path (Join-Path -Path $Root -ChildPath "Temp")
    $MachinePath = Join-Path -Path $Root -ChildPath "machine.xml"
    $Machine | Export-Clixml -LiteralPath $MachinePath -Depth 10
    # Version 1.1.0 builds its temp file from windir; point it into the test folder (version 1.2.0 ignores windir)
    $Variables = @{ OZO_TEST_ROOT = $Root; OZO_BL_MACHINE = $MachinePath; OZO_BL_FAKE = $script:OZOFakeModule; OZO_BL_ECHO = "1"; OZO_ACTION_THROWS = "" }
    If (-not $KeepWindir) { $Variables["windir"] = $Root }
    If ($ActionThrows) { $Variables["OZO_ACTION_THROWS"] = "1" }
    $Saved = @{}
    Try {
        ForEach ($Key in $Variables.Keys) { $Saved[$Key] = [Environment]::GetEnvironmentVariable($Key, "Process"); [Environment]::SetEnvironmentVariable($Key, $Variables[$Key], "Process") }
        # Build the command line ourselves: 5.1's native argument passing drops embedded double quotes
        If ($Mode -eq "File") {
            $CommandLine = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File " + (ConvertTo-OZOTestArgument -Value $Copy) + " " + ((@($Argument) | ForEach-Object { If ($_ -like "-*") { $_ } Else { ConvertTo-OZOTestArgument -Value $_ } }) -join " ")
        } Else {
            $Quoted = @($Argument | ForEach-Object { If ($_ -like "-*") { $_ } Else { "'" + $_.Replace("'", "''") + "'" } }) -join " "
            $CommandLine = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command " + (ConvertTo-OZOTestArgument -Value ("& '" + $Copy.Replace("'", "''") + "' " + $Quoted + "; exit `$LASTEXITCODE"))
        }
        If ($Answer.Count -gt 0) { $CommandLine = $CommandLine.Replace("-NoProfile -NonInteractive ", "-NoProfile ") }
        $StartInfo = New-Object -TypeName System.Diagnostics.ProcessStartInfo -ArgumentList $PowerShell, $CommandLine
        $StartInfo.UseShellExecute = $false
        $StartInfo.RedirectStandardOutput = $true
        $StartInfo.RedirectStandardError = $true
        $StartInfo.RedirectStandardInput = ($Answer.Count -gt 0)
        $Process = [System.Diagnostics.Process]::Start($StartInfo)
        Try {
            $ErrorTask = $Process.StandardError.ReadToEndAsync()
            If ($Answer.Count -gt 0) { Send-OZOChildAnswer -Process $Process -Answer $Answer }
            $Output = $Process.StandardOutput.ReadToEnd()
            $Process.WaitForExit()
            $global:OZOCode = $Process.ExitCode
            $global:OZOOut = $Output + "`n" + $ErrorTask.Result
        } Finally {
            $Process.Dispose()
        }
    } Finally {
        ForEach ($Key in $Saved.Keys) { [Environment]::SetEnvironmentVariable($Key, $Saved[$Key], "Process") }
    }
    $global:OZOMachine = Import-Clixml -LiteralPath $MachinePath
}

Function Get-OZOChildCall {
    # The calls the last child run made that change something, in order, one string each
    return @($global:OZOMachine.Calls | ForEach-Object { [String]$_ })
}

Function Get-OZOChildSecretRead {
    # The times a recovery password entered PowerShell in the last child run (N1), one string each
    return @($global:OZOMachine.SecretReads | ForEach-Object { [String]$_ })
}

Function Get-OZOChildMarkerCall {
    # The hardware test marker writes and removals the last child run made, in order ("Set C:", "Remove")
    return @($global:OZOMachine.MarkerCalls | ForEach-Object { [String]$_ })
}

Function Get-OZOChildEvent {
    # The events the last child run wrote, joined with newlines
    return ((@($global:OZOMachine.Events) | ForEach-Object { [String]$_ }) -join "`n")
}
