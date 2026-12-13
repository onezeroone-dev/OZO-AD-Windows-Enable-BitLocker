#Requires -RunAsAdministrator
#Requires -Version 5.1
#Requires -PSEdition Desktop

<#PSScriptInfo
    .VERSION 1.2.0
    .GUID c253d6ab-fb10-4d07-b03c-f2b630a39fa1
    .AUTHOR Andy Lievertz <alievertz@onezeroone.dev>
    .COMPANYNAME One Zero One
    .COPYRIGHT This script is released under the terms of the GNU General Public License ("GPL") version 2.0.
    .TAGS
    .LICENSEURI https://github.com/onezeroone-dev/OZO-AD-Windows-Enable-BitLocker/blob/main/LICENSE
    .PROJECTURI https://github.com/onezeroone-dev/OZO-AD-Windows-Enable-BitLocker
    .ICONURI
    .EXTERNALMODULEDEPENDENCIES
    .REQUIREDSCRIPTS
    .EXTERNALSCRIPTDEPENDENCIES
    .RELEASENOTES https://github.com/onezeroone-dev/OZO-AD-Windows-Enable-BitLocker/blob/main/CHANGELOG.md
#>

<#
    .SYNOPSIS
    Enables BitLocker on the local fixed volumes, with a TPM protector on the operating system volume and recovery passwords backed up to Active Directory.
    .DESCRIPTION
    Enables BitLocker on all local fixed volumes after verifying that the endpoint meets the BitLocker prerequisites (the named GPO is applied, UEFI Secure Boot is on, and the TPM is ready) and has successfully recorded a recovery password in Active Directory.

    The operating system volume gets a TPM protector and a recovery password; any TPM-type protector (TPM, TPM and PIN, TPM and startup key, TPM and PIN and startup key) is accepted. Data volumes get a recovery password and automatic unlocking, and are processed only once the operating system volume is fully encrypted. Every recovery password is backed up to Active Directory on every run. Missing protectors are added to an encrypted volume in place: the script never decrypts a volume and never suspends BitLocker. A volume whose BitLocker protection is suspended is left alone with a warning. A volume that is encrypted with a clear key and no protectors (Windows device encryption waiting for activation) is activated. Paused encryption is resumed. A volume that is decrypting, is locked, or is in an unknown state is reported as a failure.

    Starting encryption of the operating system volume needs a restart, for the BitLocker hardware test. The script restarts the computer only when that restart is needed and the Restart parameter is given; otherwise it exits with 3010.
    .PARAMETER GPOName
    The name of the group policy containing the BitLocker settings. The script will proceed only if this GPO is applied.
    .PARAMETER Restart
    Restarts the computer, 30 seconds after a warning, when the operating system volume needs a restart for the BitLocker hardware test before it starts encrypting. When no restart is needed, the script doesn't restart the computer.
    .PARAMETER SkipSecureBootCheck
    By default, the script will proceed only if Secure Boot is on, however, Secure Boot is not a strict requirement for enabling BitLocker. Specifying this parameter will allow the script to continue even if Secure Boot is off.
    .PARAMETER WhatIf
    Shows what the script would change, without changing anything. The script still reads the Group Policy results, Secure Boot, the TPM and the volumes, and logs its messages.
    .PARAMETER Confirm
    Prompts you for confirmation before each change to a volume, each recovery password backup and the restart.
    .EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File ozo-ad-windows-enable-bitlocker.ps1 -GPOName "OZO BitLocker Settings Policy" -SkipSecureBootCheck
    .EXAMPLE
    ozo-ad-windows-enable-bitlocker -GPOName "All Workstations Settings" -Restart
    .INPUTS
    None. You can't pipe objects to this script.
    .OUTPUTS
    None. The script writes its messages to the event log and to the verbose stream. It never writes a recovery password to any stream.

    The exit code is 0 on success: every volume is compliant, encrypting, or suspended (with a warning); also with the WhatIf parameter, and when the Restart parameter started a needed restart. It is 3010 when the operating system volume needs a restart for the BitLocker hardware test and the Restart parameter wasn't given. It is 1 when a check or a change fails, or a volume is decrypting, locked or in an unknown state. Started from 32-bit Windows PowerShell on 64-bit Windows, the script runs itself again in 64-bit Windows PowerShell and exits with that run's exit code.
    .LINK
    https://github.com/onezeroone-dev/OZO-AD-Windows-Enable-BitLocker/blob/main/README.md
    .NOTES
    Messages are written to the Windows Event Viewer "One Zero One" provider. When this provider is not available, messages are written to the Microsoft-Windows-PowerShell provider with Event ID 4100.
#>
# Parameters
[CmdletBinding(SupportsShouldProcess = $true)]
Param (
    [Parameter(Mandatory = $true, HelpMessage = "BitLocker settings GPO name")][String]$GPOName,
    [Parameter(Mandatory = $false, HelpMessage = "Restarts the computer when the BitLocker hardware test needs a restart")][Switch]$Restart,
    [Parameter(Mandatory = $false, HelpMessage = "Disables checking if Secure Boot is on")][Switch]$SkipSecureBootCheck
)
# Use strict mode to catch uninitialized variables and missing properties
Set-StrictMode -Version Latest

# FUNCTIONS
# Write-OZOProvider function
Function Write-OZOProvider {
    <#
        .SYNOPSIS
        Writes a message to the One Zero One log, or to the PowerShell log when that provider isn't registered.
        .PARAMETER Message
        Specifies the message to write.
        .PARAMETER Level
        Specifies the message's level: Information, Warning or Error. The default is Information.
    #>
    # Parameters
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][String] $Message,
        [Parameter(Mandatory = $false)][ValidateSet("Information", "Warning", "Error")][String] $Level = "Information"
    )
    # Map the level to the provider's event ID
    [Int32] $Id = @{ "Information" = 1000; "Warning" = 1001; "Error" = 1002 }[$Level]
    # Set the script name to its published name, for when there is no script path
    [String] $ScriptName = "ozo-ad-windows-enable-bitlocker.ps1"
    # Determine if there is a script path
    If ([String]::IsNullOrEmpty($PSCommandPath) -eq $false) {
        # There is a script path; use its file name
        $ScriptName = Split-Path -Path $PSCommandPath -Leaf
    }
    # Write the message to the verbose stream as well
    Write-Verbose -Message ($Level + ": " + $Message)
    # Try to write to the One Zero One provider
    Try {
        New-WinEvent -ProviderName "One Zero One" -Id $Id -Payload @($ScriptName, $Message) -ErrorAction Stop
        # Success
    } Catch {
        # Failure; the provider is most likely not registered, so try the PowerShell provider
        Try {
            New-WinEvent -ProviderName "Microsoft-Windows-PowerShell" -Id 4100 -Payload @($ScriptName, "Script output.", $Message) -ErrorAction Stop
            # Success
        } Catch {
            # Failure; neither log accepted the message, so warn rather than fail the step that was logging
            Write-Warning -Message ("Unable to write to the event log: " + $Message)
        }
    }
}

# Test-OZOWow64Process function
Function Test-OZOWow64Process {
    <#
        .SYNOPSIS
        Returns true when this is a 32-bit process on 64-bit Windows.
    #>
    # Parameters
    [CmdletBinding()]
    [OutputType([Boolean])]
    Param ()
    # Return true when the operating system is 64-bit and this process isn't
    return ([Environment]::Is64BitOperatingSystem -eq $true -and [Environment]::Is64BitProcess -eq $false)
}

# ConvertTo-OZOQuotedArgument function
Function ConvertTo-OZOQuotedArgument {
    <#
        .SYNOPSIS
        Quotes one command-line argument so that a program reads it back unchanged.
        .DESCRIPTION
        Follows the rules that CommandLineToArgvW and the .NET runtime use to split a command line: backslashes before a double quote are doubled and the quote is escaped, and backslashes at the end are doubled so they don't escape the closing quote.
        .PARAMETER Value
        Specifies the argument.
    #>
    # Parameters
    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)][AllowEmptyString()][String] $Value
    )
    # Double the backslashes before each double quote, and escape the quote
    [String] $Escaped = [Regex]::Replace($Value, '(\\*)"', { Param ($Found) $Found.Groups[1].Value + $Found.Groups[1].Value + '\"' })
    # Double the backslashes at the end, so they don't escape the closing quote
    $Escaped = [Regex]::Replace($Escaped, '(\\+)$', { Param ($Found) $Found.Groups[1].Value + $Found.Groups[1].Value })
    # Return the quoted argument
    return ('"' + $Escaped + '"')
}

# Get-OZORelaunchArgument function
Function Get-OZORelaunchArgument {
    <#
        .SYNOPSIS
        Builds the command line that runs this script again in 64-bit Windows PowerShell, with the same parameters.
        .DESCRIPTION
        Passes on -GPOName, quoted so that the child reads it back unchanged, and -Restart, -SkipSecureBootCheck, -WhatIf, -Confirm, -Verbose and -Debug when they are set; a switch set to false is the default, so it is left out. Passes on -NonInteractive when this host was started with it.
        .PARAMETER ScriptPath
        Specifies the full path of this script.
        .PARAMETER BoundParameters
        Specifies this script's $PSBoundParameters.
        .PARAMETER HostArgument
        Specifies this host's command-line arguments. The default is [Environment]::GetCommandLineArgs().
    #>
    # Parameters
    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][String] $ScriptPath,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][Hashtable] $BoundParameters,
        [Parameter(Mandatory = $false)][AllowEmptyCollection()][String[]] $HostArgument = [Environment]::GetCommandLineArgs()
    )
    # Start with the profile and the execution policy; the operator already chose to run this file
    [System.Collections.Generic.List[String]] $Arguments = @("-NoProfile", "-ExecutionPolicy", "Bypass")
    # Determine if this host was started with -NonInteractive (any prefix from -noni up)
    If (@($HostArgument | Where-Object { $_ -match '^[-/]noni(n|nt|nte|nter|ntera|nterac|nteract|nteracti|nteractiv|nteractive)?$' }).Count -gt 0) {
        # Host was started with -NonInteractive; pass it on
        $Arguments.Add("-NonInteractive")
    }
    # Add the script path, quoted
    $Arguments.Add("-File")
    $Arguments.Add((ConvertTo-OZOQuotedArgument -Value $ScriptPath))
    # Determine if a GPO name was given
    If ($BoundParameters.ContainsKey("GPOName") -eq $true) {
        # GPO name was given; pass it on, quoted
        $Arguments.Add("-GPOName")
        $Arguments.Add((ConvertTo-OZOQuotedArgument -Value ([String]$BoundParameters["GPOName"])))
    }
    # Iterate over the switches this script passes on
    ForEach ($Name in @("Restart", "SkipSecureBootCheck", "WhatIf", "Confirm", "Verbose", "Debug")) {
        # Determine if the switch is set
        If ($BoundParameters.ContainsKey($Name) -eq $true -and [Boolean]$BoundParameters[$Name] -eq $true) {
            # Switch is set; pass it on
            $Arguments.Add("-" + $Name)
        }
    }
    # Return the arguments as one command line
    return ($Arguments -join " ")
}

# Invoke-OZOProcess function
Function Invoke-OZOProcess {
    <#
        .SYNOPSIS
        Starts a program in this console, waits for it and returns its exit code.
        .PARAMETER FilePath
        Specifies the program to start.
        .PARAMETER Arguments
        Specifies the program's command line, quoted as the program expects.
    #>
    # Parameters
    [CmdletBinding()]
    [OutputType([Int32])]
    Param (
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][String] $FilePath,
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][String] $Arguments
    )
    # Start without the shell, so the child shares this console and inherits this environment; Start-Process -Wait would lose the exit code
    $StartInfo = New-Object -TypeName System.Diagnostics.ProcessStartInfo -ArgumentList $FilePath, $Arguments
    $StartInfo.UseShellExecute = $false
    $Process = [System.Diagnostics.Process]::Start($StartInfo)
    # Try to wait for the program to finish
    Try {
        $Process.WaitForExit()
        # Success; return its exit code
        return [Int32]$Process.ExitCode
    } Finally {
        # Release the process
        $Process.Dispose()
    }
}

# Invoke-OZO64BitRelaunch function
Function Invoke-OZO64BitRelaunch {
    <#
        .SYNOPSIS
        Runs this script again in 64-bit Windows PowerShell and returns that run's exit code.
        .DESCRIPTION
        The BitLocker module works only in 64-bit PowerShell on 64-bit Windows. The relaunch uses Sysnative, which reaches the 64-bit System32 from a 32-bit process. An environment variable marks the child, so that a child that is somehow still 32-bit fails instead of relaunching again. Returns 1 when the relaunch can't run.
        .PARAMETER ScriptPath
        Specifies the full path of this script.
        .PARAMETER BoundParameters
        Specifies this script's $PSBoundParameters.
    #>
    # Parameters
    [CmdletBinding()]
    [OutputType([Int32])]
    Param (
        [Parameter(Mandatory = $true)][AllowEmptyString()][String] $ScriptPath,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][Hashtable] $BoundParameters
    )
    # Determine if this process is already a relaunch
    If ([Environment]::GetEnvironmentVariable("OZO_BL_RELAUNCHED", "Process") -eq "1") {
        # Process is a relaunch and still 32-bit; log an error
        Write-OZOProvider -Message "Still running in 32-bit PowerShell after relaunching; run this script from 64-bit Windows PowerShell." -Level "Error"
        # Return
        return 1
    }
    # Determine if there is no script file to run again
    If ([String]::IsNullOrEmpty($ScriptPath) -eq $true -or (Test-Path -LiteralPath $ScriptPath -PathType Leaf) -eq $false) {
        # There is no script file; log an error
        Write-OZOProvider -Message "Running in 32-bit PowerShell on 64-bit Windows, and the script file can't be found to relaunch it; run it from 64-bit Windows PowerShell." -Level "Error"
        # Return
        return 1
    }
    # Set the path of 64-bit Windows PowerShell; Sysnative exists only for 32-bit processes, where it reaches the 64-bit System32
    [String] $PowerShell = Join-Path -Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)) -ChildPath "Sysnative\WindowsPowerShell\v1.0\powershell.exe"
    Write-OZOProvider -Message "Running in 32-bit PowerShell on 64-bit Windows; relaunching in 64-bit Windows PowerShell." -Level "Information"
    # Mark the child as a relaunch; process scope only, and removed again afterwards
    [Environment]::SetEnvironmentVariable("OZO_BL_RELAUNCHED", "1", "Process")
    # Try to run this script in 64-bit Windows PowerShell
    Try {
        [Int32] $ExitCode = Invoke-OZOProcess -FilePath $PowerShell -Arguments (Get-OZORelaunchArgument -ScriptPath $ScriptPath -BoundParameters $BoundParameters)
        # Success
    } Catch {
        # Failure; log an error
        Write-OZOProvider -Message ("Unable to start " + $PowerShell + "; run this script from 64-bit Windows PowerShell. " + $_.Exception.Message) -Level "Error"
        # Return
        return 1
    } Finally {
        # Remove the relaunch mark
        [Environment]::SetEnvironmentVariable("OZO_BL_RELAUNCHED", $null, "Process")
    }
    # Log the child's exit code
    Write-OZOProvider -Message ("64-bit Windows PowerShell finished with exit code " + $ExitCode + ".") -Level "Information"
    # Return
    return $ExitCode
}

# Import-OZOBitLockerModule function
Function Import-OZOBitLockerModule {
    <#
        .SYNOPSIS
        Imports the BitLocker and TrustedPlatformModule modules; returns false when either can't be imported.
        .DESCRIPTION
        Turns -WhatIf off for the import, so that a script module imports completely even when the script runs with -WhatIf.
    #>
    # Parameters
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'powershell.exe -File script -WhatIf sets a global WhatIfPreference that script modules read; it is turned off for the import and restored in Finally.')]
    [CmdletBinding()]
    [OutputType([Boolean])]
    Param ()
    # Control variable
    [Boolean] $Return = $true
    # Save the global -WhatIf preference and turn it off, here and globally
    [Boolean] $SavedWhatIf = $global:WhatIfPreference
    $WhatIfPreference = $false
    Try {
        $global:WhatIfPreference = $false
        # Iterate over the modules
        ForEach ($Name in @("BitLocker", "TrustedPlatformModule")) {
            # Try to quietly import the module
            Try {
                Import-Module -Name $Name -ErrorAction Stop -Verbose:$false *> $null
                # Success
            } Catch {
                # Failure; log an error
                Write-OZOProvider -Message ("Error importing the " + $Name + " module. " + $_.Exception.Message) -Level "Error"
                $Return = $false
            }
        }
    } Finally {
        # Restore the global -WhatIf preference
        $global:WhatIfPreference = $SavedWhatIf
    }
    # Return
    return $Return
}

# Get-OZORSoPPath function
Function Get-OZORSoPPath {
    <#
        .SYNOPSIS
        Returns a new, unique path for the RSoP results file in the Windows Temp folder.
    #>
    # Parameters
    [CmdletBinding()]
    [OutputType([String])]
    Param ()
    # Return the path, from Windows, not from the windir variable, which unelevated code can change
    return (Join-Path -Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)) -ChildPath ("Temp\" + [Guid]::NewGuid().ToString() + "-RSoP.xml"))
}

# Get-OZORSoPXml function
Function Get-OZORSoPXml {
    <#
        .SYNOPSIS
        Runs gpresult for the computer and returns the Resultant Set of Policy as XML, or null when it can't be read.
    #>
    # Parameters
    [CmdletBinding()]
    [OutputType([System.Xml.XmlDocument])]
    Param ()
    # Set the paths; gpresult comes from System32, not from the windir variable, which unelevated code can change
    [String] $XmlPath = Get-OZORSoPPath
    [String] $GPResult = Join-Path -Path ([Environment]::SystemDirectory) -ChildPath "gpresult.exe"
    # Try to generate and read the RSoP; gpresult runs even under -WhatIf, because the checks need it
    Try {
        # Try to run gpresult
        Try {
            [Int32] $ExitCode = Invoke-OZOProcess -FilePath $GPResult -Arguments ('/scope computer /x "' + $XmlPath + '"')
            # Success
        } Catch {
            # Failure; log an error
            Write-OZOProvider -Message ("Unable to run " + $GPResult + ". " + $_.Exception.Message) -Level "Error"
            return $null
        }
        # Determine if gpresult failed
        If ($ExitCode -ne 0) {
            # gpresult failed; log an error
            Write-OZOProvider -Message ("Unable to generate the RSoP: gpresult.exe exited with code " + $ExitCode + ".") -Level "Error"
            return $null
        }
        # Try to read the XML
        Try {
            $Xml = New-Object -TypeName System.Xml.XmlDocument
            $Xml.Load($XmlPath)
            # Success; return the document (PowerShell doesn't unroll an XmlDocument)
            return $Xml
        } Catch {
            # Failure; log an error
            Write-OZOProvider -Message ("Unable to read the RSoP XML results file, " + $XmlPath + ". " + $_.Exception.Message) -Level "Error"
            return $null
        }
    } Finally {
        # Determine if the results file exists
        If ([System.IO.File]::Exists($XmlPath) -eq $true) {
            # Results file exists; try to delete it (not with Remove-Item, which -WhatIf would skip)
            Try {
                [System.IO.File]::Delete($XmlPath)
                # Success
            } Catch {
                # Failure; warn
                Write-OZOProvider -Message ("Failed to remove temporary RSoP XML results file, " + $XmlPath + ".") -Level "Warning"
            }
        }
    }
}

# Test-OZOGPOApplied function
Function Test-OZOGPOApplied {
    <#
        .SYNOPSIS
        Returns true when the named GPO is applied to the computer: listed in the RSoP, not access denied, not filtered out and valid.
        .PARAMETER Xml
        Specifies the RSoP XML from gpresult.
        .PARAMETER GPOName
        Specifies the GPO's name.
    #>
    # Parameters
    [CmdletBinding()]
    [OutputType([Boolean])]
    Param (
        [Parameter(Mandatory = $true)][System.Xml.XmlDocument] $Xml,
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][String] $GPOName
    )
    # Find the computer's GPOs with this name; local-name() ignores the RSoP namespaces
    $Matching = @($Xml.SelectNodes("/*[local-name()='Rsop']/*[local-name()='ComputerResults']/*[local-name()='GPO']") | Where-Object { $null -ne $_.SelectSingleNode("*[local-name()='Name']") -and $_.SelectSingleNode("*[local-name()='Name']").InnerText -eq $GPOName })
    # Determine if the GPO isn't listed
    If ($Matching.Count -eq 0) {
        # GPO isn't listed; log an error
        Write-OZOProvider -Message ($GPOName + " not found.") -Level "Error"
        return $false
    }
    # Control variable; the reason the last listed copy doesn't apply
    [String] $Reason = ""
    # Iterate over the listed copies (one per link)
    ForEach ($Gpo in $Matching) {
        # Read the flags; a missing flag doesn't count against the GPO
        [Hashtable] $Flag = @{}
        ForEach ($Name in @("AccessDenied", "FilterAllowed", "IsValid")) {
            $Node = $Gpo.SelectSingleNode("*[local-name()='" + $Name + "']")
            $Flag[$Name] = ""
            # Determine if the flag is present
            If ($null -ne $Node) {
                # Flag is present; keep its text
                $Flag[$Name] = $Node.InnerText.Trim().ToLowerInvariant()
            }
        }
        # Determine if access is denied, the WMI filter excludes the computer, or the GPO isn't valid
        If ($Flag["AccessDenied"] -eq "true") {
            $Reason = "Access is denied to " + $GPOName + "."
        } ElseIf ($Flag["FilterAllowed"] -eq "false") {
            $Reason = $GPOName + " is filtered out by its WMI filter."
        } ElseIf ($Flag["IsValid"] -eq "false") {
            $Reason = $GPOName + " is not valid."
        } Else {
            # This copy applies
            return $true
        }
    }
    # No copy applies; log the reason
    Write-OZOProvider -Message $Reason -Level "Error"
    return $false
}

# Test-OZOSecureBoot function
Function Test-OZOSecureBoot {
    <#
        .SYNOPSIS
        Returns true when UEFI Secure Boot is on, or when the check is skipped.
        .PARAMETER Skip
        Skips the check.
    #>
    # Parameters
    [CmdletBinding()]
    [OutputType([Boolean])]
    Param (
        [Parameter(Mandatory = $true)][Boolean] $Skip
    )
    # Determine if the check is skipped
    If ($Skip -eq $true) {
        # Check is skipped; log it
        Write-OZOProvider -Message "Skipping the Secure Boot check." -Level "Information"
        return $true
    }
    # Try to read the Secure Boot state; Confirm-SecureBootUEFI returns false, without an error, when Secure Boot is off
    Try {
        $State = Confirm-SecureBootUEFI -ErrorAction Stop
        # Success
    } Catch {
        # Failure; the computer may not support UEFI Secure Boot
        Write-OZOProvider -Message ("Unable to confirm that UEFI Secure Boot is on; this computer may not support it. " + $_.Exception.Message) -Level "Error"
        return $false
    }
    # Determine if Secure Boot is anything but on
    If ($State -ne $true) {
        # Secure Boot is off; log an error
        Write-OZOProvider -Message "UEFI Secure Boot is off. Turn it on, or use -SkipSecureBootCheck." -Level "Error"
        return $false
    }
    # Secure Boot is on
    return $true
}

# Test-OZOTpm function
Function Test-OZOTpm {
    <#
        .SYNOPSIS
        Returns true when the TPM is ready: for TPM 2.0, present, ready, enabled and activated; for TPM 1.2, present and ready.
    #>
    # Parameters
    [CmdletBinding()]
    [OutputType([Boolean])]
    Param ()
    # Try to read the TPM
    Try {
        $Tpm = Get-Tpm -ErrorAction Stop
        $SpecVersion = [String](Get-CimInstance -Namespace "root\CIMV2\Security\MicrosoftTpm" -ClassName "Win32_Tpm" -ErrorAction Stop | Select-Object -First 1 -ExpandProperty SpecVersion)
        # Success
    } Catch {
        # Failure; log an error
        Write-OZOProvider -Message ("TPM not found. " + $_.Exception.Message) -Level "Error"
        return $false
    }
    # Determine if this is TPM 2.0
    If (@($SpecVersion -split "," | ForEach-Object { $_.Trim() }) -contains "2.0") {
        # TPM 2.0; determine if it doesn't meet the requirements
        If (($Tpm.TpmPresent -and $Tpm.TpmReady -and $Tpm.TpmEnabled -and $Tpm.TpmActivated) -ne $true) {
            # One or more requirements not met
            Write-OZOProvider -Message "TPM 2.0 is not present and ready and enabled and activated." -Level "Error"
            return $false
        }
    } Else {
        # TPM 1.2; determine if it doesn't meet the requirements
        If (($Tpm.TpmPresent -and $Tpm.TpmReady) -ne $true) {
            # One or more requirements not met
            Write-OZOProvider -Message "TPM 1.2 is not present and ready." -Level "Error"
            return $false
        }
    }
    # TPM is ready
    return $true
}

# Get-OZOBitLockerVolume function
Function Get-OZOBitLockerVolume {
    <#
        .SYNOPSIS
        Reads the BitLocker volumes that have a drive letter and returns a snapshot of each, without any recovery password.
        .DESCRIPTION
        Each snapshot has MountPoint, VolumeType, VolumeStatus, ProtectionStatus, LockStatus, EncryptionPercentage, AutoUnlockEnabled, DriveType and Protectors (each with Type and Id). Volumes without a drive letter are left out; a volume mounted in a folder is left out with a warning. Turns -WhatIf off for the read: the BitLocker module reads every value through Invoke-CimMethod, which -WhatIf would skip. Throws when the volumes can't be read.
        .PARAMETER MountPoint
        Specifies one drive letter to read again, for example C:. By default, every volume is read.
    #>
    # Parameters
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'powershell.exe -File script -WhatIf sets a global WhatIfPreference that the BitLocker script module reads; it is turned off for the read and restored in Finally.')]
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)][AllowEmptyString()][String] $MountPoint = ""
    )
    # Save the global -WhatIf preference and turn it off, here and globally
    [Boolean] $SavedWhatIf = $global:WhatIfPreference
    $WhatIfPreference = $false
    Try {
        $global:WhatIfPreference = $false
        # Determine if one volume was asked for
        If ([String]::IsNullOrEmpty($MountPoint) -eq $false) {
            # One volume; read it
            $Volumes = @(Get-BitLockerVolume -MountPoint $MountPoint -ErrorAction Stop)
        } Else {
            # Every volume; read them
            $Volumes = @(Get-BitLockerVolume -ErrorAction Stop)
        }
        # Iterate over the volumes
        ForEach ($Volume in $Volumes) {
            [String] $Point = [String]$Volume.MountPoint
            # Determine if the volume has a drive letter (C: or C:\)
            If ($Point -match '^[A-Za-z]:\\?$') {
                # Volume has a drive letter; read its drive type
                [String] $DriveType = [String](Get-Volume -DriveLetter $Point[0] -ErrorAction Stop).DriveType
                # Return the snapshot; the protectors keep their type and ID only, never a recovery password
                [PSCustomObject]@{
                    MountPoint           = $Point.Substring(0, 2).ToUpperInvariant()
                    VolumeType           = [String]$Volume.VolumeType
                    VolumeStatus         = [String]$Volume.VolumeStatus
                    ProtectionStatus     = [String]$Volume.ProtectionStatus
                    LockStatus           = [String]$Volume.LockStatus
                    EncryptionPercentage = $Volume.EncryptionPercentage
                    AutoUnlockEnabled    = ($Volume.AutoUnlockEnabled -eq $true)
                    DriveType            = $DriveType
                    Protectors           = @($Volume.KeyProtector | Where-Object { $null -ne $_ } | ForEach-Object { [PSCustomObject]@{ Type = [String]$_.KeyProtectorType; Id = [String]$_.KeyProtectorId } })
                }
            } ElseIf ($Point -match '^[A-Za-z]:\\.+') {
                # Volume is mounted in a folder; warn and leave it out
                Write-OZOProvider -Message ($Point + " is a volume mounted in a folder; skipping.") -Level "Warning"
            }
        }
    } Finally {
        # Restore the global -WhatIf preference
        $global:WhatIfPreference = $SavedWhatIf
    }
}

# Get-OZOVolumeAction function
Function Get-OZOVolumeAction {
    <#
        .SYNOPSIS
        Decides what to do with one volume, from its snapshot. Changes nothing.
        .DESCRIPTION
        Returns one of: Skip (not a fixed volume), Refuse (locked, decrypting or unknown), Encrypt, PendingRestart (protectors in place, waiting for the hardware-test restart), Compliant, FixProtectors (encrypted, protectors missing), Activate (clear key, no protectors), Suspended (protection suspended, protectors present), InProgress (encrypting, protectors in place) or ResumeEncryption (encryption paused). The operating system volume needs a recovery password and any TPM-type protector; a data volume needs a recovery password.
        .PARAMETER Volume
        Specifies the volume's snapshot from Get-OZOBitLockerVolume.
    #>
    # Parameters
    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)][PSCustomObject] $Volume
    )
    # Read the protector types
    [String[]] $Types = @($Volume.Protectors | Where-Object { $null -ne $_ } | ForEach-Object { [String]$_.Type })
    [Boolean] $IsOS = ($Volume.VolumeType -eq "OperatingSystem")
    [Boolean] $HasRecoveryPassword = ($Types -contains "RecoveryPassword")
    [Boolean] $HasTpm = (@($Types | Where-Object { @("Tpm", "TpmPin", "TpmStartupKey", "TpmPinStartupKey") -contains $_ }).Count -gt 0)
    # A volume has its protectors when it has a recovery password and, for the operating system volume, any TPM-type protector
    [Boolean] $HasProtectors = ($HasRecoveryPassword -eq $true -and ($HasTpm -eq $true -or $IsOS -eq $false))
    # Determine if the volume isn't a fixed volume
    If ($Volume.DriveType -ne "Fixed") {
        return "Skip"
    }
    # Determine if the volume is locked, or its protection can't be read
    If ($Volume.LockStatus -eq "Locked" -or $Volume.ProtectionStatus -eq "Unknown") {
        return "Refuse"
    }
    # Switch on the volume status
    Switch ($Volume.VolumeStatus) {
        "FullyDecrypted" {
            # Determine if the operating system volume already has its protectors; it's waiting for the hardware-test restart
            If ($IsOS -eq $true -and $HasProtectors -eq $true) {
                return "PendingRestart"
            }
            return "Encrypt"
        }
        { @("FullyEncrypted", "FullyEncryptedWipeInProgress", "FullyEncryptedWipeSuspended") -contains $_ } {
            # Determine if protection is off
            If ($Volume.ProtectionStatus -eq "Off") {
                # Determine if there are no protectors (a clear key: device encryption waiting for activation)
                If ($Types.Count -eq 0) {
                    return "Activate"
                }
                # Protectors present; protection is suspended, which Windows or an administrator chose
                return "Suspended"
            }
            # Determine if the volume has its protectors
            If ($HasProtectors -eq $true) {
                return "Compliant"
            }
            return "FixProtectors"
        }
        "EncryptionInProgress" {
            # Determine if the volume has its protectors
            If ($HasProtectors -eq $true) {
                return "InProgress"
            }
            return "FixProtectors"
        }
        "EncryptionSuspended" {
            return "ResumeEncryption"
        }
    }
    # Decrypting, decryption paused, or a status this script doesn't know
    return "Refuse"
}

# Add-OZORecoveryPassword function
Function Add-OZORecoveryPassword {
    <#
        .SYNOPSIS
        Adds a recovery password protector to a volume. Returns Done, Skipped (-WhatIf, or not confirmed) or Failed.
        .PARAMETER MountPoint
        Specifies the volume's drive letter.
    #>
    # Parameters
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][String] $MountPoint
    )
    # Determine if the operator agrees (honours -WhatIf and -Confirm)
    If ($PSCmdlet.ShouldProcess($MountPoint, "Add a recovery password protector") -eq $false) {
        return "Skipped"
    }
    # Try to add the protector; the BitLocker module writes the new recovery password as a warning, so warnings and output are discarded
    Try {
        $null = Add-BitLockerKeyProtector -MountPoint $MountPoint -RecoveryPasswordProtector -WhatIf:$false -Confirm:$false -WarningAction SilentlyContinue -Verbose:$false -Debug:$false -ErrorAction Stop
        # Success
        Write-OZOProvider -Message ("Added a recovery password protector to " + $MountPoint + ".") -Level "Information"
        return "Done"
    } Catch {
        # Failure
        Write-OZOProvider -Message ("Error adding a recovery password protector to " + $MountPoint + ". " + $_.Exception.Message) -Level "Error"
        return "Failed"
    }
}

# Backup-OZORecoveryPassword function
Function Backup-OZORecoveryPassword {
    <#
        .SYNOPSIS
        Backs up every recovery password protector of a volume to Active Directory. Returns Done, Skipped (-WhatIf, or not confirmed) or Failed; Failed when any backup fails or there is no recovery password.
        .PARAMETER MountPoint
        Specifies the volume's drive letter.
        .PARAMETER Simulated
        Specifies that an earlier step was skipped by -WhatIf, so a missing recovery password is expected.
    #>
    # Parameters
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][String] $MountPoint,
        [Parameter(Mandatory = $false)][Switch] $Simulated
    )
    # Read the volume again, so recovery passwords added by this run are included
    [String[]] $Ids = @(Get-OZOBitLockerVolume -MountPoint $MountPoint | ForEach-Object { $_.Protectors } | Where-Object { $_.Type -eq "RecoveryPassword" } | ForEach-Object { $_.Id })
    # Determine if there is no recovery password to back up
    If ($Ids.Count -eq 0) {
        # Determine if an earlier step was only simulated
        If ($Simulated -eq $true) {
            return "Skipped"
        }
        # Nothing to back up; log an error
        Write-OZOProvider -Message ("No recovery password protector on " + $MountPoint + " to back up to Active Directory.") -Level "Error"
        return "Failed"
    }
    # Control variables
    [Boolean] $Failed = $false
    [Boolean] $Done = $false
    # Iterate over the recovery passwords; every one must be backed up
    ForEach ($Id in $Ids) {
        # Determine if the operator agrees (honours -WhatIf and -Confirm)
        If ($PSCmdlet.ShouldProcess(($MountPoint + " " + $Id), "Back up the recovery password protector to Active Directory")) {
            # Try to back up the protector
            Try {
                $null = Backup-BitLockerKeyProtector -MountPoint $MountPoint -KeyProtectorId $Id -WhatIf:$false -Confirm:$false -WarningAction SilentlyContinue -Verbose:$false -Debug:$false -ErrorAction Stop
                # Success
                Write-OZOProvider -Message ("Recovery password protector " + $Id + " for " + $MountPoint + " backed up to AD.") -Level "Information"
                $Done = $true
            } Catch {
                # Failure
                Write-OZOProvider -Message ("Error backing up recovery password protector " + $Id + " for " + $MountPoint + " to AD. " + $_.Exception.Message) -Level "Error"
                $Failed = $true
            }
        }
    }
    # Determine if any backup failed
    If ($Failed -eq $true) {
        return "Failed"
    }
    # Determine if any backup happened
    If ($Done -eq $true) {
        return "Done"
    }
    return "Skipped"
}

# Add-OZOTpmProtector function
Function Add-OZOTpmProtector {
    <#
        .SYNOPSIS
        Adds a TPM protector to a volume. Returns Done, Skipped (-WhatIf, or not confirmed) or Failed.
        .PARAMETER MountPoint
        Specifies the volume's drive letter.
    #>
    # Parameters
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][String] $MountPoint
    )
    # Determine if the operator agrees (honours -WhatIf and -Confirm)
    If ($PSCmdlet.ShouldProcess($MountPoint, "Add a TPM protector") -eq $false) {
        return "Skipped"
    }
    # Try to add the protector
    Try {
        $null = Add-BitLockerKeyProtector -MountPoint $MountPoint -TpmProtector -WhatIf:$false -Confirm:$false -WarningAction SilentlyContinue -Verbose:$false -Debug:$false -ErrorAction Stop
        # Success
        Write-OZOProvider -Message ("Added a TPM protector to " + $MountPoint + ".") -Level "Information"
        return "Done"
    } Catch {
        # Failure
        Write-OZOProvider -Message ("Error adding a TPM protector to " + $MountPoint + ". " + $_.Exception.Message) -Level "Error"
        return "Failed"
    }
}

# Remove-OZOKeyProtector function
Function Remove-OZOKeyProtector {
    <#
        .SYNOPSIS
        Removes one key protector from a volume, never the last one. Returns Done, Skipped (-WhatIf, or not confirmed) or Failed.
        .DESCRIPTION
        Removing the last protector of an encrypted volume would leave its key in the clear, so the function refuses when the protector is the volume's only one.
        .PARAMETER MountPoint
        Specifies the volume's drive letter.
        .PARAMETER KeyProtectorId
        Specifies the protector's ID.
    #>
    # Parameters
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][String] $MountPoint,
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][String] $KeyProtectorId
    )
    # Determine if the protector is the volume's only one
    If (@(Get-OZOBitLockerVolume -MountPoint $MountPoint | ForEach-Object { $_.Protectors } | Where-Object { $_.Id -ne $KeyProtectorId }).Count -eq 0) {
        # Only protector; refuse
        Write-OZOProvider -Message ("Not removing key protector " + $KeyProtectorId + " from " + $MountPoint + ", because it is the volume's only protector.") -Level "Error"
        return "Failed"
    }
    # Determine if the operator agrees (honours -WhatIf and -Confirm)
    If ($PSCmdlet.ShouldProcess(($MountPoint + " " + $KeyProtectorId), "Remove the key protector") -eq $false) {
        return "Skipped"
    }
    # Try to remove the protector
    Try {
        $null = Remove-BitLockerKeyProtector -MountPoint $MountPoint -KeyProtectorId $KeyProtectorId -WhatIf:$false -Confirm:$false -WarningAction SilentlyContinue -Verbose:$false -Debug:$false -ErrorAction Stop
        # Success
        Write-OZOProvider -Message ("Removed key protector " + $KeyProtectorId + " from " + $MountPoint + ".") -Level "Information"
        return "Done"
    } Catch {
        # Failure
        Write-OZOProvider -Message ("Unable to remove key protector " + $KeyProtectorId + " from " + $MountPoint + ". " + $_.Exception.Message) -Level "Error"
        return "Failed"
    }
}

# Enable-OZOBitLocker function
Function Enable-OZOBitLocker {
    <#
        .SYNOPSIS
        Enables BitLocker on the operating system volume with a TPM protector; encryption starts after the hardware-test restart. Returns Done, Skipped (-WhatIf, or not confirmed) or Failed.
        .PARAMETER MountPoint
        Specifies the volume's drive letter.
    #>
    # Parameters
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][String] $MountPoint
    )
    # Determine if the operator agrees (honours -WhatIf and -Confirm)
    If ($PSCmdlet.ShouldProcess($MountPoint, "Enable BitLocker with a TPM protector") -eq $false) {
        return "Skipped"
    }
    # Try to enable BitLocker; the BitLocker module writes the volume's recovery password as a warning, so warnings and output are discarded
    Try {
        $null = Enable-BitLocker -MountPoint $MountPoint -TpmProtector -WhatIf:$false -Confirm:$false -WarningAction SilentlyContinue -Verbose:$false -Debug:$false -ErrorAction Stop
        # Success
        Write-OZOProvider -Message ("Enabled BitLocker on " + $MountPoint + "; encryption starts after a restart, once the hardware test passes.") -Level "Information"
        return "Done"
    } Catch {
        # Failure
        Write-OZOProvider -Message ("Error enabling BitLocker on " + $MountPoint + ". " + $_.Exception.Message) -Level "Error"
        return "Failed"
    }
}

# Start-OZOConversion function
Function Start-OZOConversion {
    <#
        .SYNOPSIS
        Starts encrypting a fully decrypted data volume (Encrypt), or resumes paused encryption (ResumeConversion), through Win32_EncryptableVolume. Returns Done, Skipped (-WhatIf, or not confirmed) or Failed.
        .DESCRIPTION
        Neither method adds a protector, so a recovery password that was backed up first stays the volume's only recovery password.
        .PARAMETER MountPoint
        Specifies the volume's drive letter.
        .PARAMETER Method
        Specifies Encrypt or ResumeConversion.
    #>
    # Parameters
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)][ValidatePattern('^[A-Za-z]:$')][String] $MountPoint,
        [Parameter(Mandatory = $true)][ValidateSet("Encrypt", "ResumeConversion")][String] $Method
    )
    # Set the description of the change
    [String] $Description = @{ "Encrypt" = "Start encrypting"; "ResumeConversion" = "Resume encrypting" }[$Method]
    # Determine if the operator agrees (honours -WhatIf and -Confirm)
    If ($PSCmdlet.ShouldProcess($MountPoint, $Description) -eq $false) {
        return "Skipped"
    }
    # Try to call the method
    Try {
        $Volume = Get-CimInstance -Namespace "root\CIMV2\Security\MicrosoftVolumeEncryption" -ClassName "Win32_EncryptableVolume" -Filter ("DriveLetter = '" + $MountPoint + "'") -ErrorAction Stop
        $Result = Invoke-CimMethod -InputObject $Volume -MethodName $Method -WhatIf:$false -Confirm:$false -ErrorAction Stop
        # Determine if the method reported an error
        If ([UInt32]$Result.ReturnValue -ne 0) {
            throw ("Win32_EncryptableVolume." + $Method + " returned 0x" + ([UInt32]$Result.ReturnValue).ToString("X8") + ".")
        }
        # Success
        Write-OZOProvider -Message ($Description + " " + $MountPoint + ".") -Level "Information"
        return "Done"
    } Catch {
        # Failure
        Write-OZOProvider -Message ("Error trying to " + $Description.ToLowerInvariant() + " " + $MountPoint + ". " + $_.Exception.Message) -Level "Error"
        return "Failed"
    }
}

# Resume-OZOBitLocker function
Function Resume-OZOBitLocker {
    <#
        .SYNOPSIS
        Turns on protection for a volume that is encrypted with a clear key. Returns Done, Skipped (-WhatIf, or not confirmed) or Failed.
        .PARAMETER MountPoint
        Specifies the volume's drive letter.
    #>
    # Parameters
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][String] $MountPoint
    )
    # Determine if the operator agrees (honours -WhatIf and -Confirm)
    If ($PSCmdlet.ShouldProcess($MountPoint, "Turn on BitLocker protection") -eq $false) {
        return "Skipped"
    }
    # Try to turn protection on
    Try {
        $null = Resume-BitLocker -MountPoint $MountPoint -WhatIf:$false -Confirm:$false -WarningAction SilentlyContinue -Verbose:$false -Debug:$false -ErrorAction Stop
        # Success
        Write-OZOProvider -Message ("Turned on BitLocker protection for " + $MountPoint + ".") -Level "Information"
        return "Done"
    } Catch {
        # Failure
        Write-OZOProvider -Message ("Error turning on BitLocker protection for " + $MountPoint + ". " + $_.Exception.Message) -Level "Error"
        return "Failed"
    }
}

# Enable-OZOAutoUnlock function
Function Enable-OZOAutoUnlock {
    <#
        .SYNOPSIS
        Turns on automatic unlocking for a data volume. Returns Done, Skipped (-WhatIf, or not confirmed) or Failed.
        .PARAMETER MountPoint
        Specifies the volume's drive letter.
    #>
    # Parameters
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][String] $MountPoint
    )
    # Determine if the operator agrees (honours -WhatIf and -Confirm)
    If ($PSCmdlet.ShouldProcess($MountPoint, "Turn on automatic unlocking") -eq $false) {
        return "Skipped"
    }
    # Try to turn on automatic unlocking
    Try {
        $null = Enable-BitLockerAutoUnlock -MountPoint $MountPoint -WhatIf:$false -Confirm:$false -WarningAction SilentlyContinue -Verbose:$false -Debug:$false -ErrorAction Stop
        # Success
        Write-OZOProvider -Message ("Set auto-unlock for " + $MountPoint + ".") -Level "Information"
        return "Done"
    } Catch {
        # Failure
        Write-OZOProvider -Message ("Error setting auto-unlock on " + $MountPoint + ". " + $_.Exception.Message) -Level "Error"
        return "Failed"
    }
}

# Repair-OZOVolumeProtector function
Function Repair-OZOVolumeProtector {
    <#
        .SYNOPSIS
        Adds the protectors a volume is missing, in place, without removing any. Returns Done, Skipped (a step was skipped by -WhatIf or not confirmed) or Failed.
        .DESCRIPTION
        In this order: adds a recovery password when there is none; backs up every recovery password to Active Directory, stopping on any failure; then, for the operating system volume, adds a TPM protector when there is no TPM-type protector, or, for a data volume with AutoUnlock, turns on automatic unlocking when it is off.
        .PARAMETER Volume
        Specifies the volume's snapshot.
        .PARAMETER AutoUnlock
        Turns on automatic unlocking for a data volume.
    #>
    # Parameters
    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)][PSCustomObject] $Volume,
        [Parameter(Mandatory = $false)][Switch] $AutoUnlock
    )
    # Read the protector types
    [String[]] $Types = @($Volume.Protectors | Where-Object { $null -ne $_ } | ForEach-Object { [String]$_.Type })
    # Control variable; true once a step was skipped
    [Boolean] $Simulated = $false
    # Determine if the volume has no recovery password
    If (($Types -contains "RecoveryPassword") -eq $false) {
        # No recovery password; add one
        [String] $Result = Add-OZORecoveryPassword -MountPoint $Volume.MountPoint
        # Determine if adding it failed
        If ($Result -eq "Failed") {
            return "Failed"
        }
        $Simulated = ($Result -eq "Skipped")
    }
    # Back up every recovery password; nothing else changes unless they are all in Active Directory
    $Result = Backup-OZORecoveryPassword -MountPoint $Volume.MountPoint -Simulated:$Simulated
    # Determine if a backup failed
    If ($Result -eq "Failed") {
        return "Failed"
    }
    $Simulated = ($Simulated -eq $true -or $Result -eq "Skipped")
    # Determine if this is the operating system volume without any TPM-type protector
    If ($Volume.VolumeType -eq "OperatingSystem" -and @($Types | Where-Object { @("Tpm", "TpmPin", "TpmStartupKey", "TpmPinStartupKey") -contains $_ }).Count -eq 0) {
        # No TPM-type protector; add a TPM protector
        $Result = Add-OZOTpmProtector -MountPoint $Volume.MountPoint
        # Determine if adding it failed
        If ($Result -eq "Failed") {
            return "Failed"
        }
        $Simulated = ($Simulated -eq $true -or $Result -eq "Skipped")
    }
    # Determine if this is a data volume that should unlock automatically and doesn't
    If ($AutoUnlock -eq $true -and $Volume.VolumeType -eq "Data" -and $Volume.AutoUnlockEnabled -ne $true) {
        # Automatic unlocking is off; turn it on
        $Result = Enable-OZOAutoUnlock -MountPoint $Volume.MountPoint
        # Determine if turning it on failed
        If ($Result -eq "Failed") {
            return "Failed"
        }
        $Simulated = ($Simulated -eq $true -or $Result -eq "Skipped")
    }
    # Determine if any step was skipped
    If ($Simulated -eq $true) {
        return "Skipped"
    }
    return "Done"
}

# Invoke-OZOVolumeAction function
Function Invoke-OZOVolumeAction {
    <#
        .SYNOPSIS
        Carries out the action Get-OZOVolumeAction chose for one volume. Returns Done, RestartNeeded or Failed.
        .DESCRIPTION
        Never decrypts a volume, never suspends BitLocker and never removes a protector from an encrypted volume. On an operating system volume that isn't encrypted yet, a TPM-type protector left from an earlier attempt is replaced by a TPM protector when BitLocker is enabled, after the recovery password is backed up.
        .PARAMETER Volume
        Specifies the volume's snapshot.
        .PARAMETER Action
        Specifies the action.
    #>
    # Parameters
    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)][PSCustomObject] $Volume,
        [Parameter(Mandatory = $true)][ValidateSet("Skip", "Refuse", "Encrypt", "PendingRestart", "Compliant", "FixProtectors", "Activate", "Suspended", "InProgress", "ResumeEncryption")][String] $Action
    )
    # Local variables
    [String] $MountPoint = $Volume.MountPoint
    [Boolean] $IsOS = ($Volume.VolumeType -eq "OperatingSystem")
    # Switch on the action
    Switch ($Action) {
        "Skip" {
            # Not a fixed volume; warn
            Write-OZOProvider -Message ($MountPoint + " is a " + $Volume.DriveType + " volume; skipping.") -Level "Warning"
            return "Done"
        }
        "Refuse" {
            # Locked, decrypting or unknown; log an error and change nothing
            Write-OZOProvider -Message ($MountPoint + " is " + $Volume.VolumeStatus + " with protection " + $Volume.ProtectionStatus + " and lock status " + $Volume.LockStatus + "; this script changes nothing on a volume that is locked, decrypting or in an unknown state.") -Level "Error"
            return "Failed"
        }
        "Suspended" {
            # Protection is suspended; Windows resumes it after the restart an update may be waiting for, so leave it alone
            Write-OZOProvider -Message ($MountPoint + " is encrypted but BitLocker protection is suspended; leaving it alone. Windows resumes protection after the restart that the suspension is waiting for; to resume it now, run Resume-BitLocker -MountPoint " + $MountPoint + ".") -Level "Warning"
            return "Done"
        }
        "Compliant" {
            # Compliant; back up the recovery passwords again, the only proof that Active Directory has them
            Write-OZOProvider -Message ($MountPoint + " is encrypted and already has the correct protectors.") -Level "Information"
            If ((Backup-OZORecoveryPassword -MountPoint $MountPoint) -eq "Failed") { return "Failed" }
            return "Done"
        }
        "InProgress" {
            # Encrypting with the correct protectors; back up the recovery passwords
            Write-OZOProvider -Message ($MountPoint + " is encrypting (" + $Volume.EncryptionPercentage + "%) and has the correct protectors.") -Level "Information"
            If ((Backup-OZORecoveryPassword -MountPoint $MountPoint) -eq "Failed") { return "Failed" }
            return "Done"
        }
        "PendingRestart" {
            # Protectors in place, waiting for the hardware-test restart; back up the recovery passwords
            Write-OZOProvider -Message ($MountPoint + " is pending reboot: BitLocker is enabled and encryption starts after a restart, once the hardware test passes.") -Level "Warning"
            If ((Backup-OZORecoveryPassword -MountPoint $MountPoint) -eq "Failed") { return "Failed" }
            return "RestartNeeded"
        }
        "FixProtectors" {
            # Encrypted, protectors missing; add them in place
            Write-OZOProvider -Message ($MountPoint + " is encrypted but is missing required protectors; adding them without decrypting.") -Level "Warning"
            If ((Repair-OZOVolumeProtector -Volume $Volume -AutoUnlock) -eq "Failed") { return "Failed" }
            return "Done"
        }
        "Activate" {
            # Clear key and no protectors (device encryption waiting for activation); add the protectors, then turn protection on
            Write-OZOProvider -Message ($MountPoint + " is encrypted with a clear key and no protectors; activating BitLocker protection.") -Level "Warning"
            [String] $Result = Repair-OZOVolumeProtector -Volume $Volume
            # Determine if adding the protectors failed
            If ($Result -eq "Failed") { return "Failed" }
            # Determine if every protector was added (not -WhatIf)
            If ($Result -eq "Done") {
                # Protectors added; turn protection on
                If ((Resume-OZOBitLocker -MountPoint $MountPoint) -eq "Failed") { return "Failed" }
                # Determine if this is a data volume; turn on automatic unlocking
                If ($IsOS -eq $false -and $Volume.AutoUnlockEnabled -ne $true) {
                    If ((Enable-OZOAutoUnlock -MountPoint $MountPoint) -eq "Failed") { return "Failed" }
                }
            }
            return "Done"
        }
        "ResumeEncryption" {
            # Encryption paused; add any missing protectors, then resume it
            Write-OZOProvider -Message ($MountPoint + " has paused encryption; resuming it.") -Level "Warning"
            [String] $Result = Repair-OZOVolumeProtector -Volume $Volume
            If ($Result -eq "Failed") { return "Failed" }
            If ((Start-OZOConversion -MountPoint $MountPoint -Method "ResumeConversion") -eq "Failed") { return "Failed" }
            return "Done"
        }
        "Encrypt" {
            # Not encrypted; make sure a recovery password exists and is in Active Directory before anything else
            Write-OZOProvider -Message ($MountPoint + " is not encrypted; encrypting.") -Level "Warning"
            [String[]] $Types = @($Volume.Protectors | Where-Object { $null -ne $_ } | ForEach-Object { [String]$_.Type })
            [Boolean] $Simulated = $false
            # Determine if there is no recovery password
            If (($Types -contains "RecoveryPassword") -eq $false) {
                [String] $Result = Add-OZORecoveryPassword -MountPoint $MountPoint
                If ($Result -eq "Failed") { return "Failed" }
                $Simulated = ($Result -eq "Skipped")
            }
            $Result = Backup-OZORecoveryPassword -MountPoint $MountPoint -Simulated:$Simulated
            If ($Result -eq "Failed") { return "Failed" }
            # Determine if this is the operating system volume
            If ($IsOS -eq $true) {
                # Operating system volume; remove any TPM-type protector left from an earlier attempt, which Enable-BitLocker -TpmProtector replaces (the volume isn't encrypted, so no unlock path is lost)
                ForEach ($Protector in @($Volume.Protectors | Where-Object { $null -ne $_ -and @("Tpm", "TpmPin", "TpmStartupKey", "TpmPinStartupKey") -contains $_.Type })) {
                    If ((Remove-OZOKeyProtector -MountPoint $MountPoint -KeyProtectorId $Protector.Id) -eq "Failed") { return "Failed" }
                }
                # Enable BitLocker with a TPM protector; encryption starts after the hardware-test restart
                $Result = Enable-OZOBitLocker -MountPoint $MountPoint
                If ($Result -eq "Failed") { return "Failed" }
                return "RestartNeeded"
            }
            # Data volume; start encrypting without adding another recovery password, then turn on automatic unlocking
            If ((Start-OZOConversion -MountPoint $MountPoint -Method "Encrypt") -eq "Failed") { return "Failed" }
            # Determine if automatic unlocking is off
            If ($Volume.AutoUnlockEnabled -ne $true) {
                If ((Enable-OZOAutoUnlock -MountPoint $MountPoint) -eq "Failed") { return "Failed" }
            }
            return "Done"
        }
    }
}

# Restart-OZOComputer function
Function Restart-OZOComputer {
    <#
        .SYNOPSIS
        Restarts the computer 30 seconds after a warning. Returns Done, Skipped (-WhatIf, or not confirmed) or Failed.
    #>
    # Parameters
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([String])]
    Param ()
    # Determine if the operator agrees (honours -WhatIf and -Confirm)
    If ($PSCmdlet.ShouldProcess("this computer", "Restart in 30 seconds") -eq $false) {
        return "Skipped"
    }
    # Warn, wait 30 seconds, then restart
    Write-OZOProvider -Message "Computer will restart in 30 seconds." -Level "Warning"
    Start-Sleep -Seconds 30
    # Try to restart
    Try {
        Restart-Computer -Force -Confirm:$false -ErrorAction Stop
        # Success
        return "Done"
    } Catch {
        # Failure
        Write-OZOProvider -Message ("Unable to restart the computer. " + $_.Exception.Message) -Level "Error"
        return "Failed"
    }
}

# Invoke-OZOEnableBitLocker function
Function Invoke-OZOEnableBitLocker {
    <#
        .SYNOPSIS
        Checks the prerequisites, then processes the operating system volume and the data volumes. Returns the exit code: 0 success, 1 failure, 3010 restart needed.
        .PARAMETER GPOName
        Specifies the name of the GPO that must be applied.
        .PARAMETER Restart
        Specifies whether to restart when the hardware test needs it.
        .PARAMETER SkipSecureBootCheck
        Specifies whether to skip the Secure Boot check.
    #>
    # Parameters
    [CmdletBinding()]
    [OutputType([Int32])]
    Param (
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][String] $GPOName,
        [Parameter(Mandatory = $true)][Boolean] $Restart,
        [Parameter(Mandatory = $true)][Boolean] $SkipSecureBootCheck
    )
    # Determine if the modules can't be imported
    If ((Import-OZOBitLockerModule) -eq $false) {
        return 1
    }
    # Read the RSoP; determine if it can't be read
    $Rsop = Get-OZORSoPXml
    If ($null -eq $Rsop) {
        return 1
    }
    # Determine if the GPO isn't applied, Secure Boot isn't on (unless skipped), or the TPM isn't ready
    If ((Test-OZOGPOApplied -Xml $Rsop -GPOName $GPOName) -eq $false -or (Test-OZOSecureBoot -Skip $SkipSecureBootCheck) -eq $false -or (Test-OZOTpm) -eq $false) {
        return 1
    }
    # Try to read the volumes
    Try {
        $Volumes = @(Get-OZOBitLockerVolume)
        # Success
    } Catch {
        # Failure; log an error
        Write-OZOProvider -Message ("Unable to read the BitLocker volumes. " + $_.Exception.Message) -Level "Error"
        return 1
    }
    $OSVolumes = @($Volumes | Where-Object { $_.VolumeType -eq "OperatingSystem" })
    $DataVolumes = @($Volumes | Where-Object { $_.VolumeType -eq "Data" })
    Write-OZOProvider -Message ("Found " + $OSVolumes.Count + " OperatingSystem volumes and " + $DataVolumes.Count + " Data volumes.") -Level "Information"
    # Determine if there is no operating system volume
    If ($OSVolumes.Count -eq 0) {
        # No operating system volume; log an error
        Write-OZOProvider -Message "No operating system volume found." -Level "Error"
        return 1
    }
    # Control variable; each volume's result
    [System.Collections.Generic.List[String]] $Results = @()
    [Boolean] $OSReady = $true
    # Iterate over the operating system volumes
    ForEach ($Volume in $OSVolumes) {
        [String] $Result = Invoke-OZOVolumeAction -Volume $Volume -Action (Get-OZOVolumeAction -Volume $Volume)
        $Results.Add($Result)
        # Determine if the operating system volume isn't fully encrypted, or its step failed; data volumes then wait
        If (@("FullyEncrypted", "FullyEncryptedWipeInProgress", "FullyEncryptedWipeSuspended") -notcontains $Volume.VolumeStatus -or $Result -eq "Failed") {
            $OSReady = $false
        }
    }
    # Determine if the operating system volume is ready for the data volumes
    If ($OSReady -eq $true) {
        # Operating system volume is encrypted; iterate over the data volumes
        ForEach ($Volume in $DataVolumes) {
            $Results.Add((Invoke-OZOVolumeAction -Volume $Volume -Action (Get-OZOVolumeAction -Volume $Volume)))
        }
    } ElseIf ($DataVolumes.Count -gt 0) {
        # Operating system volume isn't encrypted; the data volumes wait for a later run
        Write-OZOProvider -Message "OS volume is not encrypted; skipping encrypting fixed volumes." -Level "Warning"
    }
    # Determine if any volume failed
    If ($Results -contains "Failed") {
        return 1
    }
    # Determine if no restart is needed
    If (($Results -contains "RestartNeeded") -eq $false) {
        Write-OZOProvider -Message "No restart needed." -Level "Information"
        return 0
    }
    # Determine if this is -WhatIf; nothing changed, so there is nothing to report
    If ($WhatIfPreference -eq $true) {
        Write-OZOProvider -Message "A restart would be needed for the BitLocker hardware test." -Level "Information"
        return 0
    }
    # Determine if the operator asked for the restart
    If ($Restart -eq $true) {
        # Switch on the restart's result
        Switch (Restart-OZOComputer) {
            "Done" { return 0 }
            "Failed" { return 1 }
        }
    }
    # Restart needed and not done; report it
    Write-OZOProvider -Message "A restart is needed for the BitLocker hardware test; encryption starts after it. Exiting with 3010." -Level "Warning"
    return 3010
}

# MAIN
# Control variable; the exit code is 0 for success, 1 for failure and 3010 for restart needed, or the 64-bit run's exit code after a relaunch
[Int32] $ExitCode = 1
# Try to run
Try {
    # Determine if this is 32-bit PowerShell on 64-bit Windows
    If ((Test-OZOWow64Process) -eq $true) {
        # Process is 32-bit; the BitLocker module needs 64-bit PowerShell, so run again in 64-bit Windows PowerShell and pass on its exit code
        $ExitCode = Invoke-OZO64BitRelaunch -ScriptPath $PSCommandPath -BoundParameters $PSBoundParameters
    } Else {
        # Process is native; run
        Write-OZOProvider -Message "Starting process." -Level "Information"
        $ExitCode = Invoke-OZOEnableBitLocker -GPOName $GPOName -Restart $Restart.IsPresent -SkipSecureBootCheck $SkipSecureBootCheck.IsPresent
        Write-OZOProvider -Message ("Process complete; exit code " + $ExitCode + ".") -Level "Information"
    }
    # Success
} Catch {
    # Failure; log the unexpected error and set the exit code to 1
    Write-OZOProvider -Message ("Unexpected error: " + $_.Exception.Message) -Level "Error"
    $ExitCode = 1
}
# Exit with the exit code
exit $ExitCode
