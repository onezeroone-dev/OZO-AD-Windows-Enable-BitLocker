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

    The operating system volume gets a TPM protector and a recovery password; any TPM-type protector (TPM, TPM and PIN, TPM and startup key, TPM and PIN and startup key) is accepted. Data volumes get a recovery password and automatic unlocking, and are processed only once the operating system volume is fully encrypted. Every recovery password is backed up to Active Directory on every run. Missing protectors are added to an encrypted volume in place: the script never decrypts a volume and never suspends BitLocker. A volume whose BitLocker protection is suspended is left alone with a warning. A volume that is encrypted with a clear key and is missing its protectors (Windows device encryption waiting for activation, or an activation that stopped part way) is activated: for the operating system volume, that means no TPM-type protector; for a data volume, no recovery password. Paused encryption is resumed. A volume that is decrypting, is locked, or is in an unknown state is reported as a failure.

    Starting encryption of the operating system volume needs a restart, for the BitLocker hardware test. The script restarts the computer only when that restart is needed and the Restart parameter is given; otherwise it exits with 3010. If the hardware test failed, the script reports a failure, changes nothing and doesn't restart the computer for it. Windows removes every key protector when the test fails and clears the failed status at the next restart, so when the script starts the test it records the volume and the time (UTC) under HKLM:\SOFTWARE\OneZeroOne\OZO-AD-Windows-Enable-BitLocker. A later run that finds the operating system volume still unencrypted, with no key protectors, treats the test as failed. The record is removed once encryption is under way or complete. To try again after fixing the cause, use the RetryHardwareTest parameter.

    The script reads and changes volumes through the Win32_EncryptableVolume WMI class rather than through the BitLocker module's commands, so no recovery password ever passes through PowerShell, where module logging would record it.
    .PARAMETER GPOName
    The name of the group policy containing the BitLocker settings. The script will proceed only if this GPO is applied.
    .PARAMETER Restart
    Restarts the computer, 30 seconds after a warning, when the operating system volume needs a restart for the BitLocker hardware test before it starts encrypting. When no restart is needed, the script doesn't restart the computer.
    .PARAMETER SkipSecureBootCheck
    By default, the script will proceed only if Secure Boot is on, however, Secure Boot is not a strict requirement for enabling BitLocker. Specifying this parameter will allow the script to continue even if Secure Boot is off.
    .PARAMETER RetryHardwareTest
    Starts encrypting the operating system volume again after an earlier BitLocker hardware test failed. Use it once you have fixed the cause, which is usually the TPM or the firmware settings, such as the boot order. The script's record of the earlier test is replaced only once the test starts again; when nothing starts (Windows still reports the failed test, you decline a step at a Confirm prompt, you use WhatIf, or a step fails), the record stays, so a later run without RetryHardwareTest still reports the failure. While Windows still reports the failed test (until the next restart), the script still reports the failure and changes nothing.
    .PARAMETER WhatIf
    Shows what the script would change, without changing anything. The script still reads the Group Policy results, Secure Boot, the TPM and the volumes, and logs its messages.
    .PARAMETER Confirm
    Prompts you for confirmation before each change to a volume, each recovery password backup and the restart. When you decline a step, the later steps for that volume don't run.
    .EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -NonInteractive -NoProfile -File ozo-ad-windows-enable-bitlocker.ps1 -GPOName "OZO BitLocker Settings Policy" -SkipSecureBootCheck
    .EXAMPLE
    ozo-ad-windows-enable-bitlocker -GPOName "All Workstations Settings" -Restart
    .INPUTS
    None. You can't pipe objects to this script.
    .OUTPUTS
    None. The script writes its messages to the event log and to the verbose stream. It never writes a recovery password to any stream.

    The exit code is 0 on success: every volume is compliant, encrypting, or suspended (with a warning); also with the WhatIf parameter, and when the Restart parameter started a needed restart. It is 3010 when the operating system volume needs a restart for the BitLocker hardware test and the Restart parameter wasn't given. It is 1 when a check or a change fails, a volume is decrypting, locked or in an unknown state, or the BitLocker hardware test failed. Started from 32-bit Windows PowerShell on 64-bit Windows, the script runs itself again in 64-bit Windows PowerShell and exits with that run's exit code.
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
    [Parameter(Mandatory = $false, HelpMessage = "Disables checking if Secure Boot is on")][Switch]$SkipSecureBootCheck,
    [Parameter(Mandatory = $false, HelpMessage = "Starts the BitLocker hardware test again after it failed")][Switch]$RetryHardwareTest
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
        Passes on -GPOName, quoted so that the child reads it back unchanged, and -Restart, -SkipSecureBootCheck, -RetryHardwareTest, -WhatIf, -Confirm, -Verbose and -Debug when they are set; a switch set to false is the default, so it is left out. Passes on -NonInteractive when this host was started with it.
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
    ForEach ($Name in @("Restart", "SkipSecureBootCheck", "RetryHardwareTest", "WhatIf", "Confirm", "Verbose", "Debug")) {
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
        Imports the CimCmdlets, BitLocker, TrustedPlatformModule, SecureBoot and Storage modules from System32; returns false when any can't be imported.
        .DESCRIPTION
        Imports each module by its full path under System32\WindowsPowerShell\v1.0\Modules, never by name, so a module of the same name earlier in PSModulePath (for example in the user's Documents folder) can't stand in for it. The BitLocker module is imported as a check that BitLocker is installed; the script reads and changes volumes through Win32_EncryptableVolume. Turns -WhatIf off for the import, so that a script module imports completely even when the script runs with -WhatIf, and CimCmdlets, loaded here rather than on first use, prints no "What if" lines for setting its aliases. Turns confirmation off for the import too, so a run with -Confirm doesn't ask about each alias.
    #>
    # Parameters
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'powershell.exe -File script -WhatIf sets a global WhatIfPreference that script modules read; it is turned off for the import and restored in Finally.')]
    [CmdletBinding()]
    [OutputType([Boolean])]
    Param ()
    # Control variable
    [Boolean] $Return = $true
    # Set the folder of Windows' own modules, from System32, not from a variable unelevated code can change
    [String] $Modules = Join-Path -Path ([Environment]::SystemDirectory) -ChildPath "WindowsPowerShell\v1.0\Modules"
    # Save the global -WhatIf preference and turn it off, here and globally
    [Boolean] $SavedWhatIf = $global:WhatIfPreference
    $WhatIfPreference = $false
    # Turn confirmation off here, so a -Confirm run doesn't ask about each alias a module sets
    $ConfirmPreference = "None"
    Try {
        $global:WhatIfPreference = $false
        # Iterate over the modules
        ForEach ($Name in @("CimCmdlets", "BitLocker", "TrustedPlatformModule", "SecureBoot", "Storage")) {
            # Try to quietly import the module by its full path
            Try {
                Import-Module -Name (Join-Path -Path $Modules -ChildPath $Name) -ErrorAction Stop -Verbose:$false *> $null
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

# Get-OZOEncryptableVolume function
Function Get-OZOEncryptableVolume {
    <#
        .SYNOPSIS
        Returns the Win32_EncryptableVolume instance for one drive letter; throws when there is none.
        .PARAMETER MountPoint
        Specifies the volume's drive letter, for example C:.
    #>
    # Parameters
    [CmdletBinding()]
    [OutputType([Object])]
    Param (
        [Parameter(Mandatory = $true)][ValidatePattern('^[A-Za-z]:$')][String] $MountPoint
    )
    # Read the volume; Get-CimInstance only reads, so -WhatIf doesn't affect it
    $Volume = @(Get-CimInstance -Namespace "root\CIMV2\Security\MicrosoftVolumeEncryption" -ClassName "Win32_EncryptableVolume" -Filter ("DriveLetter = '" + $MountPoint.ToUpperInvariant() + "'") -ErrorAction Stop)
    # Determine if there is no such volume
    If ($Volume.Count -eq 0) {
        throw ("No BitLocker volume has the drive letter " + $MountPoint + ".")
    }
    # Return the instance
    return $Volume[0]
}

# Get-OZOVolumeProperty function
Function Get-OZOVolumeProperty {
    <#
        .SYNOPSIS
        Calls one Win32_EncryptableVolume method that reads state, and returns its result; throws when the method reports an error.
        .DESCRIPTION
        Accepts only methods that change nothing and return no recovery password, so PowerShell module logging never records one. Runs even under -WhatIf, which would make Invoke-CimMethod skip the read.
        .PARAMETER Volume
        Specifies the Win32_EncryptableVolume instance.
        .PARAMETER MethodName
        Specifies the method.
        .PARAMETER Arguments
        Specifies the method's arguments.
    #>
    # Parameters
    [CmdletBinding()]
    [OutputType([Object])]
    Param (
        [Parameter(Mandatory = $true)][ValidateNotNull()][Object] $Volume,
        [Parameter(Mandatory = $true)][ValidateSet("GetLockStatus", "GetConversionStatus", "GetProtectionStatus", "GetKeyProtectors", "GetKeyProtectorType", "IsAutoUnlockEnabled", "GetHardwareTestStatus")][String] $MethodName,
        [Parameter(Mandatory = $false)][Hashtable] $Arguments = @{}
    )
    # Build the call; Arguments only when there are any
    [Hashtable] $Call = @{ InputObject = $Volume; MethodName = $MethodName }
    # Determine if there are arguments
    If ($Arguments.Count -gt 0) {
        # Arguments given; pass them on
        $Call["Arguments"] = $Arguments
    }
    # Call the method, with -WhatIf off for this read
    $Result = Invoke-CimMethod @Call -WhatIf:$false -Confirm:$false -Verbose:$false -ErrorAction Stop
    # Determine if the method returned nothing, or an error
    If ($null -eq $Result -or [UInt32]$Result.ReturnValue -ne 0) {
        [String] $Code = "nothing"
        # Determine if there is a return value to report
        If ($null -ne $Result) {
            # Return value present; report it in hexadecimal
            $Code = "0x" + ([UInt32]$Result.ReturnValue).ToString("X8")
        }
        throw ("Win32_EncryptableVolume." + $MethodName + " returned " + $Code + ".")
    }
    # Return the result
    return $Result
}

# Invoke-OZOVolumeMethod function
Function Invoke-OZOVolumeMethod {
    <#
        .SYNOPSIS
        Calls one Win32_EncryptableVolume method that changes a volume or backs up a recovery password, and returns its result; throws when the method reports an error.
        .DESCRIPTION
        Asks nothing itself: every caller asks ShouldProcess first. No method here takes or returns a recovery password: a new recovery password is generated by Windows (NumericalPassword is null), so PowerShell module logging never records one.
        .PARAMETER MountPoint
        Specifies the volume's drive letter, for example C:.
        .PARAMETER MethodName
        Specifies the method.
        .PARAMETER Arguments
        Specifies the method's arguments.
    #>
    # Parameters
    [CmdletBinding()]
    [OutputType([Object])]
    Param (
        [Parameter(Mandatory = $true)][ValidatePattern('^[A-Za-z]:$')][String] $MountPoint,
        [Parameter(Mandatory = $true)][ValidateSet("ProtectKeyWithNumericalPassword", "BackupRecoveryInformationToActiveDirectory", "ProtectKeyWithTPM", "DeleteKeyProtector", "EncryptAfterHardwareTest", "Encrypt", "ResumeConversion", "EnableKeyProtectors", "ProtectKeyWithExternalKey", "EnableAutoUnlock")][String] $MethodName,
        [Parameter(Mandatory = $false)][Hashtable] $Arguments = @{}
    )
    # Build the call; Arguments only when there are any
    [Hashtable] $Call = @{ InputObject = (Get-OZOEncryptableVolume -MountPoint $MountPoint); MethodName = $MethodName }
    # Determine if there are arguments
    If ($Arguments.Count -gt 0) {
        # Arguments given; pass them on
        $Call["Arguments"] = $Arguments
    }
    # Call the method; the caller already asked ShouldProcess, so -WhatIf and -Confirm are off here
    $Result = Invoke-CimMethod @Call -WhatIf:$false -Confirm:$false -Verbose:$false -ErrorAction Stop
    # Determine if the method returned nothing, or an error
    If ($null -eq $Result -or [UInt32]$Result.ReturnValue -ne 0) {
        [String] $Code = "nothing"
        # Determine if there is a return value to report
        If ($null -ne $Result) {
            # Return value present; report it in hexadecimal
            $Code = "0x" + ([UInt32]$Result.ReturnValue).ToString("X8")
            # Determine if the Active Directory backup returned S_FALSE, which Windows documents as Group Policy not permitting it
            If ($MethodName -eq "BackupRecoveryInformationToActiveDirectory" -and [UInt32]$Result.ReturnValue -eq 1) {
                # S_FALSE; name the likely cause
                throw ("Win32_EncryptableVolume." + $MethodName + " returned " + $Code + " (S_FALSE): Group Policy doesn't permit storing BitLocker recovery information in Active Directory. The likely cause is the BitLocker GPO: check that it turns on backup of recovery information to AD DS for this drive type.")
            }
        }
        throw ("Win32_EncryptableVolume." + $MethodName + " returned " + $Code + ".")
    }
    # Return the result
    return $Result
}

# Get-OZOKeyProtector function
Function Get-OZOKeyProtector {
    <#
        .SYNOPSIS
        Returns the key protectors of one volume, each with Type and Id only; never a recovery password.
        .PARAMETER Volume
        Specifies the Win32_EncryptableVolume instance.
    #>
    # Parameters
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)][ValidateNotNull()][Object] $Volume
    )
    # The key protector types, in the order of Win32_EncryptableVolume.GetKeyProtectorType's numbers
    [String[]] $TypeNames = @("Unknown", "Tpm", "ExternalKey", "RecoveryPassword", "TpmPin", "TpmStartupKey", "TpmPinStartupKey", "PublicKey", "Password", "TpmNetworkKey", "AdAccountOrGroup")
    # Read the protector IDs; Windows returns none at all when the volume has no protectors
    [String[]] $Ids = @((Get-OZOVolumeProperty -Volume $Volume -MethodName "GetKeyProtectors").VolumeKeyProtectorID | Where-Object { [String]::IsNullOrEmpty($_) -eq $false })
    # Iterate over the protectors
    ForEach ($Id in $Ids) {
        # Read the protector's type
        [Int32] $Number = [Int32](Get-OZOVolumeProperty -Volume $Volume -MethodName "GetKeyProtectorType" -Arguments @{ VolumeKeyProtectorID = $Id }).KeyProtectorType
        [String] $Type = "Unknown"
        # Determine if the type is one this script knows
        If ($Number -ge 0 -and $Number -lt $TypeNames.Count) {
            # Known type; use its name
            $Type = $TypeNames[$Number]
        }
        # Return the protector
        [PSCustomObject]@{ Type = $Type; Id = $Id }
    }
}

# ConvertTo-OZOVolumeSnapshot function
Function ConvertTo-OZOVolumeSnapshot {
    <#
        .SYNOPSIS
        Reads one Win32_EncryptableVolume with a drive letter and returns its snapshot, without any recovery password.
        .PARAMETER Volume
        Specifies the Win32_EncryptableVolume instance.
        .PARAMETER SystemDrive
        Specifies the drive letter of the operating system volume, for example C:.
    #>
    # Parameters
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)][ValidateNotNull()][Object] $Volume,
        [Parameter(Mandatory = $true)][ValidatePattern('^[A-Za-z]:$')][String] $SystemDrive
    )
    [String] $Point = ([String]$Volume.DriveLetter).ToUpperInvariant()
    # The operating system volume is the one Windows runs from, as the BitLocker module decides it
    [Boolean] $IsOS = ($Point -eq $SystemDrive.ToUpperInvariant())
    # Read the lock status: 0 unlocked, 1 locked
    [String] $LockStatus = @{ 0 = "Unlocked"; 1 = "Locked" }[[Int32](Get-OZOVolumeProperty -Volume $Volume -MethodName "GetLockStatus").LockStatus]
    # Determine if the lock status isn't one this script knows
    If ([String]::IsNullOrEmpty($LockStatus) -eq $true) {
        $LockStatus = "Unknown"
    }
    # Control variables; a locked volume's conversion status can't be read, as in the BitLocker module
    [String] $VolumeStatus = ""
    $Percentage = $null
    # Determine if the volume is unlocked
    If ($LockStatus -eq "Unlocked") {
        # Unlocked; read the conversion status, and name it as the BitLocker module does (a wipe of free space shows as FullyEncryptedWipe*)
        $Conversion = Get-OZOVolumeProperty -Volume $Volume -MethodName "GetConversionStatus"
        $Percentage = [Int32]$Conversion.EncryptionPercentage
        $VolumeStatus = @{ 0 = "FullyDecrypted"; 1 = "FullyEncrypted"; 2 = "EncryptionInProgress"; 3 = "DecryptionInProgress"; 4 = "EncryptionSuspended"; 5 = "DecryptionSuspended" }[[Int32]$Conversion.ConversionStatus]
        # Determine if the conversion status isn't one this script knows
        If ([String]::IsNullOrEmpty($VolumeStatus) -eq $true) {
            $VolumeStatus = "Unknown" + [String]$Conversion.ConversionStatus
        } ElseIf ($VolumeStatus -eq "FullyEncrypted" -and [Int32]$Conversion.WipingStatus -eq 2) {
            $VolumeStatus = "FullyEncryptedWipeInProgress"
        } ElseIf ($VolumeStatus -eq "FullyEncrypted" -and [Int32]$Conversion.WipingStatus -eq 3) {
            $VolumeStatus = "FullyEncryptedWipeSuspended"
        }
    }
    # Read the protection status: 0 off, 1 on, 2 unknown
    [String] $ProtectionStatus = @{ 0 = "Off"; 1 = "On" }[[Int32](Get-OZOVolumeProperty -Volume $Volume -MethodName "GetProtectionStatus").ProtectionStatus]
    # Determine if the protection status is unknown
    If ([String]::IsNullOrEmpty($ProtectionStatus) -eq $true) {
        $ProtectionStatus = "Unknown"
    }
    # Control variables
    [Boolean] $AutoUnlockEnabled = $false
    [String] $HardwareTest = "None"
    [String] $HardwareTestError = "0x00000000"
    # Determine if this is the operating system volume
    If ($IsOS -eq $true) {
        # Operating system volume; try to read the BitLocker hardware test status: 0 none pending or failed, 1 failed, 2 pending
        Try {
            $Test = Get-OZOVolumeProperty -Volume $Volume -MethodName "GetHardwareTestStatus"
            $HardwareTest = @{ 0 = "None"; 1 = "Failed"; 2 = "Pending" }[[Int32]$Test.TestStatus]
            $HardwareTestError = "0x" + ([UInt32]$Test.TestError).ToString("X8")
            # Determine if the status isn't one this script knows
            If ([String]::IsNullOrEmpty($HardwareTest) -eq $true) {
                $HardwareTest = "Unknown"
            }
            # Success
        } Catch {
            # Failure; the status stays unknown, which counts as pending
            $HardwareTest = "Unknown"
            Write-Verbose -Message ("Unable to read the BitLocker hardware test status of " + $Point + ". " + $_.Exception.Message)
        }
    } Else {
        # Data volume; try to read whether it unlocks automatically
        Try {
            $AutoUnlockEnabled = ((Get-OZOVolumeProperty -Volume $Volume -MethodName "IsAutoUnlockEnabled").IsAutoUnlockEnabled -eq $true)
            # Success
        } Catch {
            # Failure; as in the BitLocker module, this means the setting doesn't apply to the volume
            Write-Verbose -Message ("Unable to read whether " + $Point + " unlocks automatically. " + $_.Exception.Message)
        }
    }
    # Try to read the protectors
    $Protectors = @()
    Try {
        $Protectors = @(Get-OZOKeyProtector -Volume $Volume)
        # Success
    } Catch {
        # Failure; determine if the volume is unlocked, where this is an error
        If ($LockStatus -eq "Unlocked") {
            throw
        }
        # Volume is locked, which the script refuses anyway; leave the protectors out
        Write-Verbose -Message ("Unable to read the key protectors of locked volume " + $Point + ". " + $_.Exception.Message)
    }
    # Return the snapshot
    [PSCustomObject]@{
        MountPoint           = $Point
        VolumeType           = @{ $true = "OperatingSystem"; $false = "Data" }[$IsOS]
        VolumeStatus         = $VolumeStatus
        ProtectionStatus     = $ProtectionStatus
        LockStatus           = $LockStatus
        EncryptionPercentage = $Percentage
        AutoUnlockEnabled    = $AutoUnlockEnabled
        DriveType            = [String](Get-Volume -DriveLetter $Point[0] -ErrorAction Stop).DriveType
        HardwareTest         = $HardwareTest
        HardwareTestError    = $HardwareTestError
        Protectors           = $Protectors
    }
}

# Get-OZOBitLockerVolume function
Function Get-OZOBitLockerVolume {
    <#
        .SYNOPSIS
        Reads the BitLocker volumes that have a drive letter and returns a snapshot of each, without any recovery password.
        .DESCRIPTION
        Each snapshot has MountPoint, VolumeType, VolumeStatus, ProtectionStatus, LockStatus, EncryptionPercentage, AutoUnlockEnabled, DriveType, HardwareTest (None, Failed, Pending or Unknown; operating system volume only), HardwareTestError and Protectors (each with Type and Id). Reads through Win32_EncryptableVolume, never through the BitLocker module, which passes every recovery password through PowerShell, where module logging would record it. Volumes without a drive letter are left out; a volume mounted in a folder is left out with a warning. Turns -WhatIf off for the read. Throws when the volumes can't be read.
        .PARAMETER MountPoint
        Specifies one drive letter to read again, for example C:. By default, every volume is read.
    #>
    # Parameters
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'powershell.exe -File script -WhatIf sets a global WhatIfPreference that script and CDXML modules read; it is turned off for the read and restored in Finally.')]
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)][AllowEmptyString()][String] $MountPoint = ""
    )
    # Set the drive letter of the operating system volume, from System32, not from the SystemDrive variable, which unelevated code can change
    [String] $SystemDrive = [System.IO.Path]::GetPathRoot([Environment]::SystemDirectory).Substring(0, 2).ToUpperInvariant()
    # Save the global -WhatIf preference and turn it off, here and globally
    [Boolean] $SavedWhatIf = $global:WhatIfPreference
    $WhatIfPreference = $false
    Try {
        $global:WhatIfPreference = $false
        # Determine if one volume was asked for
        If ([String]::IsNullOrEmpty($MountPoint) -eq $false) {
            # One volume; read it
            $Volumes = @(Get-OZOEncryptableVolume -MountPoint $MountPoint.Substring(0, 2))
        } Else {
            # Every volume; read them
            $Volumes = @(Get-CimInstance -Namespace "root\CIMV2\Security\MicrosoftVolumeEncryption" -ClassName "Win32_EncryptableVolume" -ErrorAction Stop)
        }
        # Control variable; the mount points of every volume, read only when a volume has no drive letter
        $Mounts = $null
        # Iterate over the volumes
        ForEach ($Volume in $Volumes) {
            # Determine if the volume has a drive letter
            If ([String]$Volume.DriveLetter -match '^[A-Za-z]:$') {
                # Volume has a drive letter; return its snapshot
                ConvertTo-OZOVolumeSnapshot -Volume $Volume -SystemDrive $SystemDrive
            } Else {
                # No drive letter; try to find out whether it is mounted in a folder
                Try {
                    # Determine if the mount points haven't been read yet
                    If ($null -eq $Mounts) {
                        $Mounts = @(Get-CimInstance -ClassName "Win32_Volume" -ErrorAction Stop)
                    }
                    # Iterate over the volume's folder mount points
                    ForEach ($Name in @($Mounts | Where-Object { [String]$_.DeviceID -eq [String]$Volume.DeviceID } | ForEach-Object { [String]$_.Name } | Where-Object { $_ -match '^[A-Za-z]:\\.+' })) {
                        # Volume is mounted in a folder; warn and leave it out
                        Write-OZOProvider -Message ($Name.TrimEnd("\") + " is a volume mounted in a folder; skipping.") -Level "Warning"
                    }
                    # Success
                } Catch {
                    # Failure; the volume is left out either way
                    Write-OZOProvider -Message ("Unable to read where volume " + [String]$Volume.DeviceID + " is mounted; skipping it. " + $_.Exception.Message) -Level "Warning"
                }
            }
        }
    } Finally {
        # Restore the global -WhatIf preference
        $global:WhatIfPreference = $SavedWhatIf
    }
}

# Get-OZOHardwareTestMarker function
Function Get-OZOHardwareTestMarker {
    <#
        .SYNOPSIS
        Reads the record this script keeps when it starts the BitLocker hardware test, and returns it with MountPoint and Started (UTC), or nothing when there is none. Throws when it can't be read.
        .DESCRIPTION
        The record is the HardwareTestVolume and HardwareTestStarted values under HKLM:\SOFTWARE\OneZeroOne\OZO-AD-Windows-Enable-BitLocker.
    #>
    # Parameters
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ()
    [String] $Key = "HKLM:\SOFTWARE\OneZeroOne\OZO-AD-Windows-Enable-BitLocker"
    # Determine if the key doesn't exist
    If ((Test-Path -LiteralPath $Key -PathType Container) -eq $false) {
        return $null
    }
    $Values = Get-ItemProperty -LiteralPath $Key -ErrorAction Stop
    # Determine if no volume is recorded
    If ($null -eq $Values.PSObject.Properties["HardwareTestVolume"] -or [String]::IsNullOrEmpty([String]$Values.HardwareTestVolume) -eq $true) {
        return $null
    }
    [String] $Started = ""
    # Determine if the start time is recorded
    If ($null -ne $Values.PSObject.Properties["HardwareTestStarted"]) {
        $Started = [String]$Values.HardwareTestStarted
    }
    return [PSCustomObject]@{ MountPoint = [String]$Values.HardwareTestVolume; Started = $Started }
}

# Set-OZOHardwareTestMarker function
Function Set-OZOHardwareTestMarker {
    <#
        .SYNOPSIS
        Records that this script started the BitLocker hardware test on a volume, with the time (UTC). Throws when it can't be written.
        .DESCRIPTION
        Writes HardwareTestVolume and HardwareTestStarted under HKLM:\SOFTWARE\OneZeroOne\OZO-AD-Windows-Enable-BitLocker, creating the key only when it's missing (New-Item -Force on an existing key would remove its values).
        .PARAMETER MountPoint
        Specifies the volume's drive letter.
    #>
    # Parameters
    [CmdletBinding(SupportsShouldProcess = $true)]
    Param (
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][String] $MountPoint
    )
    [String] $Key = "HKLM:\SOFTWARE\OneZeroOne\OZO-AD-Windows-Enable-BitLocker"
    # Determine if the operator agrees (honours -WhatIf and -Confirm)
    If ($PSCmdlet.ShouldProcess($Key, "Record the start of the BitLocker hardware test on " + $MountPoint) -eq $false) { return }
    # Determine if the key doesn't exist
    If ((Test-Path -LiteralPath $Key -PathType Container) -eq $false) {
        $null = New-Item -Path $Key -Force -WhatIf:$false -Confirm:$false -ErrorAction Stop
    }
    $null = New-ItemProperty -LiteralPath $Key -Name "HardwareTestVolume" -Value $MountPoint -PropertyType String -Force -WhatIf:$false -Confirm:$false -ErrorAction Stop
    $null = New-ItemProperty -LiteralPath $Key -Name "HardwareTestStarted" -Value ([DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ", [System.Globalization.CultureInfo]::InvariantCulture)) -PropertyType String -Force -WhatIf:$false -Confirm:$false -ErrorAction Stop
}

# Remove-OZOHardwareTestMarker function
Function Remove-OZOHardwareTestMarker {
    <#
        .SYNOPSIS
        Removes the record of a started BitLocker hardware test, if there is one. Throws when it can't be removed.
    #>
    # Parameters
    [CmdletBinding(SupportsShouldProcess = $true)]
    Param ()
    [String] $Key = "HKLM:\SOFTWARE\OneZeroOne\OZO-AD-Windows-Enable-BitLocker"
    # Determine if the operator agrees (honours -WhatIf and -Confirm)
    If ($PSCmdlet.ShouldProcess($Key, "Remove the record of the BitLocker hardware test") -eq $false) { return }
    # Determine if the key doesn't exist
    If ((Test-Path -LiteralPath $Key -PathType Container) -eq $false) {
        return
    }
    $Values = Get-ItemProperty -LiteralPath $Key -ErrorAction Stop
    # Iterate over the record's values
    ForEach ($Name in @("HardwareTestVolume", "HardwareTestStarted")) {
        # Determine if the value exists
        If ($null -ne $Values.PSObject.Properties[$Name]) {
            Remove-ItemProperty -LiteralPath $Key -Name $Name -WhatIf:$false -Confirm:$false -ErrorAction Stop
        }
    }
}

# Get-OZOVolumeAction function
Function Get-OZOVolumeAction {
    <#
        .SYNOPSIS
        Decides what to do with one volume, from its snapshot. Changes nothing.
        .DESCRIPTION
        Returns one of: Skip (not a fixed volume), Refuse (locked, decrypting or unknown), Encrypt, PendingRestart (protectors in place, waiting for the hardware-test restart), HardwareTestFailed (operating system volume not encrypted and the hardware test failed, or, with no key protectors left, an earlier run started it), Compliant, FixProtectors (encrypted, protectors missing), Activate (clear key; the operating system volume has no TPM-type protector, or a data volume no recovery password), Suspended (protection suspended, those protectors present), InProgress (encrypting, protectors in place) or ResumeEncryption (encryption paused). The operating system volume needs a recovery password and any TPM-type protector; a data volume needs a recovery password. An unencrypted operating system volume with its protectors but no hardware test pending is encrypted again: Enable-BitLocker never finished.
        .PARAMETER Volume
        Specifies the volume's snapshot from Get-OZOBitLockerVolume.
        .PARAMETER HardwareTestStarted
        Specifies that an earlier run started the hardware test on this volume (the record Set-OZOHardwareTestMarker writes).
    #>
    # Parameters
    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)][PSCustomObject] $Volume,
        [Parameter(Mandatory = $false)][Boolean] $HardwareTestStarted = $false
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
            # Determine if this is the operating system volume
            If ($IsOS -eq $true) {
                # Determine if the hardware test failed; Windows then removes every key protector, so this comes before the protectors
                If ($Volume.HardwareTest -eq "Failed") {
                    return "HardwareTestFailed"
                }
                # Determine if an earlier run started the hardware test and no key protector is left; Windows clears the failed status at the next restart, so the record tells
                If ($HardwareTestStarted -eq $true -and $Types.Count -eq 0) {
                    return "HardwareTestFailed"
                }
                # Determine if the volume already has its protectors
                If ($HasProtectors -eq $true) {
                    # Determine if no hardware test is pending; encryption was never started, so start it
                    If ($Volume.HardwareTest -eq "None") {
                        return "Encrypt"
                    }
                    # Hardware test pending (or its status unknown); waiting for the restart
                    return "PendingRestart"
                }
            }
            return "Encrypt"
        }
        { @("FullyEncrypted", "FullyEncryptedWipeInProgress", "FullyEncryptedWipeSuspended") -contains $_ } {
            # Determine if protection is off
            If ($Volume.ProtectionStatus -eq "Off") {
                # Determine if the volume is missing the protectors a suspension keeps: any TPM-type protector on the operating system volume, a recovery password on a data volume (a clear key: device encryption waiting for activation, or an activation that stopped part way)
                If (($IsOS -eq $true -and $HasTpm -eq $false) -or ($IsOS -eq $false -and $HasRecoveryPassword -eq $false)) {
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

# Get-OZOShouldProcessText function
Function Get-OZOShouldProcessText {
    <#
        .SYNOPSIS
        Returns the texts ShouldProcess shows for one change: Description (for -WhatIf and -Verbose) and Warning (for the -Confirm prompt), worded as PowerShell words them.
        .PARAMETER Target
        Specifies what the change applies to.
        .PARAMETER Action
        Specifies the change.
    #>
    # Parameters
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][String] $Target,
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][String] $Action
    )
    [String] $Description = 'Performing the operation "' + $Action + '" on target "' + $Target + '".'
    # Return the texts
    return [PSCustomObject]@{ Description = $Description; Warning = ("Are you sure you want to perform this action?" + [Environment]::NewLine + $Description) }
}

# Get-OZOSkipResult function
Function Get-OZOSkipResult {
    <#
        .SYNOPSIS
        Returns Skipped when ShouldProcess said no because of -WhatIf, and Declined when the operator answered No at a -Confirm prompt.
        .DESCRIPTION
        Under -WhatIf the later steps still run, so that they report what they would do; after a Declined step they stop.
        .PARAMETER Reason
        Specifies the reason ShouldProcess gave.
    #>
    # Parameters
    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)][System.Management.Automation.ShouldProcessReason] $Reason
    )
    # Determine if the reason is -WhatIf
    If (($Reason -band [System.Management.Automation.ShouldProcessReason]::WhatIf) -ne 0) {
        return "Skipped"
    }
    return "Declined"
}

# Get-OZOStopResult function
Function Get-OZOStopResult {
    <#
        .SYNOPSIS
        Returns what a volume's action returns when one of its steps failed or was declined: Failed, or Done after logging a warning that the operator declined a step.
        .PARAMETER Result
        Specifies the step's result: Failed or Declined.
        .PARAMETER MountPoint
        Specifies the volume's drive letter.
    #>
    # Parameters
    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)][ValidateSet("Failed", "Declined")][String] $Result,
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][String] $MountPoint
    )
    # Determine if the step failed
    If ($Result -eq "Failed") {
        return "Failed"
    }
    # The operator declined the step; the later steps would rely on it, so they don't run
    Write-OZOProvider -Message ("Stopped changing " + $MountPoint + ", because a step was declined.") -Level "Warning"
    return "Done"
}

# Add-OZORecoveryPassword function
Function Add-OZORecoveryPassword {
    <#
        .SYNOPSIS
        Adds a recovery password protector to a volume. Returns Done, Skipped (-WhatIf), Declined (not confirmed) or Failed.
        .DESCRIPTION
        Windows generates the recovery password; it never enters PowerShell.
        .PARAMETER MountPoint
        Specifies the volume's drive letter.
    #>
    # Parameters
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][String] $MountPoint
    )
    $Text = Get-OZOShouldProcessText -Target $MountPoint -Action "Add a recovery password protector"
    [System.Management.Automation.ShouldProcessReason] $Reason = "None"
    # Determine if the operator agrees (honours -WhatIf and -Confirm)
    If ($PSCmdlet.ShouldProcess($Text.Description, $Text.Warning, "Confirm", [ref]$Reason) -eq $false) { return (Get-OZOSkipResult -Reason $Reason) }
    # Try to add the protector; with NumericalPassword null, Windows generates the password and returns only the protector's ID
    Try {
        $null = Invoke-OZOVolumeMethod -MountPoint $MountPoint -MethodName "ProtectKeyWithNumericalPassword" -Arguments @{ FriendlyName = $null; NumericalPassword = $null }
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
        Backs up every recovery password protector of a volume to Active Directory. Returns Done, Skipped (-WhatIf), Declined (not confirmed) or Failed; Failed when any backup fails or there is no recovery password.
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
    # Try to read the protectors again, so recovery passwords added by this run are included
    Try {
        [String[]] $Ids = @(Get-OZOKeyProtector -Volume (Get-OZOEncryptableVolume -MountPoint $MountPoint) | Where-Object { $_.Type -eq "RecoveryPassword" } | ForEach-Object { $_.Id })
        # Success
    } Catch {
        # Failure; log an error
        Write-OZOProvider -Message ("Unable to read the key protectors of " + $MountPoint + " to back them up to Active Directory. " + $_.Exception.Message) -Level "Error"
        return "Failed"
    }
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
    [Boolean] $Declined = $false
    [Boolean] $Done = $false
    # Iterate over the recovery passwords; every one must be backed up
    ForEach ($Id in $Ids) {
        $Text = Get-OZOShouldProcessText -Target ($MountPoint + " " + $Id) -Action "Back up the recovery password protector to Active Directory"
        [System.Management.Automation.ShouldProcessReason] $Reason = "None"
        # Determine if the operator agrees (honours -WhatIf and -Confirm)
        If ($PSCmdlet.ShouldProcess($Text.Description, $Text.Warning, "Confirm", [ref]$Reason)) {
            # Try to back up the protector
            Try {
                $null = Invoke-OZOVolumeMethod -MountPoint $MountPoint -MethodName "BackupRecoveryInformationToActiveDirectory" -Arguments @{ VolumeKeyProtectorID = $Id }
                # Success
                Write-OZOProvider -Message ("Recovery password protector " + $Id + " for " + $MountPoint + " backed up to AD.") -Level "Information"
                $Done = $true
            } Catch {
                # Failure
                Write-OZOProvider -Message ("Error backing up recovery password protector " + $Id + " for " + $MountPoint + " to AD. " + $_.Exception.Message) -Level "Error"
                $Failed = $true
            }
        } ElseIf ((Get-OZOSkipResult -Reason $Reason) -eq "Declined") {
            # The operator declined this backup
            $Declined = $true
        }
    }
    # Determine if any backup failed
    If ($Failed -eq $true) {
        return "Failed"
    }
    # Determine if any backup was declined
    If ($Declined -eq $true) {
        return "Declined"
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
        Adds a TPM protector to a volume. Returns Done, Skipped (-WhatIf), Declined (not confirmed) or Failed.
        .PARAMETER MountPoint
        Specifies the volume's drive letter.
    #>
    # Parameters
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][String] $MountPoint
    )
    $Text = Get-OZOShouldProcessText -Target $MountPoint -Action "Add a TPM protector"
    [System.Management.Automation.ShouldProcessReason] $Reason = "None"
    # Determine if the operator agrees (honours -WhatIf and -Confirm)
    If ($PSCmdlet.ShouldProcess($Text.Description, $Text.Warning, "Confirm", [ref]$Reason) -eq $false) { return (Get-OZOSkipResult -Reason $Reason) }
    # Try to add the protector, with the default platform validation profile
    Try {
        $null = Invoke-OZOVolumeMethod -MountPoint $MountPoint -MethodName "ProtectKeyWithTPM" -Arguments @{ FriendlyName = $null; PlatformValidationProfile = $null }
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
        Removes one key protector from a volume, never the last one. Returns Done, Skipped (-WhatIf), Declined (not confirmed) or Failed.
        .DESCRIPTION
        Removing the last protector of an encrypted volume would leave its key in the clear, so the function refuses when the protector is the volume's only one. It asks ShouldProcess first, so under -WhatIf it only reports, even when an earlier step that would have added a protector was skipped.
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
    $Text = Get-OZOShouldProcessText -Target ($MountPoint + " " + $KeyProtectorId) -Action "Remove the key protector"
    [System.Management.Automation.ShouldProcessReason] $Reason = "None"
    # Determine if the operator agrees (honours -WhatIf and -Confirm)
    If ($PSCmdlet.ShouldProcess($Text.Description, $Text.Warning, "Confirm", [ref]$Reason) -eq $false) { return (Get-OZOSkipResult -Reason $Reason) }
    # Try to remove the protector
    Try {
        # Determine if the protector is the volume's only one
        If (@(Get-OZOKeyProtector -Volume (Get-OZOEncryptableVolume -MountPoint $MountPoint) | Where-Object { $_.Id -ne $KeyProtectorId }).Count -eq 0) {
            # Only protector; refuse
            Write-OZOProvider -Message ("Not removing key protector " + $KeyProtectorId + " from " + $MountPoint + ", because it is the volume's only protector.") -Level "Error"
            return "Failed"
        }
        $null = Invoke-OZOVolumeMethod -MountPoint $MountPoint -MethodName "DeleteKeyProtector" -Arguments @{ VolumeKeyProtectorID = $KeyProtectorId }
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
        Enables BitLocker on the operating system volume with a TPM protector; encryption starts after the hardware-test restart. Returns Done, Skipped (-WhatIf), Declined (not confirmed) or Failed.
        .DESCRIPTION
        Adds a TPM protector when the volume has no TPM-type protector, then calls EncryptAfterHardwareTest, as Enable-BitLocker -TpmProtector does, without passing any recovery password through PowerShell. Then records that the hardware test was started (Set-OZOHardwareTestMarker); when that fails, it warns and still returns Done.
        .PARAMETER MountPoint
        Specifies the volume's drive letter.
    #>
    # Parameters
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][String] $MountPoint
    )
    $Text = Get-OZOShouldProcessText -Target $MountPoint -Action "Enable BitLocker with a TPM protector"
    [System.Management.Automation.ShouldProcessReason] $Reason = "None"
    # Determine if the operator agrees (honours -WhatIf and -Confirm)
    If ($PSCmdlet.ShouldProcess($Text.Description, $Text.Warning, "Confirm", [ref]$Reason) -eq $false) { return (Get-OZOSkipResult -Reason $Reason) }
    # Try to enable BitLocker
    Try {
        # Determine if the volume has no TPM-type protector
        If (@(Get-OZOKeyProtector -Volume (Get-OZOEncryptableVolume -MountPoint $MountPoint) | Where-Object { @("Tpm", "TpmPin", "TpmStartupKey", "TpmPinStartupKey") -contains $_.Type }).Count -eq 0) {
            # No TPM-type protector; add a TPM protector
            $null = Invoke-OZOVolumeMethod -MountPoint $MountPoint -MethodName "ProtectKeyWithTPM" -Arguments @{ FriendlyName = $null; PlatformValidationProfile = $null }
        }
        # Start encryption after the hardware test, with the default encryption method
        $null = Invoke-OZOVolumeMethod -MountPoint $MountPoint -MethodName "EncryptAfterHardwareTest" -Arguments @{ EncryptionMethod = [UInt32]0; EncryptionFlags = [UInt32]0 }
        # Try to record that the hardware test was started; if it fails, Windows removes the protectors and the restart clears the failed status, so a later run can't tell and would start it again
        Try {
            Set-OZOHardwareTestMarker -MountPoint $MountPoint -WhatIf:$false -Confirm:$false -ErrorAction Stop
            # Success
        } Catch {
            # Failure; warn and carry on, since BitLocker is enabled
            Write-OZOProvider -Message ("Unable to record that the BitLocker hardware test was started on " + $MountPoint + "; if the test fails, a later run can't tell and starts it again. " + $_.Exception.Message) -Level "Warning"
        }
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
        Starts encrypting a fully decrypted data volume (Encrypt), or resumes paused encryption (ResumeConversion), through Win32_EncryptableVolume. Returns Done, Skipped (-WhatIf), Declined (not confirmed) or Failed.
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
    $Text = Get-OZOShouldProcessText -Target $MountPoint -Action $Description
    [System.Management.Automation.ShouldProcessReason] $Reason = "None"
    # Determine if the operator agrees (honours -WhatIf and -Confirm)
    If ($PSCmdlet.ShouldProcess($Text.Description, $Text.Warning, "Confirm", [ref]$Reason) -eq $false) { return (Get-OZOSkipResult -Reason $Reason) }
    # Try to call the method
    Try {
        $null = Invoke-OZOVolumeMethod -MountPoint $MountPoint -MethodName $Method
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
        Turns on protection for a volume that is encrypted with a clear key. Returns Done, Skipped (-WhatIf), Declined (not confirmed) or Failed.
        .PARAMETER MountPoint
        Specifies the volume's drive letter.
    #>
    # Parameters
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][String] $MountPoint
    )
    $Text = Get-OZOShouldProcessText -Target $MountPoint -Action "Turn on BitLocker protection"
    [System.Management.Automation.ShouldProcessReason] $Reason = "None"
    # Determine if the operator agrees (honours -WhatIf and -Confirm)
    If ($PSCmdlet.ShouldProcess($Text.Description, $Text.Warning, "Confirm", [ref]$Reason) -eq $false) { return (Get-OZOSkipResult -Reason $Reason) }
    # Try to turn protection on, as Resume-BitLocker does
    Try {
        $null = Invoke-OZOVolumeMethod -MountPoint $MountPoint -MethodName "EnableKeyProtectors"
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
        Turns on automatic unlocking for a data volume. Returns Done, Skipped (-WhatIf), Declined (not confirmed) or Failed.
        .DESCRIPTION
        As Enable-BitLockerAutoUnlock does: adds an external key protector and turns on automatic unlocking with it, removing that protector again when automatic unlocking can't be turned on.
        .PARAMETER MountPoint
        Specifies the volume's drive letter.
    #>
    # Parameters
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][String] $MountPoint
    )
    $Text = Get-OZOShouldProcessText -Target $MountPoint -Action "Turn on automatic unlocking"
    [System.Management.Automation.ShouldProcessReason] $Reason = "None"
    # Determine if the operator agrees (honours -WhatIf and -Confirm)
    If ($PSCmdlet.ShouldProcess($Text.Description, $Text.Warning, "Confirm", [ref]$Reason) -eq $false) { return (Get-OZOSkipResult -Reason $Reason) }
    # Control variable; the external key protector this function adds
    [String] $KeyId = ""
    # Try to turn on automatic unlocking
    Try {
        $KeyId = [String](Invoke-OZOVolumeMethod -MountPoint $MountPoint -MethodName "ProtectKeyWithExternalKey").VolumeKeyProtectorID
        $null = Invoke-OZOVolumeMethod -MountPoint $MountPoint -MethodName "EnableAutoUnlock" -Arguments @{ VolumeKeyProtectorID = $KeyId }
        # Success
        Write-OZOProvider -Message ("Set auto-unlock for " + $MountPoint + ".") -Level "Information"
        return "Done"
    } Catch {
        # Failure
        Write-OZOProvider -Message ("Error setting auto-unlock on " + $MountPoint + ". " + $_.Exception.Message) -Level "Error"
        # Determine if this function added an external key protector
        If ([String]::IsNullOrEmpty($KeyId) -eq $false) {
            # Protector added; try to remove it again (the volume keeps its recovery password)
            Try {
                $null = Invoke-OZOVolumeMethod -MountPoint $MountPoint -MethodName "DeleteKeyProtector" -Arguments @{ VolumeKeyProtectorID = $KeyId }
                # Success
            } Catch {
                # Failure; warn, the unused protector does no harm
                Write-OZOProvider -Message ("Unable to remove the unused external key protector " + $KeyId + " from " + $MountPoint + ". " + $_.Exception.Message) -Level "Warning"
            }
        }
        return "Failed"
    }
}

# Repair-OZOVolumeProtector function
Function Repair-OZOVolumeProtector {
    <#
        .SYNOPSIS
        Adds the protectors a volume is missing, in place, without removing any. Returns Done, Skipped (a step was skipped by -WhatIf), Declined (a step was declined; the later steps didn't run) or Failed.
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
    # Control variable; true once a step was skipped by -WhatIf
    [Boolean] $Simulated = $false
    # Determine if the volume has no recovery password
    If (($Types -contains "RecoveryPassword") -eq $false) {
        # No recovery password; add one
        [String] $Result = Add-OZORecoveryPassword -MountPoint $Volume.MountPoint
        # Determine if adding it failed or was declined
        If (@("Failed", "Declined") -contains $Result) {
            return $Result
        }
        $Simulated = ($Result -eq "Skipped")
    }
    # Back up every recovery password; nothing else changes unless they are all in Active Directory
    $Result = Backup-OZORecoveryPassword -MountPoint $Volume.MountPoint -Simulated:$Simulated
    # Determine if a backup failed or was declined
    If (@("Failed", "Declined") -contains $Result) {
        return $Result
    }
    $Simulated = ($Simulated -eq $true -or $Result -eq "Skipped")
    # Determine if this is the operating system volume without any TPM-type protector
    If ($Volume.VolumeType -eq "OperatingSystem" -and @($Types | Where-Object { @("Tpm", "TpmPin", "TpmStartupKey", "TpmPinStartupKey") -contains $_ }).Count -eq 0) {
        # No TPM-type protector; add a TPM protector
        $Result = Add-OZOTpmProtector -MountPoint $Volume.MountPoint
        # Determine if adding it failed or was declined
        If (@("Failed", "Declined") -contains $Result) {
            return $Result
        }
        $Simulated = ($Simulated -eq $true -or $Result -eq "Skipped")
    }
    # Determine if this is a data volume that should unlock automatically and doesn't
    If ($AutoUnlock -eq $true -and $Volume.VolumeType -eq "Data" -and $Volume.AutoUnlockEnabled -ne $true) {
        # Automatic unlocking is off; turn it on
        $Result = Enable-OZOAutoUnlock -MountPoint $Volume.MountPoint
        # Determine if turning it on failed or was declined
        If (@("Failed", "Declined") -contains $Result) {
            return $Result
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
        Never decrypts a volume, never suspends BitLocker and never removes a protector from an encrypted volume. On an operating system volume that isn't encrypted yet and has no recovery password, a TPM-type protector left from an earlier attempt is replaced by a TPM protector when BitLocker is enabled, after the recovery password is backed up. When the operator declines a step at a -Confirm prompt, the volume's later steps don't run.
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
        [Parameter(Mandatory = $true)][ValidateSet("Skip", "Refuse", "Encrypt", "PendingRestart", "HardwareTestFailed", "Compliant", "FixProtectors", "Activate", "Suspended", "InProgress", "ResumeEncryption")][String] $Action
    )
    # Local variables
    [String] $MountPoint = $Volume.MountPoint
    [Boolean] $IsOS = ($Volume.VolumeType -eq "OperatingSystem")
    [String[]] $Stop = @("Failed", "Declined")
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
        "HardwareTestFailed" {
            # The hardware test failed, so encryption never started; another restart won't help, so report it and change nothing
            # Determine if Windows still reports the failed test
            If ($Volume.HardwareTest -eq "Failed") {
                Write-OZOProvider -Message ($MountPoint + " failed the BitLocker hardware test (" + $Volume.HardwareTestError + "), so encryption didn't start and Windows removed the volume's key protectors. The script changes nothing and won't restart the computer for it. Fix the cause (often the TPM or the firmware settings), restart the computer, then run this script again with -RetryHardwareTest.") -Level "Error"
            } Else {
                Write-OZOProvider -Message ($MountPoint + " most likely failed the BitLocker hardware test: an earlier run of this script started the test, and the volume is still not encrypted and has no key protectors. The script changes nothing and won't restart the computer for it. Fix the cause (often the TPM or the firmware settings), then run this script again with -RetryHardwareTest.") -Level "Error"
            }
            # Determine if the volume still has a recovery password, which is backed up as on every run
            If (@($Volume.Protectors | Where-Object { $null -ne $_ -and $_.Type -eq "RecoveryPassword" }).Count -gt 0) {
                $null = Backup-OZORecoveryPassword -MountPoint $MountPoint
            }
            return "Failed"
        }
        "FixProtectors" {
            # Encrypted, protectors missing; add them in place
            Write-OZOProvider -Message ($MountPoint + " is encrypted but is missing required protectors; adding them without decrypting.") -Level "Warning"
            [String] $Result = Repair-OZOVolumeProtector -Volume $Volume -AutoUnlock
            If ($Stop -contains $Result) { return (Get-OZOStopResult -Result $Result -MountPoint $MountPoint) }
            return "Done"
        }
        "Activate" {
            # Clear key and protectors missing (device encryption waiting for activation, or an activation that stopped part way); add the protectors, then turn protection on
            Write-OZOProvider -Message ($MountPoint + " is encrypted with a clear key and is missing its protectors; activating BitLocker protection.") -Level "Warning"
            [String] $Result = Repair-OZOVolumeProtector -Volume $Volume
            If ($Stop -contains $Result) { return (Get-OZOStopResult -Result $Result -MountPoint $MountPoint) }
            # Determine if every protector was added (not -WhatIf)
            If ($Result -eq "Done") {
                # Protectors added; turn protection on
                $Result = Resume-OZOBitLocker -MountPoint $MountPoint
                If ($Stop -contains $Result) { return (Get-OZOStopResult -Result $Result -MountPoint $MountPoint) }
                # Determine if this is a data volume; turn on automatic unlocking
                If ($IsOS -eq $false -and $Volume.AutoUnlockEnabled -ne $true) {
                    $Result = Enable-OZOAutoUnlock -MountPoint $MountPoint
                    If ($Stop -contains $Result) { return (Get-OZOStopResult -Result $Result -MountPoint $MountPoint) }
                }
            }
            return "Done"
        }
        "ResumeEncryption" {
            # Encryption paused; add any missing protectors, then resume it
            Write-OZOProvider -Message ($MountPoint + " has paused encryption; resuming it.") -Level "Warning"
            [String] $Result = Repair-OZOVolumeProtector -Volume $Volume
            If ($Stop -contains $Result) { return (Get-OZOStopResult -Result $Result -MountPoint $MountPoint) }
            $Result = Start-OZOConversion -MountPoint $MountPoint -Method "ResumeConversion"
            If ($Stop -contains $Result) { return (Get-OZOStopResult -Result $Result -MountPoint $MountPoint) }
            return "Done"
        }
        "Encrypt" {
            # Not encrypted; make sure a recovery password exists and is in Active Directory before anything else
            Write-OZOProvider -Message ($MountPoint + " is not encrypted; encrypting.") -Level "Warning"
            [String[]] $Types = @($Volume.Protectors | Where-Object { $null -ne $_ } | ForEach-Object { [String]$_.Type })
            [Boolean] $HadRecoveryPassword = ($Types -contains "RecoveryPassword")
            [Boolean] $Simulated = $false
            # Determine if there is no recovery password
            If ($HadRecoveryPassword -eq $false) {
                [String] $Result = Add-OZORecoveryPassword -MountPoint $MountPoint
                If ($Stop -contains $Result) { return (Get-OZOStopResult -Result $Result -MountPoint $MountPoint) }
                $Simulated = ($Result -eq "Skipped")
            }
            $Result = Backup-OZORecoveryPassword -MountPoint $MountPoint -Simulated:$Simulated
            If ($Stop -contains $Result) { return (Get-OZOStopResult -Result $Result -MountPoint $MountPoint) }
            # Determine if this is the operating system volume
            If ($IsOS -eq $true) {
                # Determine if the volume had no recovery password; a TPM-type protector it has is left from an earlier attempt
                If ($HadRecoveryPassword -eq $false) {
                    # Remove each such protector, which the TPM protector replaces (the volume isn't encrypted, so no unlock path is lost)
                    ForEach ($Protector in @($Volume.Protectors | Where-Object { $null -ne $_ -and @("Tpm", "TpmPin", "TpmStartupKey", "TpmPinStartupKey") -contains $_.Type })) {
                        $Result = Remove-OZOKeyProtector -MountPoint $MountPoint -KeyProtectorId $Protector.Id
                        If ($Stop -contains $Result) { return (Get-OZOStopResult -Result $Result -MountPoint $MountPoint) }
                    }
                }
                # Enable BitLocker with a TPM protector, keeping a TPM-type protector the volume already has with its recovery password; encryption starts after the hardware-test restart
                $Result = Enable-OZOBitLocker -MountPoint $MountPoint
                If ($Stop -contains $Result) { return (Get-OZOStopResult -Result $Result -MountPoint $MountPoint) }
                return "RestartNeeded"
            }
            # Data volume; start encrypting without adding another recovery password, then turn on automatic unlocking
            $Result = Start-OZOConversion -MountPoint $MountPoint -Method "Encrypt"
            If ($Stop -contains $Result) { return (Get-OZOStopResult -Result $Result -MountPoint $MountPoint) }
            # Determine if automatic unlocking is off
            If ($Volume.AutoUnlockEnabled -ne $true) {
                $Result = Enable-OZOAutoUnlock -MountPoint $MountPoint
                If ($Stop -contains $Result) { return (Get-OZOStopResult -Result $Result -MountPoint $MountPoint) }
            }
            return "Done"
        }
    }
}

# Restart-OZOComputer function
Function Restart-OZOComputer {
    <#
        .SYNOPSIS
        Restarts the computer 30 seconds after a warning. Returns Done, Skipped (-WhatIf), Declined (not confirmed) or Failed.
    #>
    # Parameters
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([String])]
    Param ()
    $Text = Get-OZOShouldProcessText -Target "this computer" -Action "Restart in 30 seconds"
    [System.Management.Automation.ShouldProcessReason] $Reason = "None"
    # Determine if the operator agrees (honours -WhatIf and -Confirm)
    If ($PSCmdlet.ShouldProcess($Text.Description, $Text.Warning, "Confirm", [ref]$Reason) -eq $false) { return (Get-OZOSkipResult -Reason $Reason) }
    # Warn, wait 30 seconds, then restart
    Write-OZOProvider -Message "Computer will restart in 30 seconds." -Level "Warning"
    Start-Sleep -Seconds 30
    # Try to restart
    Try {
        Restart-Computer -Force -WhatIf:$false -Confirm:$false -ErrorAction Stop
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
        .PARAMETER RetryHardwareTest
        Specifies whether to ignore the record of an earlier hardware test. The record is kept until the test starts again, when Enable-OZOBitLocker replaces it.
    #>
    # Parameters
    [CmdletBinding()]
    [OutputType([Int32])]
    Param (
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][String] $GPOName,
        [Parameter(Mandatory = $true)][Boolean] $Restart,
        [Parameter(Mandatory = $true)][Boolean] $SkipSecureBootCheck,
        [Parameter(Mandatory = $false)][Boolean] $RetryHardwareTest = $false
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
    # Control variable; the record of a hardware test an earlier run started
    $Marker = $null
    # Determine if the operator asked to retry the hardware test
    If ($RetryHardwareTest -eq $true) {
        # Retry; the record is ignored, but kept until the test really starts again (Enable-OZOBitLocker then replaces it), so a retry that is refused, declined or only simulated doesn't use up the operator's opt-in
        Write-OZOProvider -Message "Retrying the BitLocker hardware test, as asked; ignoring the record of the earlier test, which is replaced once the test starts again." -Level "Information"
    }
    # Try to read the record; it is still needed with a retry, to remove it when the volume is found encrypted
    Try {
        $Marker = Get-OZOHardwareTestMarker -ErrorAction Stop
        # Success
    } Catch {
        # Failure; treat it as absent, so a first-time enable isn't blocked, and warn
        Write-OZOProvider -Message ("Unable to read the record of an earlier BitLocker hardware test; carrying on as if there is none. " + $_.Exception.Message) -Level "Warning"
    }
    # Control variable; each volume's result
    [System.Collections.Generic.List[String]] $Results = @()
    [Boolean] $OSReady = $true
    # Iterate over the operating system volumes
    ForEach ($Volume in $OSVolumes) {
        # The record is for this volume; it counts as a started test unless the operator asked to retry
        [Boolean] $Recorded = ($null -ne $Marker -and [String]$Marker.MountPoint -eq [String]$Volume.MountPoint)
        [Boolean] $Started = ($Recorded -eq $true -and $RetryHardwareTest -eq $false)
        [String] $Result = Invoke-OZOVolumeAction -Volume $Volume -Action (Get-OZOVolumeAction -Volume $Volume -HardwareTestStarted $Started)
        $Results.Add($Result)
        # Determine if an earlier run's record is for this volume and encryption is now under way or complete; the record is no longer needed
        If ($Recorded -eq $true -and @("EncryptionInProgress", "EncryptionSuspended", "FullyEncrypted", "FullyEncryptedWipeInProgress", "FullyEncryptedWipeSuspended") -contains $Volume.VolumeStatus) {
            # Try to remove the record
            Try {
                Remove-OZOHardwareTestMarker -Confirm:$false -ErrorAction Stop
                # Success
            } Catch {
                # Failure; warn and carry on
                Write-OZOProvider -Message ("Unable to remove the record of the earlier BitLocker hardware test. " + $_.Exception.Message) -Level "Warning"
            }
        }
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
    # Restart needed and not done (not asked for, or declined at the prompt); report it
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
        $ExitCode = Invoke-OZOEnableBitLocker -GPOName $GPOName -Restart $Restart.IsPresent -SkipSecureBootCheck $SkipSecureBootCheck.IsPresent -RetryHardwareTest $RetryHardwareTest.IsPresent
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
