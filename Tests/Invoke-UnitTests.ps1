<#
    .SYNOPSIS
    Runs the ozo-ad-windows-enable-bitlocker unit tests.
    .DESCRIPTION
    Imports Pester 5.5 or later explicitly, because Windows PowerShell 5.1 ships with Pester 3.4, then runs every test in the Tests\Unit folder. Every command that reads or changes BitLocker, the TPM, Secure Boot, Group Policy results, the event log or the computer is faked by Tests\Support\FakeBitLocker, so the tests never touch a real volume and never restart the computer. Tests tagged Integration are never run here.

    The script exits with 0 only when the whole run passed. Otherwise it exits with the number of failed tests, containers and blocks (at least 1), so a test file that fails to load also fails the run. It writes a warning naming each skipped test, with its reason. It refuses to run in an elevated session, and in PowerShell 7, exiting with 1: the script under test supports only Windows PowerShell 5.1, and without elevation a call that slipped past the fakes is refused by Windows instead of changing a volume.
    .PARAMETER Output
    Specifies the Pester output verbosity: None, Normal, Detailed or Diagnostic. The default is Normal.
    .PARAMETER ScriptPath
    Runs only the whole-script and structure tests against another copy of the script, for example version 1.1.0, to show which bugs the tests catch. Expect failures.
    .EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Tests\Invoke-UnitTests.ps1
    Runs the unit tests in Windows PowerShell 5.1.
#>
[CmdletBinding()]
Param (
    [Parameter(Mandatory = $false)][ValidateSet("None", "Normal", "Detailed", "Diagnostic")][String]$Output = "Normal",
    [Parameter(Mandatory = $false)][String]$ScriptPath = ""
)
# Determine if the session is elevated
If ((New-Object -TypeName Security.Principal.WindowsPrincipal -ArgumentList ([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -eq $true) {
    # Elevated; refuse, so that a call that slips past the fakes can't change a real volume or restart the computer
    Write-Error -Message "Run the unit tests in a session that isn't elevated. They use fakes and never need Administrator rights." -ErrorAction Continue
    exit 1
}
# Determine if this is Windows PowerShell 5.1
If ($PSVersionTable.PSEdition -ne "Desktop") {
    # PowerShell 7; the script requires Windows PowerShell (#Requires -PSEdition Desktop)
    Write-Error -Message "Run the unit tests in Windows PowerShell 5.1: powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Tests\Invoke-UnitTests.ps1" -ErrorAction Continue
    exit 1
}
# Import Pester 5.5 or later; Windows PowerShell 5.1 ships with Pester 3.4
Import-Module -Name Pester -MinimumVersion 5.5.0 -ErrorAction Stop
# Configure Pester
$Configuration = New-PesterConfiguration
$Unit = Join-Path -Path $PSScriptRoot -ChildPath "Unit"
# Determine if another copy of the script was named
If ([String]::IsNullOrEmpty($ScriptPath) -eq $false) {
    # Only the tests that run the whole script or read its structure can run against another version
    $Full = (Resolve-Path -LiteralPath $ScriptPath -ErrorAction Stop).ProviderPath
    $Configuration.Run.Container = @(
        (New-PesterContainer -Path (Join-Path -Path $Unit -ChildPath "Script.Tests.ps1") -Data @{ ScriptPath = $Full }),
        (New-PesterContainer -Path (Join-Path -Path $Unit -ChildPath "Structure.Tests.ps1") -Data @{ ScriptPath = $Full })
    )
} Else {
    $Configuration.Run.Path = $Unit
}
$Configuration.Run.PassThru = $true
$Configuration.Filter.ExcludeTag = @("Integration")
$Configuration.Output.Verbosity = $Output
# Run the tests
$Result = Invoke-Pester -Configuration $Configuration
# Iterate over the skipped tests; warn about each one, so a skip is never silent, without changing the exit code
ForEach ($Test in @($Result.Skipped | Where-Object { $null -ne $_ })) {
    $Reason = (@($Test.ErrorRecord | Where-Object { $null -ne $_ } | ForEach-Object { $_.Exception.Message -replace '^is skipped(, because |$)', '' } | Where-Object { [String]::IsNullOrWhiteSpace($_) -eq $false }) -join "; ")
    # Determine if no reason was recorded
    If ([String]::IsNullOrEmpty($Reason) -eq $true) {
        $Reason = "no reason given"
    }
    Write-Warning -Message ("Skipped: " + $Test.ExpandedPath + " (" + $Reason + ")")
}
# Report the PowerShell and Pester versions in the verbose stream
Write-Verbose -Message ("PowerShell " + $PSVersionTable.PSVersion + ", Pester " + (Get-Module -Name Pester).Version)
# Determine if the run did not pass; a container that fails to load leaves its tests uncounted, so FailedCount alone can be 0
If ($Result.Result -ne "Passed") {
    exit ([Math]::Max(1, ($Result.FailedCount + $Result.FailedContainersCount + $Result.FailedBlocksCount)))
}
exit 0
