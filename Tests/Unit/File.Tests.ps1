# Static tests: the script file, its fixed contract, its help, its lint result, and the coverage of the fakes that keep the tests off the real computer.

BeforeDiscovery {
    $script:HasPwsh = $null -ne (Get-Command -Name pwsh -CommandType Application -ErrorAction SilentlyContinue)
    $script:HasAnalyzer = $null -ne (Get-Module -ListAvailable -Name PSScriptAnalyzer)
}

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath "..\Support\OZOTestSupport.ps1")
    $script:Ast = Get-OZOScriptAst -Path $script:OZOScriptPath
    $script:Text = [System.IO.File]::ReadAllText($script:OZOScriptPath)
    $script:FunctionNames = @($script:Ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] } | ForEach-Object { $_.Name })
}

Describe "Script file" {
    It "parses in Windows PowerShell 5.1" {
        $script:Ast | Should -Not -BeNullOrEmpty
    }
    It "parses in PowerShell 7 (D3), which it then refuses to run" -Skip:(-not $script:HasPwsh) {
        $Command = '$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile(''' + $script:OZOScriptPath + ''', [ref]$null, [ref]$e); exit @($e).Count'
        & pwsh -NoProfile -NonInteractive -Command $Command
        $LASTEXITCODE | Should -Be 0
    }
    It "requires elevation, Windows PowerShell 5.1 and the Desktop edition (D3), with elevation on line 1 and no #Requires module" {
        $script:Ast.ScriptRequirements.IsElevationRequired | Should -BeTrue
        $script:Ast.ScriptRequirements.RequiredPSVersion | Should -Be ([Version]"5.1")
        @($script:Ast.ScriptRequirements.RequiredPSEditions) | Should -Be @("Desktop")
        @($script:Ast.ScriptRequirements.RequiredModules).Count | Should -Be 0 -Because "a #Requires module can turn exit 1 into 0 (powershell-pitfalls.md)"
        (Get-Content -LiteralPath $script:OZOScriptPath -TotalCount 1) | Should -BeExactly "#Requires -RunAsAdministrator"
    }
    It "is ASCII with CRLF line endings, no tabs or other control characters, and no trailing white space" {
        $Bytes = [System.IO.File]::ReadAllBytes($script:OZOScriptPath)
        @($Bytes | Where-Object { $_ -gt 126 -or ($_ -lt 32 -and $_ -ne 10 -and $_ -ne 13) }).Count | Should -Be 0
        [Regex]::Matches($script:Text, "(?<!`r)`n").Count | Should -Be 0
        @(Get-Content -LiteralPath $script:OZOScriptPath | Where-Object { $_ -match '[ \t]+$' }).Count | Should -Be 0
    }
    It "sets strict mode" {
        $script:Text | Should -Match '(?m)^Set-StrictMode -Version Latest\r?$'
    }
    It "keeps its command line: a mandatory -GPOName string and the -Restart and -SkipSecureBootCheck switches, with -WhatIf and -Confirm and no prompt by default (D3); D8 adds the -RetryHardwareTest switch" {
        $Parameters = @($script:Ast.ParamBlock.Parameters)
        @($Parameters | ForEach-Object { $_.Name.VariablePath.UserPath }) | Should -Be @("GPOName", "Restart", "SkipSecureBootCheck", "RetryHardwareTest")
        $Parameters[3].StaticType | Should -Be ([System.Management.Automation.SwitchParameter])
        $Parameters[0].StaticType | Should -Be ([String])
        $Parameters[0].Attributes[0].Extent.Text | Should -Match 'Mandatory = \$true'
        $Parameters[1].StaticType | Should -Be ([System.Management.Automation.SwitchParameter])
        $Parameters[2].StaticType | Should -Be ([System.Management.Automation.SwitchParameter])
        $script:Ast.ParamBlock.Attributes[0].Extent.Text | Should -Be '[CmdletBinding(SupportsShouldProcess = $true)]'
        $script:Text | Should -Not -Match 'ConfirmImpact' -Because "the default, Medium, never prompts unless -Confirm is given"
    }
    It "has version 1.2.0 in PSScriptInfo" {
        $script:Text | Should -Match '(?m)^    \.VERSION 1\.2\.0\r?$'
    }
    It "has help with a synopsis, the parameters, the exit codes, and examples that parse" {
        $Help = $script:Ast.GetHelpContent()
        $Help.Synopsis | Should -Not -BeNullOrEmpty
        @($Help.Parameters.Keys) | Should -Contain "GPOName"
        @($Help.Parameters.Keys) | Should -Contain "WhatIf"
        @($Help.Parameters.Keys) | Should -Contain "RetryHardwareTest"
        ($Help.Outputs -join " ") | Should -Match "3010"
        $Help.Examples.Count | Should -BeGreaterThan 1
        ForEach ($Example in $Help.Examples) {
            $Errors = $null
            $null = [System.Management.Automation.Language.Parser]::ParseInput(($Example -split "`n")[0], [ref]$null, [ref]$Errors)
            @($Errors).Count | Should -Be 0
        }
    }
    It "has no PSScriptAnalyzer findings at Warning or Error with the repository settings (SF1)" -Skip:(-not $script:HasAnalyzer) {
        $Settings = Join-Path -Path $script:OZORepoRoot -ChildPath "PSScriptAnalyzerSettings.psd1"
        @(Invoke-ScriptAnalyzer -Path $script:OZOScriptPath -Settings $Settings) | ForEach-Object { $_.RuleName + " " + $_.Line } | Should -BeNullOrEmpty
    }
}

Describe "Test safety" {
    It "every command the script calls is its own function, harmless, or faked by FakeBitLocker; the registry helpers' commands are exempt because the tests always replace those helpers (D8)" {
        $Fake = Import-Module -Name $script:OZOFakeModule -PassThru -Force
        Try {
            $Faked = @($Fake.ExportedFunctions.Keys)
        } Finally {
            Remove-Module -ModuleInfo $Fake
        }
        $Harmless = @("Write-Verbose", "Write-Warning", "Split-Path", "Join-Path", "Where-Object", "ForEach-Object", "Select-Object", "New-Object", "Test-Path", "Import-Module", "Set-StrictMode")
        # The functions the test stubs replace in every child run and in Functions.Tests.ps1 (only the marker helpers; Functions.Tests.ps1 tests their bodies with every registry cmdlet mocked)
        $Replaced = @([System.Management.Automation.Language.Parser]::ParseInput($script:OZOMarkerStub, [ref]$null, [ref]$null).FindAll({ Param ($Node) $Node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object { $_.Name })
        $Replaced | Should -Be @("Get-OZOHardwareTestMarker", "Set-OZOHardwareTestMarker", "Remove-OZOHardwareTestMarker")
        $Called = @($script:Ast.FindAll({ Param ($Node) $Node -is [System.Management.Automation.Language.CommandAst] }, $true) | Where-Object {
                $Parent = $_.Parent
                While ($null -ne $Parent -and $Parent -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $Parent = $Parent.Parent }
                $null -eq $Parent -or $Replaced -notcontains $Parent.Name
            } | ForEach-Object { $_.GetCommandName() } | Where-Object { $null -ne $_ } | Sort-Object -Unique)
        @($Called | Where-Object { $script:FunctionNames -notcontains $_ -and $Harmless -notcontains $_ -and $Faked -notcontains $_ }) | Should -BeNullOrEmpty
    }
}
