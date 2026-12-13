# Structure tests: read the script's syntax tree to prove what it can never do (decrypt, suspend, loop without a bound) and how it calls BitLocker.
# ScriptPath lets the same tests run against another version of the script, for example version 1.1.0, to show which bugs they catch.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute("PSReviewUnusedParameter", "ScriptPath", Justification = "Pester container data; read in BeforeAll.")]
Param (
    [Parameter(Mandatory = $false)][String] $ScriptPath = ""
)

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath "..\Support\OZOTestSupport.ps1")
    $script:Target = $script:OZOScriptPath
    If ([String]::IsNullOrEmpty($ScriptPath) -eq $false) { $script:Target = $ScriptPath }
    $script:Ast = Get-OZOScriptAst -Path $script:Target
    $script:Commands = @($script:Ast.FindAll({ Param ($Node) $Node -is [System.Management.Automation.Language.CommandAst] }, $true))
    $script:CommandNames = @($script:Commands | ForEach-Object { $_.GetCommandName() } | Where-Object { $null -ne $_ })
    # The BitLocker commands that change a volume or Active Directory
    $script:ChangeCommands = @("Add-BitLockerKeyProtector", "Remove-BitLockerKeyProtector", "Backup-BitLockerKeyProtector", "Enable-BitLocker", "Resume-BitLocker", "Enable-BitLockerAutoUnlock")

    Function Test-OZOInsideShouldProcess {
        # True when the node comes after a guard in its function that returns unless $PSCmdlet.ShouldProcess agreed, or sits inside an If on it
        Param ($Node)
        $Parent = $Node.Parent
        While ($null -ne $Parent) {
            If ($Parent -is [System.Management.Automation.Language.IfStatementAst]) {
                ForEach ($Clause in $Parent.Clauses) {
                    If ($Clause.Item1.Extent.Text -match '\$PSCmdlet\.ShouldProcess\(' -and $Clause.Item1.Extent.Text -notmatch '-eq \$false' -and $Node.Extent.StartOffset -ge $Clause.Item2.Extent.StartOffset -and $Node.Extent.EndOffset -le $Clause.Item2.Extent.EndOffset) { return $true }
                }
            }
            If ($Parent -is [System.Management.Automation.Language.FunctionDefinitionAst]) {
                # A guard earlier in the function: If ($PSCmdlet.ShouldProcess(...) -eq $false) { return ... }
                $Guards = @($Parent.Body.FindAll({ Param ($Item) $Item -is [System.Management.Automation.Language.IfStatementAst] -and $Item.Clauses[0].Item1.Extent.Text -match '\$PSCmdlet\.ShouldProcess\(.*\) -eq \$false' -and $Item.Clauses[0].Item2.Extent.Text -match '^\{\s*return' }, $true))
                If (@($Guards | Where-Object { $_.Extent.EndOffset -le $Node.Extent.StartOffset }).Count -gt 0) { return $true }
                return $false
            }
            $Parent = $Parent.Parent
        }
        return $false
    }
    Function Get-OZOParameterText {
        # The command's parameters and arguments as text, for example "-WarningAction SilentlyContinue"
        Param ($Command)
        return (@($Command.CommandElements | Select-Object -Skip 1 | ForEach-Object { $_.Extent.Text }) -join " ")
    }
}

Describe "What the script can never do (MF1, MF2, D4)" {
    It "S1 never decrypts, suspends, locks or clears auto-unlock keys: no <Command>" -ForEach @(
        @{ Command = "Disable-BitLocker" }, @{ Command = "Suspend-BitLocker" }, @{ Command = "Clear-BitLockerAutoUnlock" }, @{ Command = "Disable-BitLockerAutoUnlock" }, @{ Command = "Lock-BitLocker" }
    ) {
        $script:CommandNames | Should -Not -Contain $Command
        $script:Ast.Extent.Text | Should -Not -Match ('\b' + $Command + '\b')
    }
    It "S2 has no While, Do or For loop, so nothing can wait without a bound (MF2)" {
        @($script:Ast.FindAll({ Param ($Node) $Node -is [System.Management.Automation.Language.LoopStatementAst] -and $Node -isnot [System.Management.Automation.Language.ForEachStatementAst] }, $true)) | Should -BeNullOrEmpty
    }
    It "S3 sleeps only once, 30 seconds before the restart, inside the restart's ShouldProcess (MF4, MF9)" {
        $Sleeps = @($script:Commands | Where-Object { $_.GetCommandName() -eq "Start-Sleep" })
        $Sleeps.Count | Should -Be 1
        Get-OZOParameterText -Command $Sleeps[0] | Should -Be "-Seconds 30"
        Test-OZOInsideShouldProcess -Node $Sleeps[0] | Should -BeTrue
    }
}

Describe "How it calls BitLocker (MF4, MF7, MF8)" {
    It "S4 calls ShouldProcess wherever it declares SupportsShouldProcess (MF4)" {
        $script:Ast.Extent.Text | Should -Match 'SupportsShouldProcess'
        $script:Ast.Extent.Text | Should -Match '\$PSCmdlet\.ShouldProcess\('
        ForEach ($Function in @($script:Ast.FindAll({ Param ($Node) $Node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $Node.Body.Extent.Text -match 'SupportsShouldProcess = \$true' }, $true))) {
            $Function.Body.Extent.Text | Should -Match '\$PSCmdlet\.ShouldProcess\(' -Because ($Function.Name + " declares SupportsShouldProcess")
        }
    }
    It "S5 calls each BitLocker change command only behind ShouldProcess, with -WhatIf:`$false and -Confirm:`$false, so -WhatIf is honoured however the script is started (MF4)" {
        $Calls = @($script:Commands | Where-Object { $script:ChangeCommands -contains $_.GetCommandName() })
        $Calls.Count | Should -BeGreaterThan 0
        ForEach ($Call in $Calls) {
            Test-OZOInsideShouldProcess -Node $Call | Should -BeTrue -Because ($Call.Extent.Text + " changes the computer")
            Get-OZOParameterText -Command $Call | Should -Match '-WhatIf:\$false' -Because $Call.Extent.Text
            Get-OZOParameterText -Command $Call | Should -Match '-Confirm:\$false' -Because $Call.Extent.Text
        }
    }
    It "S6 silences warnings on every BitLocker change command, which print recovery passwords, and discards their output (MF7, H1)" {
        ForEach ($Call in @($script:Commands | Where-Object { $script:ChangeCommands -contains $_.GetCommandName() })) {
            Get-OZOParameterText -Command $Call | Should -Match '-WarningAction SilentlyContinue' -Because $Call.Extent.Text
            $Call.Parent.Parent.Extent.Text | Should -Match '^\$null = ' -Because $Call.Extent.Text
        }
    }
    It "S7 stops on every error from a BitLocker change command, inside a Try (MF8)" {
        ForEach ($Call in @($script:Commands | Where-Object { $script:ChangeCommands -contains $_.GetCommandName() })) {
            Get-OZOParameterText -Command $Call | Should -Match '-ErrorAction Stop' -Because $Call.Extent.Text
            $Parent = $Call.Parent
            While ($null -ne $Parent -and $Parent -isnot [System.Management.Automation.Language.TryStatementAst]) { $Parent = $Parent.Parent }
            $Parent | Should -Not -BeNullOrEmpty -Because ($Call.Extent.Text + " needs a Try")
        }
    }
    It "S8 ends with an exit code (MF5)" {
        $Last = $script:Ast.EndBlock.Statements[-1]
        $Last | Should -BeOfType ([System.Management.Automation.Language.ExitStatementAst])
        $Last.Extent.Text | Should -Match '^exit \$ExitCode$'
    }
}

Describe "What it no longer uses (MF6, SF1, L1)" {
    It "S9 doesn't use Get-WmiObject (SF1)" {
        $script:CommandNames | Should -Not -Contain "Get-WmiObject"
    }
    It "S10 doesn't build paths from the windir variable, which unelevated code can change (L1)" {
        $script:Ast.Extent.Text | Should -Not -Match '\$env:windir'
    }
    It "S11 doesn't use Start-Process, which loses the exit code and has no -WhatIf in 5.1 (MF6)" {
        $script:CommandNames | Should -Not -Contain "Start-Process"
    }
}
