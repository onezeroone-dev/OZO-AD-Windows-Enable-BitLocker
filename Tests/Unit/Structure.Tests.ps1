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
    # Microsoft's BitLocker module commands; the script calls none of them (N1), but version 1.1.0 did
    $script:BitLockerCommands = @("Get-BitLockerVolume", "Add-BitLockerKeyProtector", "Remove-BitLockerKeyProtector", "Backup-BitLockerKeyProtector", "Enable-BitLocker", "Resume-BitLocker", "Enable-BitLockerAutoUnlock")
    # The commands that change a volume, Active Directory or the computer: the BitLocker module commands that change something, the script's own Win32_EncryptableVolume change helper, and the restart (F8)
    $script:ChangeCommands = @("Add-BitLockerKeyProtector", "Remove-BitLockerKeyProtector", "Backup-BitLockerKeyProtector", "Enable-BitLocker", "Resume-BitLocker", "Enable-BitLockerAutoUnlock", "Invoke-OZOVolumeMethod", "Restart-Computer")
    # The commands that must turn off -WhatIf and -Confirm themselves, because their caller already asked: the BitLocker module commands, Invoke-CimMethod and Restart-Computer
    $script:SilentCommands = @("Add-BitLockerKeyProtector", "Remove-BitLockerKeyProtector", "Backup-BitLockerKeyProtector", "Enable-BitLocker", "Resume-BitLocker", "Enable-BitLockerAutoUnlock", "Invoke-CimMethod", "Restart-Computer")
    Function Get-OZOEnclosingFunctionName {
        # The name of the function a node is in, or an empty string at script level
        Param ($Node)
        $Parent = $Node.Parent
        While ($null -ne $Parent -and $Parent -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $Parent = $Parent.Parent }
        If ($null -eq $Parent) { return "" }
        return $Parent.Name
    }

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
    It "S1b never uses the Win32_EncryptableVolume or command-line routes to decrypting or suspending: no <Text> (F8)" -ForEach @(
        @{ Text = "Decrypt" }, @{ Text = "DisableKeyProtectors" }, @{ Text = "ClearAllAutoUnlockKeys" }, @{ Text = "manage-bde" }
    ) {
        # Case-sensitive and whole-word, so FullyDecrypted and "decrypting" in messages don't count
        $script:Ast.Extent.Text | Should -Not -CMatch ('(?<![\w-])' + [Regex]::Escape($Text) + '(?![\w-])')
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
    It "S5 calls each change command only behind ShouldProcess, and Invoke-CimMethod, Restart-Computer and any BitLocker command with -WhatIf:`$false and -Confirm:`$false, so -WhatIf is honoured however the script is started (MF4, F8)" {
        $Calls = @($script:Commands | Where-Object { $script:ChangeCommands -contains $_.GetCommandName() })
        $Calls.Count | Should -BeGreaterThan 0
        ForEach ($Call in $Calls) {
            Test-OZOInsideShouldProcess -Node $Call | Should -BeTrue -Because ($Call.Extent.Text + " changes the computer")
        }
        ForEach ($Call in @($script:Commands | Where-Object { $script:SilentCommands -contains $_.GetCommandName() })) {
            Get-OZOParameterText -Command $Call | Should -Match '-WhatIf:\$false' -Because $Call.Extent.Text
            Get-OZOParameterText -Command $Call | Should -Match '-Confirm:\$false' -Because $Call.Extent.Text
        }
    }
    It "S5b calls Invoke-CimMethod only in Get-OZOVolumeProperty (reads) and Invoke-OZOVolumeMethod (changes), so no change escapes ShouldProcess (F8, N1)" {
        $Calls = @($script:Commands | Where-Object { $_.GetCommandName() -eq "Invoke-CimMethod" })
        $Calls.Count | Should -BeGreaterThan 0
        ForEach ($Call in $Calls) {
            @("Get-OZOVolumeProperty", "Invoke-OZOVolumeMethod") | Should -Contain (Get-OZOEnclosingFunctionName -Node $Call) -Because $Call.Extent.Text
        }
    }
    It "S5c lets Get-OZOVolumeProperty call only methods that read state and return no recovery password (N1)" {
        $Function = @($script:Ast.FindAll({ Param ($Node) $Node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $Node.Name -eq "Get-OZOVolumeProperty" }, $true))
        $Function.Count | Should -Be 1
        $Parameter = @($Function[0].Body.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq "MethodName" })
        $Set = @($Parameter[0].Attributes | Where-Object { $_.TypeName.Name -eq "ValidateSet" })
        $Methods = @($Set[0].PositionalArguments | ForEach-Object { $_.Value })
        $Methods | Should -Not -BeNullOrEmpty
        ForEach ($Method in $Methods) { $Method | Should -Match '^(Get|Is)' -Because "a read" }
        $Methods | Should -Not -Contain "GetKeyProtectorNumericalPassword"
    }
    It "S6 silences warnings on any BitLocker module change command, which print recovery passwords, and discards their output (MF7, H1)" {
        ForEach ($Call in @($script:Commands | Where-Object { $script:BitLockerCommands -contains $_.GetCommandName() -and $_.GetCommandName() -ne "Get-BitLockerVolume" })) {
            Get-OZOParameterText -Command $Call | Should -Match '-WarningAction SilentlyContinue' -Because $Call.Extent.Text
            $Call.Parent.Parent.Extent.Text | Should -Match '^\$null = ' -Because $Call.Extent.Text
        }
    }
    It "S6b calls no command of Microsoft's BitLocker module, which passes every recovery password through PowerShell, where module logging records it: no <Command> (N1)" -ForEach @(
        @{ Command = "Get-BitLockerVolume" }, @{ Command = "Add-BitLockerKeyProtector" }, @{ Command = "Remove-BitLockerKeyProtector" }, @{ Command = "Backup-BitLockerKeyProtector" }, @{ Command = "Enable-BitLocker" }, @{ Command = "Resume-BitLocker" }, @{ Command = "Enable-BitLockerAutoUnlock" }
    ) {
        $script:CommandNames | Should -Not -Contain $Command
    }
    It "S6c never asks Windows for a recovery password: no GetKeyProtectorNumericalPassword (N1)" {
        $script:Ast.Extent.Text | Should -Not -Match 'GetKeyProtectorNumericalPassword'
    }
    It "S7 stops on every error from a change command, inside a Try (MF8, F8)" {
        ForEach ($Call in @($script:Commands | Where-Object { $script:ChangeCommands -contains $_.GetCommandName() -or $script:SilentCommands -contains $_.GetCommandName() })) {
            If ($script:SilentCommands -contains $Call.GetCommandName()) { Get-OZOParameterText -Command $Call | Should -Match '-ErrorAction Stop' -Because $Call.Extent.Text }
            # Invoke-CimMethod sits in a helper that throws on any error; its callers hold the Try
            If ($Call.GetCommandName() -eq "Invoke-CimMethod") { continue }
            $Parent = $Call.Parent
            While ($null -ne $Parent -and $Parent -isnot [System.Management.Automation.Language.TryStatementAst]) { $Parent = $Parent.Parent }
            $Parent | Should -Not -BeNullOrEmpty -Because ($Call.Extent.Text + " needs a Try")
        }
    }
    It "S7b writes the hardware test marker only in Enable-OZOBitLocker, after its ShouldProcess guard, inside a Try, with -WhatIf:`$false and -Confirm:`$false; changes the registry only in the marker helpers, after their own guard (D8)" {
        $Sets = @($script:Commands | Where-Object { $_.GetCommandName() -eq "Set-OZOHardwareTestMarker" })
        $Sets.Count | Should -Be 1
        Get-OZOEnclosingFunctionName -Node $Sets[0] | Should -Be "Enable-OZOBitLocker"
        Test-OZOInsideShouldProcess -Node $Sets[0] | Should -BeTrue
        Get-OZOParameterText -Command $Sets[0] | Should -Match '-WhatIf:\$false -Confirm:\$false -ErrorAction Stop'
        $Parent = $Sets[0].Parent
        While ($null -ne $Parent -and $Parent -isnot [System.Management.Automation.Language.TryStatementAst]) { $Parent = $Parent.Parent }
        $Parent | Should -Not -BeNullOrEmpty
        $Writes = @($script:Commands | Where-Object { @("New-Item", "New-ItemProperty", "Set-ItemProperty", "Remove-ItemProperty", "Remove-Item") -contains $_.GetCommandName() })
        $Writes.Count | Should -BeGreaterThan 0
        ForEach ($Call in $Writes) {
            @("Set-OZOHardwareTestMarker", "Remove-OZOHardwareTestMarker") | Should -Contain (Get-OZOEnclosingFunctionName -Node $Call) -Because $Call.Extent.Text
            Test-OZOInsideShouldProcess -Node $Call | Should -BeTrue -Because $Call.Extent.Text
            Get-OZOParameterText -Command $Call | Should -Match '-WhatIf:\$false -Confirm:\$false -ErrorAction Stop' -Because $Call.Extent.Text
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

Describe "Its parameters' help messages" {
    It "S12 gives <Name> a help message in Microsoft's form" -ForEach @(
        @{ Name = "GPOName"; Form = '^Specifies ' }
        @{ Name = "Restart"; Form = '^Indicates that ' }
        @{ Name = "SkipSecureBootCheck"; Form = '^Indicates that ' }
        @{ Name = "RetryHardwareTest"; Form = '^Indicates that ' }
    ) {
        $Parameter = @($script:Ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq $Name })
        $Parameter.Count | Should -Be 1
        $Help = @($Parameter[0].Attributes | Where-Object { $_ -is [System.Management.Automation.Language.AttributeAst] } | ForEach-Object { $_.NamedArguments } | Where-Object { $_.ArgumentName -eq "HelpMessage" })
        $Help.Count | Should -Be 1
        $Help[0].Argument.Value | Should -Not -BeNullOrEmpty
        $Help[0].Argument.Value | Should -Match $Form
    }
}
