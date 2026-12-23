<#
  Contract tests for health-check.ps1.

  These assert the promises the tool makes to the people who run it - that it only
  reads, that it ships in a form "irm | iex" can execute, and that a finding always
  carries enough to act on. They parse the script rather than run it, so they work
  on any platform and are safe in CI.

  Run:  Invoke-Pester .\healthcheck\health-check.Tests.ps1
#>

BeforeAll {
    $script:ScriptPath = Join-Path $PSScriptRoot 'health-check.ps1'
    $script:Raw = [IO.File]::ReadAllText($script:ScriptPath)
    $script:Bytes = [IO.File]::ReadAllBytes($script:ScriptPath)

    $tokens = $null
    $errors = $null
    $script:Ast = [System.Management.Automation.Language.Parser]::ParseFile(
        $script:ScriptPath, [ref]$tokens, [ref]$errors)
    $script:Tokens = $tokens
    $script:ParseErrors = $errors

    $script:Commands = $script:Ast.FindAll(
        { param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)
    $script:Functions = $script:Ast.FindAll(
        { param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)

    $script:Categories = 'System', 'Stability', 'Drivers', 'Storage', 'Performance', 'Power',
    'Network', 'Security', 'Privacy', 'Updates', 'Logging', 'Software'
}

Describe 'Script integrity' {
    It 'parses without errors' {
        $script:ParseErrors | Should -BeNullOrEmpty
    }

    It 'has no UTF-8 BOM' {
        # A BOM survives into the string that "irm <url> | iex" evaluates and makes the
        # first token unparseable, which kills the documented install path.
        $hasBom = $script:Bytes.Length -ge 3 -and
        $script:Bytes[0] -eq 0xEF -and $script:Bytes[1] -eq 0xBB -and $script:Bytes[2] -eq 0xBF
        $hasBom | Should -BeFalse -Because 'a BOM breaks "irm | iex"'
    }

    It 'is pure ASCII' {
        # Non-ASCII is what forces a BOM in the first place, and it renders as mojibake
        # on any machine whose ANSI code page is not UTF-8.
        $offenders = [regex]::Matches($script:Raw, '[^\x00-\x7F]') |
        ForEach-Object { $_.Value } | Select-Object -Unique
        $offenders | Should -BeNullOrEmpty
    }

    It 'uses LF line endings only' {
        $script:Raw | Should -Not -Match "`r`n"
    }
}

Describe 'Read-only guarantee' {
    It 'calls no state-changing cmdlet' {
        # The tool's central promise. Functions defined inside the script are exempt -
        # they cannot be a system cmdlet in disguise - as are the formatting and object
        # constructors, which touch nothing outside the process.
        $ownFunctions = @($script:Functions.Name)
        $ownFunctions += $script:Ast.FindAll(
            { param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true).Name

        # File-writing cmdlets (Out-File, Export-Csv, Add-Type's temp compile) are deliberately absent.
        $allowed = @(
            'Write-Host', 'Write-Verbose', 'Write-Debug', 'Write-Output',
            'Add-Member', 'New-Object', 'New-TimeSpan', 'New-PSObject',
            'Out-String', 'Out-Null', 'Start-Sleep', 'Set-StrictMode',
            'Format-Table', 'Format-List', 'Format-Hex', 'Import-Module',
            # Reads a file and returns objects. State-changing only by verb, not in fact.
            'Import-Csv',
            # Removes the variables a run added to the caller's PowerShell session, nothing else.
            'Remove-Variable'
        ) + $ownFunctions

        $banned = '^(Set|Remove|New|Start|Stop|Restart|Clear|Disable|Enable|Add|Rename|Move|Copy|Write|Out|Export|Import|Invoke|Register|Unregister|Install|Uninstall|Update|Reset|Suspend|Resume|Push|Pop|Mount|Dismount|Initialize|Format|Repair|Optimize)-'

        # Start-Process and Remove-Item only run delegated tools and delete their temporary
        # files, so they are allowed by location: inside Invoke-ExternalAudit, or in the body
        # of an "if ($PrivescCheckPath)" / "if ($DeepBlueCliPath)" block.
        $delegationOnly = @('Start-Process', 'Remove-Item')

        $violations = @()
        foreach ($command in $script:Commands) {
            $name = $command.GetCommandName()
            if (-not $name -or $name -notmatch $banned -or $allowed -contains $name) { continue }

            if ($delegationOnly -contains $name) {
                $inDelegation = $false
                $child = $command
                for ($node = $command.Parent; $node -and -not $inDelegation; $node = $node.Parent) {
                    if ($node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                        $node.Name -eq 'Invoke-ExternalAudit') {
                        $inDelegation = $true
                    }
                    elseif ($node -is [System.Management.Automation.Language.IfStatementAst]) {
                        foreach ($clause in $node.Clauses) {
                            if ([object]::ReferenceEquals($clause.Item2, $child) -and
                                $clause.Item1.Extent.Text -match '^\$(PrivescCheckPath|DeepBlueCliPath)$') {
                                $inDelegation = $true
                            }
                        }
                    }
                    $child = $node
                }
                if ($inDelegation) { continue }
                $violations += "$name outside the delegation code (line $($command.Extent.StartLineNumber))"
                continue
            }
            $violations += $name
        }

        ($violations | Sort-Object -Unique) | Should -BeNullOrEmpty
    }

    It 'never downloads the third-party tools it can delegate to' {
        # Delegation means running something the user already has and vetted. The moment
        # this script fetches either tool itself, the supply-chain story it tells in
        # SECURITY.md stops being true.
        $script:Raw | Should -Not -Match '(?i)(DeepBlue|PrivescCheck)[^\r\n]*?(Invoke-WebRequest|Invoke-RestMethod|iwr|irm|DownloadFile|DownloadString|git\s+clone)'
        $script:Raw | Should -Not -Match '(?i)(Invoke-WebRequest|Invoke-RestMethod|DownloadFile|DownloadString)[^\r\n]*?(DeepBlue|PrivescCheck|sans-blue-team|itm4n)'
    }

    It 'quotes delegation paths with EscapeSingleQuotedStringContent' {
        # -replace "'", "''" misses the typographic quotes PowerShell also treats as ', so a
        # crafted path could break out of the quoted string the child process evaluates.
        $assignments = @($script:Ast.FindAll({
                    param($n)
                    $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                    $n.Left.Extent.Text -match '^\$(privesc|deepBlue)Expression$'
                }, $true))
        $assignments.Count | Should -Be 2
        foreach ($assignment in $assignments) {
            $assignment.Right.Extent.Text | Should -Match 'EscapeSingleQuotedStringContent'
        }

        $path = 'C:\tools\x' + [char]0x2019 + '; Write-Output owned; ' + [char]0x2019 + '.ps1'
        $literal = "'" + [System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($path) + "'"
        [scriptblock]::Create($literal).Invoke()[0] | Should -BeExactly $path
    }

    It 'starts processes through .NET only for the winget listing' {
        # The cmdlet check above cannot see [Diagnostics.Process]::Start, so pin it here.
        $starts = @($script:Ast.FindAll({
                    param($n)
                    $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and
                    $n.Member.Extent.Text -eq 'Start' -and
                    $n.Expression.Extent.Text -match 'Diagnostics\.Process\]$'
                }, $true))
        $starts.Count | Should -Be 1
        $enclosing = $starts[0].Parent
        while ($enclosing -and $enclosing -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $enclosing = $enclosing.Parent }
        $enclosing.Name | Should -Be 'Get-WingetUpgradeList'
        $enclosing.Extent.Text | Should -Match "Arguments = 'upgrade --disable-interactivity'"
    }

    It 'runs external tools in analysis mode only' {
        # defrag and dism can both modify the system with the wrong switch.
        foreach ($m in [regex]::Matches($script:Raw, '(?m)&\s*defrag\.exe([^\r\n]*)')) {
            $m.Groups[1].Value | Should -Match '/A' -Because 'defrag must analyse, not defragment'
        }
        foreach ($m in [regex]::Matches($script:Raw, '(?m)&\s*dism\.exe([^\r\n]*)')) {
            $m.Groups[1].Value | Should -Match 'AnalyzeComponentStore|/Get-'
        }
        foreach ($m in [regex]::Matches($script:Raw, '(?m)&\s*winget([^\r\n]*)')) {
            $m.Groups[1].Value | Should -Not -Match '--all|install|upgrade\s+[\w.]+'
        }
    }

    It 'never queries Win32_Product' {
        # Querying that class triggers an MSI self-repair on every installed package.
        # Comments are stripped first, so the note explaining why it is avoided does
        # not trip the test.
        $code = ($script:Tokens |
            Where-Object { $_.Kind -ne 'Comment' } |
            ForEach-Object { $_.Text }) -join ' '
        $code | Should -Not -Match 'Win32_Product\b'
    }
}

Describe 'Finding contract' {
    BeforeAll {
        $script:FindingCalls = $script:Commands |
        Where-Object { $_.GetCommandName() -eq 'Add-Finding' }
    }

    It 'has findings to check' {
        $script:FindingCalls.Count | Should -BeGreaterThan 0
    }

    It 'gives every finding a Severity, Title and Evidence' {
        $incomplete = @()
        foreach ($call in $script:FindingCalls) {
            $names = $call.CommandElements |
            Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] } |
            ForEach-Object { $_.ParameterName }
            foreach ($required in 'Severity', 'Title', 'Evidence') {
                if ($names -notcontains $required) {
                    $incomplete += "line $($call.Extent.StartLineNumber): missing -$required"
                }
            }
        }
        $incomplete | Should -BeNullOrEmpty
    }

    It 'uses only defined severity values' {
        $valid = 'Critical', 'High', 'Medium', 'Low', 'Info'
        $bad = [regex]::Matches($script:Raw, "-Severity\s+'?([A-Za-z]+)'?") |
        ForEach-Object { $_.Groups[1].Value } |
        Where-Object { $valid -notcontains $_ } |
        Sort-Object -Unique
        $bad | Should -BeNullOrEmpty
    }

    It 'uses only defined confidence values' {
        $valid = 'Certain', 'Likely', 'Uncertain'
        $bad = [regex]::Matches($script:Raw, "-Confidence\s+'?([A-Za-z]+)'?") |
        ForEach-Object { $_.Groups[1].Value } |
        Where-Object { $valid -notcontains $_ } |
        Sort-Object -Unique
        $bad | Should -BeNullOrEmpty
    }
}

Describe 'Category wiring' {
    It 'defines a Test-*Health function for every category' {
        # The category label and the function name differ for the two plurals.
        $map = @{
            System = 'Test-SystemHealth'; Stability = 'Test-StabilityHealth'
            Drivers = 'Test-DriverHealth'; Storage = 'Test-StorageHealth'
            Performance = 'Test-PerformanceHealth'; Power = 'Test-PowerHealth'
            Network = 'Test-NetworkHealth'; Security = 'Test-SecurityHealth'
            Privacy = 'Test-PrivacyHealth'; Updates = 'Test-UpdateHealth'
            Logging = 'Test-LoggingHealth'; Software = 'Test-SoftwareHealth'
        }
        foreach ($c in $script:Categories) {
            $script:Functions.Name | Should -Contain $map[$c]
        }
    }

    It 'invokes every category through Invoke-Check' {
        foreach ($c in $script:Categories) {
            $script:Raw | Should -Match ("Invoke-Check\s+'$c'")
        }
    }

    It 'offers every category in the -Category ValidateSet' {
        $set = [regex]::Match($script:Raw, "ValidateSet\(([^)]*)\)").Groups[1].Value
        $set | Should -Match "'All'"
        foreach ($c in $script:Categories) { $set | Should -Match "'$c'" }
    }
}

Describe 'Format-Size' {
    BeforeAll {
        # Pull the single function out of the script so it can be tested without
        # executing everything else in the file.
        $fn = $script:Functions | Where-Object Name -eq 'Format-Size'
        . ([scriptblock]::Create($fn.Extent.Text))
    }

    It 'reports <Expected> for <Bytes> bytes' -ForEach @(
        @{ Bytes = 4096; Expected = 'KB' }
        @{ Bytes = 512KB; Expected = 'KB' }
        @{ Bytes = 5MB; Expected = 'MB' }
        @{ Bytes = 3GB; Expected = 'GB' }
        @{ Bytes = 2TB; Expected = 'TB' }
    ) {
        Format-Size -Bytes $Bytes | Should -Match $Expected
    }

    It 'does not crash on zero' {
        { Format-Size -Bytes 0 } | Should -Not -Throw
    }
}

Describe 'Report export' {
    BeforeAll {
        $fn = $script:Functions | Where-Object Name -eq 'Export-Report'
        . ([scriptblock]::Create($fn.Extent.Text))
    }

    It 'writes a relative -ReportPath under the current PowerShell location' {
        # .NET resolves relative paths against the process directory, which Set-Location does not move.
        $processDir = Join-Path $TestDrive 'process'
        $location = Join-Path $TestDrive 'location'
        $null = New-Item -ItemType Directory -Path $processDir, $location
        $previous = [Environment]::CurrentDirectory
        try {
            [Environment]::CurrentDirectory = $processDir
            Push-Location -LiteralPath $location
            Export-Report -Path 'report.md' 6>$null
            Join-Path $location 'report.md' | Should -Exist
            Join-Path $processDir 'report.md' | Should -Not -Exist
        }
        finally {
            Pop-Location
            [Environment]::CurrentDirectory = $previous
        }
    }
}

Describe 'Regex patterns' {
    # An invalid pattern does not fail quietly - it throws at the point of use. Inside a
    # category function that error is caught and turned into a skipped check or swallowed
    # by $ErrorActionPreference, so the check silently never runs while the report still
    # prints a healthy line next to it. Compiling every pattern here is cheap and catches
    # it at build time instead.
    It 'compiles every literal regex used with -match, -notmatch or -replace' {
        $operators = 'match', 'notmatch', 'imatch', 'inotmatch', 'cmatch', 'cnotmatch',
                     'replace', 'ireplace', 'creplace', 'split', 'isplit', 'csplit'
        $binaries = $script:Ast.FindAll({
                param($n)
                $n -is [System.Management.Automation.Language.BinaryExpressionAst] -and
                ($operators -contains [string]$n.Operator)
            }, $true)

        $bad = @()
        foreach ($binary in $binaries) {
            $right = $binary.Right
            $pattern = $null
            if ($right -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                $pattern = $right.Value
            }
            elseif ($right -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
                # Interpolated: replace each $(...) or $var with a harmless placeholder so
                # the surrounding literal - which is where escaping mistakes live - is still
                # compiled. This is the shape that bites, because the interpolation hides it.
                $pattern = [regex]::Replace($right.Value, '\$\([^)]*\)|\$\w+(\.\w+)*', 'X')
            }
            if ($null -eq $pattern) { continue }
            try { $null = [regex]::new($pattern) }
            catch { $bad += "line $($binary.Extent.StartLineNumber): $($_.Exception.Message)" }
        }

        ($bad | Sort-Object -Unique) | Should -BeNullOrEmpty
    }
}

Describe 'Lookup tables' {
    # An OrderedDictionary indexed with an integer resolves by POSITION, not by key:
    # ([ordered]@{ 1 = 'a'; 23 = 'b' })[23] is an out-of-range read, not 'b'. A plain
    # hashtable resolves by key. Any [ordered] literal in the script whose keys are bare
    # integers is therefore a latent lookup bug the moment something indexes into it.
    It 'has no [ordered] hashtable literal with integer keys' {
        $ordered = $script:Ast.FindAll({
                param($n)
                $n -is [System.Management.Automation.Language.ConvertExpressionAst] -and
                $n.Type.TypeName.Name -eq 'ordered' -and
                $n.Child -is [System.Management.Automation.Language.HashtableAst]
            }, $true)

        $offenders = @()
        foreach ($o in $ordered) {
            foreach ($pair in $o.Child.KeyValuePairs) {
                if ($pair.Item1 -is [System.Management.Automation.Language.ConstantExpressionAst] -and
                    $pair.Item1.Value -is [int]) {
                    $offenders += "line $($o.Extent.StartLineNumber): key $($pair.Item1.Value)"
                }
            }
        }
        $offenders | Should -BeNullOrEmpty -Because 'integer-keyed [ordered] tables index by position, so use a plain @{} hashtable'
    }
}

Describe 'Event and version handling' {
    It 'reads unnamed event data by position' {
        $assignment = $script:Ast.FindAll({ param($n)
                $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$getData' }, $true) |
            Select-Object -First 1
        $block = [scriptblock]::Create($assignment.Right.Extent.Text.Trim().Trim('{', '}'))
        $fakeEvent = [pscustomobject]@{
            Properties = @([pscustomobject]@{ Value = 'app.exe' }, [pscustomobject]@{ Value = '1.0' }, [pscustomobject]@{ Value = 'x' }, [pscustomobject]@{ Value = 'mod.dll' })
        }
        $fakeEvent | Add-Member -MemberType ScriptMethod -Name ToXml -Value { '<Event><EventData><Data>app.exe</Data><Data>1.0</Data></EventData></Event>' }
        & $block $fakeEvent 'AppName' 0 | Should -Be 'app.exe'
        & $block $fakeEvent 'ModuleName' 3 | Should -Be 'mod.dll'
        & $block $fakeEvent 'ModuleName' | Should -BeNullOrEmpty
    }

    It 'counts one power loss once when it logs both Kernel-Power 41 and event 6008' {
        $script:Raw | Should -Match '\$unexpectedCount = \[math\]::Max\(\$hardResets\.Count, \$dirtyShutdown\.Count\)'
    }

    It 'reads the PowerShell major version from a preview build too' {
        $script:Raw | Should -Not -Match '\[version\]\[string\]\$ctx\.PSVersion'
    }

    It 'treats the machine as activated when any matching Windows license row is active' {
        $script:Raw | Should -Match '\$licenses \| Where-Object \{ \[int\]\$_\.LicenseStatus -eq 1 \}'
    }
}

Describe 'Delegated audit without elevation' {
    It 'does not let DeepBlueCLI report a clean Security log it was not allowed to read' {
        $script:Raw | Should -Match "(?s)\`$logName -eq 'security' -and -not \`$script:Ctx\.IsAdmin.{0,200}\`$deepBlueFailures \+="
    }
    It 'treats an account name by SID, so a localized Everyone is still found' {
        $script:Raw | Should -Match "'S-1-1-0', 'S-1-5-11', 'S-1-5-32-545'"
    }
    It 'counts a low or critical battery as running on battery' {
        $script:Raw | Should -Match ([regex]::Escape('$onBattery = ("$status" -in ''1'', ''4'', ''5'')'))
    }
    It 'does not skip the System Restore point check silently when the cmdlet is missing' {
        $script:Raw | Should -Match 'Get-ComputerRestorePoint is missing in PowerShell 7'
    }
}

Describe 'Event log reads' {
    BeforeAll {
        $assignment = $script:Ast.FindAll({ param($n)
                $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$getEvents' }, $true) |
            Select-Object -First 1
        $script:GetEvents = [scriptblock]::Create($assignment.Right.Extent.Text.Trim().Trim('{', '}'))
        # Stands in for the cmdlet, which does not exist on Linux.
        if (-not (Get-Command Get-WinEvent -ErrorAction SilentlyContinue)) {
            function Get-WinEvent {
                [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'Test stub for a cmdlet that is missing on Linux.')]
                param($FilterHashtable, $MaxEvents, $ErrorAction)
                $null = $FilterHashtable, $MaxEvents, $ErrorAction
            }
        }
        $script:ErrorWith = {
            param($Id)
            [System.Management.Automation.ErrorRecord]::new([Exception]::new('x'), $Id, [System.Management.Automation.ErrorCategory]::ObjectNotFound, $null)
        }
    }

    It 'returns an empty array, not $null, when no event matches' {
        $record = & $script:ErrorWith 'NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand'
        Mock Get-WinEvent { throw $record }
        $result = & $script:GetEvents @{ LogName = 'System' } 10
        $null -eq $result | Should -BeFalse
        @($result).Count | Should -Be 0
    }

    It 'returns $null when the log could not be read' {
        $record = & $script:ErrorWith 'System.UnauthorizedAccessException,Microsoft.PowerShell.Commands.GetWinEventCommand'
        Mock Get-WinEvent { throw $record }
        $null -eq (& $script:GetEvents @{ LogName = 'Application' } 10) | Should -BeTrue
    }

    It 'turns an unreadable log into a skip at every call site' {
        $calls = [regex]::Matches($script:Raw, '=\s*& \$getEvents').Count
        $guards = [regex]::Matches($script:Raw, "\`$null -eq \`$(bugchecks|whea|appEvents|svcEvents|diskEvents)\b").Count +
        [regex]::Matches($script:Raw, 'storageUnreadable\)|\$null -eq \$kernelPower').Count
        $calls | Should -Be 8
        $guards | Should -BeGreaterOrEqual 7
    }
}

Describe 'Root certificate names' {
    BeforeAll {
        $fn = $script:Functions | Where-Object Name -eq 'Test-KnownRootSubject'
        . ([scriptblock]::Create($fn.Extent.Text))
    }

    It 'recognises real public CA names by organization or common name' -ForEach @(
        @{ Subject = 'CN=DigiCert Global Root G2, OU=www.digicert.com, O=DigiCert Inc, C=US' }
        @{ Subject = 'CN=ISRG Root X1, O=Internet Security Research Group, C=US' }
        @{ Subject = 'CN=UCA Global G2 Root, O=UniTrust, C=CN' }
        @{ Subject = 'CN=Class 3 Public Primary Certification Authority, O="VeriSign, Inc.", C=US' }
    ) {
        Test-KnownRootSubject -Subject $Subject | Should -BeTrue
    }

    It 'does not accept a generic "Root CA" name, a lookalike inside a word, or a token in another field' -ForEach @(
        @{ Subject = 'CN=Something Root CA, O=Contoso' }
        @{ Subject = 'CN=Educational Root, O=Educa Ltd' }
        @{ Subject = 'CN=Proxy, OU=Microsoft, O=Contoso' }
        @{ Subject = 'CN=Banff Gateway, O=Contoso' }
    ) {
        Test-KnownRootSubject -Subject $Subject | Should -BeFalse
    }
}

Describe 'Settings that depend on the active antivirus' {
    It 'reads the cloud, PUA, network protection, controlled folder and ASR settings only when Defender is the active antivirus' {
        foreach ($name in 'MAPSReporting', 'PUAProtection', 'EnableNetworkProtection', 'EnableControlledFolderAccess', 'AttackSurfaceReductionRules_Ids') {
            $use = @($script:Ast.FindAll({ param($n)
                        $n -is [System.Management.Automation.Language.MemberExpressionAst] -and $n.Member.Extent.Text -eq $name }, $true)) |
                Select-Object -First 1
            $use | Should -Not -BeNullOrEmpty -Because $name
            $guarded = $false
            for ($p = $use.Parent; $p; $p = $p.Parent) {
                if ($p -is [System.Management.Automation.Language.IfStatementAst] -and $p.Clauses[0].Item1.Extent.Text -eq '$defenderNormalMode') { $guarded = $true }
            }
            $guarded | Should -BeTrue -Because "$name must not warn while another antivirus is active"
        }
    }
}

Describe 'Event logs that do not overwrite' {
    It 'reports a full log in Retain mode, and no longer says it has not filled up' {
        $retain = $script:Raw.IndexOf("[string]`$info.LogMode -eq 'Retain' -and `$fillPct -ge 90")
        $notWrapped = $script:Raw.IndexOf('if (-not $hasWrapped) {')
        $retain | Should -BeGreaterThan 0
        $retain | Should -BeLessThan $notWrapped
        $script:Raw | Should -Match "is full and set not to overwrite"
        $script:Raw | Should -Match '\$null -eq \$freshSpan\.Days -and \$info\.RecordCount -gt 0'
    }
}

Describe 'Behaviour seen on a real Windows Server 2025 run' {
    It 'judges uptime by whether the boot time was read, not by whether it rounds to zero' {
        $script:Raw | Should -Match '(?s)# 5\. Uptime\s+if \(\$null -eq \$ctx\.LastBoot\)'
    }

    It 'lists only roots that are both unfamiliar by name and created in the last year' {
        $script:Raw | Should -Match 'NotBefore -gt \$now\.AddDays\(-365\) -and -not \(Test-KnownRootSubject'
    }

    It 'does not judge the temperature of a virtual disk' {
        $script:Raw | Should -Match 'if \(-not \$script:Ctx\.IsVM -and \$null -ne \$rc\.Temperature'
    }

    It 'shows the first readable line of a failed winget run, not its progress bar' {
        $script:Raw | Should -Match "Where-Object \{ \`$_ -match '\[A-Za-z\]\{4\}' \}"
    }

    It 'prints the volume letter once in the BitLocker evidence' {
        $script:Raw | Should -Not -Match 'System volume \{0\}: protection off'
    }

    It 'does not blame PowerShell 7 when restore points cannot be listed on Windows PowerShell' {
        $script:Raw | Should -Not -Match 'PowerShell 7 does not have it'
    }
}
