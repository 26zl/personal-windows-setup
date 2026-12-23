<#
  Contract tests for setup-devdrive.ps1. They parse the script and load its pure helper
  functions on their own, so nothing here creates a disk, a task or a variable.

  Run:  Invoke-Pester .\devdrive\setup-devdrive.Tests.ps1
#>

BeforeAll {
    $script:DevDrivePath = Join-Path $PSScriptRoot 'setup-devdrive.ps1'
    $script:DevDriveBytes = [IO.File]::ReadAllBytes($script:DevDrivePath)
    $script:DevDriveRaw = [Text.Encoding]::UTF8.GetString($script:DevDriveBytes)
    $tokens = $null
    $errors = $null
    $script:DevDriveAst = [System.Management.Automation.Language.Parser]::ParseFile(
        $script:DevDrivePath, [ref]$tokens, [ref]$errors)
    $script:DevDriveErrors = $errors
    $script:Functions = @($script:DevDriveAst.FindAll(
            { param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true))
    $script:Commands = @($script:DevDriveAst.FindAll(
            { param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))

    # The pure helpers, defined here without running the script.
    foreach ($name in 'Select-DriveLetter', 'ConvertFrom-DevDriveQuery', 'Merge-FilterList', 'Get-UpdatedPathValue',
        'Get-MavenOptsValue', 'Get-CacheMap', 'Test-SamePath', 'Test-PathOnDrive', 'Get-BackupPath', 'Test-NotDevDrive', 'Get-VhdProblem') {
        $definition = $script:Functions | Where-Object { $_.Name -eq $name }
        . ([scriptblock]::Create($definition.Extent.Text))
    }
}

Describe 'setup-devdrive.ps1 integrity' {
    It 'parses without errors' {
        $script:DevDriveErrors | Should -BeNullOrEmpty
    }

    It 'has no BOM, only LF line endings and only ASCII' {
        $hasBom = $script:DevDriveBytes.Length -ge 3 -and
        $script:DevDriveBytes[0] -eq 0xEF -and $script:DevDriveBytes[1] -eq 0xBB -and $script:DevDriveBytes[2] -eq 0xBF
        $hasBom | Should -BeFalse
        $script:DevDriveRaw | Should -Not -Match "`r`n"
        @($script:DevDriveBytes | Where-Object { $_ -gt 127 }).Count | Should -Be 0
    }
}

Describe 'Change contract' {
    It 'changes the system only in functions that support -WhatIf and ask ShouldProcess' {
        $changing = '^(Set|New|Remove|Move|Copy|Register|Unregister|Mount|Dismount|Initialize|Format|Clear|Rename)-'
        $native = '^(diskpart|robocopy|attrib|icacls|schtasks|reg|setx)(\.exe)?$'
        # Process-local or read-only despite the verb.
        $harmless = @('New-Object')
        # The script's own functions are held to the same rule where they are defined.
        $own = @($script:Functions | ForEach-Object Name)
        $offenders = foreach ($command in $script:Commands) {
            $name = $command.GetCommandName()
            if (-not $name -or $harmless -contains $name -or $own -contains $name) { continue }
            $function = $command.Parent
            while ($function -and $function -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $function = $function.Parent }
            # fsutil only reads in the query helper; anywhere else it changes something.
            $isFsutilChange = $name -match '^fsutil(\.exe)?$' -and -not ($function -and $function.Name -eq 'Invoke-DevDriveQuery')
            if ($name -notmatch $changing -and $name -notmatch $native -and -not $isFsutilChange) { continue }
            if (-not $function) { "$name (outside any function)"; continue }
            $text = $function.Body.Extent.Text
            if ($text -notmatch 'SupportsShouldProcess' -or $text -notmatch '\$PSCmdlet\.ShouldProcess\(') { "$name in $($function.Name)" }
        }
        @($offenders) | Should -BeNullOrEmpty
    }

    It 'changes files through .NET only in functions that ask ShouldProcess' {
        $types = '^(System\.)?IO\.(File|Directory|FileSystemAclExtensions)$'
        $calls = @($script:DevDriveAst.FindAll(
                { param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true))
        $offenders = foreach ($call in $calls) {
            $member = $call.Member.Extent.Text
            $static = $call.Static -and $call.Expression -is [System.Management.Automation.Language.TypeExpressionAst] -and
            $call.Expression.TypeName.FullName -match $types -and $member -match '^(Move|Delete|Copy|Replace|Create|Write|Append|Set)'
            $instance = -not $call.Static -and $member -match '^(SetAccessControl|MoveTo|Delete|Save)$'
            if (-not ($static -or $instance)) { continue }
            $function = $call.Parent
            while ($function -and $function -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $function = $function.Parent }
            if (-not $function) { "$($call.Extent.Text) (outside any function)"; continue }
            $text = $function.Body.Extent.Text
            if ($text -notmatch 'SupportsShouldProcess' -or $text -notmatch '\$PSCmdlet\.ShouldProcess\(') { "$($call.Extent.Text) in $($function.Name)" }
        }
        @($offenders) | Should -BeNullOrEmpty
    }

    It 'moves the original projects folder by a rename only, never a copy that can stop halfway' {
        $move = $script:Functions | Where-Object { $_.Name -eq 'Move-ProjectFolder' }
        $move.Body.Extent.Text | Should -Match '\[IO\.Directory\]::Move\('
        @($move.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and
                    $n.GetCommandName() -match '^(Move-Item|Rename-Item|mv|move)$' }, $true)) | Should -BeNullOrEmpty
    }

    It 'never changes Defender settings' {
        @($script:Commands | Where-Object { $_.GetCommandName() -match '^(Set|Add|Remove)-MpPreference$' }) | Should -BeNullOrEmpty
        $script:DevDriveRaw | Should -Not -Match '(Set|New)-ItemProperty[^\r\n]*Windows Defender'
    }

    It 'attaches the VHDX at boot with an inline command run as SYSTEM, not a script file a user could swap' {
        $task = $script:Functions | Where-Object { $_.Name -eq 'Register-DevDriveAttachTask' }
        $text = $task.Body.Extent.Text
        $text | Should -Match '<UserId>S-1-5-18</UserId>'
        $text | Should -Match '-Command'
        $text | Should -Not -Match '-File'
    }

    It 'keeps a quote in the VHDX path inside the string of that command' {
        $task = $script:Functions | Where-Object { $_.Name -eq 'Register-DevDriveAttachTask' }
        $assignment = $task.Body.FindAll({ param($n)
                $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$command' }, $true) |
            Select-Object -First 1
        $build = [scriptblock]::Create('param($Path) ' + $assignment.Extent.Text + '; $command')
        # PowerShell also ends a single-quoted string at a typographic quote such as U+2019.
        $path = "C:\Users\O'Brien\Dev$([char]0x2019)Drive'; Remove-Item C:\x; '\DevDrive.vhdx"
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput((& $build $path), [ref]$tokens, [ref]$errors)
        $errors | Should -BeNullOrEmpty
        $ast.EndBlock.Statements.Count | Should -Be 2
        $ast.EndBlock.Statements[0].Right.Expression.Value | Should -Be $path
    }

    It 'writes the diskpart script into an admin-only staging folder' {
        $vhd = $script:Functions | Where-Object { $_.Name -eq 'New-DevDriveVhd' }
        $vhd.Body.Extent.Text | Should -Match 'New-StagingDirectory'
        ($script:Functions | Where-Object { $_.Name -eq 'New-StagingDirectory' }).Body.Extent.Text | Should -Match 'SystemRoot'
    }

    It 'gives the folder of a reused VHDX the ACL of a new one before the attach task' {
        $setup = $script:Functions | Where-Object { $_.Name -eq 'Invoke-DevDriveSetup' }
        $commands = @($setup.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))
        $secured = @($commands | Where-Object { $_.GetCommandName() -eq 'New-SecuredDirectory' -and $_.Extent.Text -match 'Split-Path -Parent \$vhd|\$vhdFolder' })
        $secured.Count | Should -Be 2
        $acl = '-Owner $AdminsSid -FullControl @($AdminsSid, $SystemSid) -ReadOnly @($UsersSid)'
        foreach ($call in $secured) { $call.Extent.Text | Should -Match ([regex]::Escape($acl)) }
        $reuse = $secured | Where-Object { $_.Extent.Text -match '-Exact\b' }
        $task = $commands | Where-Object { $_.GetCommandName() -eq 'Register-DevDriveAttachTask' } | Select-Object -First 1
        $reuse.Extent.StartOffset | Should -BeLessThan $task.Extent.StartOffset
        # Outside the branch that creates a new VHDX, so it runs for an existing one as well.
        $node = $reuse.Parent
        while ($node) {
            ($node -is [System.Management.Automation.Language.IfStatementAst] -and $node.Clauses[0].Item1.Extent.Text -eq '-not $letter') | Should -BeFalse
            $node = $node.Parent
        }
    }
}

Describe 'Drive letter choice' {
    It 'takes the first preferred letter that is free' {
        Select-DriveLetter -Preferred 'D', 'S', 'V' -Unavailable 'C', 'D', 'E' | Should -Be 'S'
    }

    It 'compares letters case-insensitively' {
        Select-DriveLetter -Preferred 'd', 's' -Unavailable 'D' | Should -Be 'S'
    }

    It 'returns nothing when every preferred letter is taken' {
        Select-DriveLetter -Preferred 'D', 'S' -Unavailable 'D', 'S' | Should -BeNullOrEmpty
    }
}

Describe 'fsutil devdrv query parsing' {
    It 'reads the machine-wide state and the allowed filters' {
        $lines = @('Developer volumes are enabled.', '', 'Developer volumes are protected by antivirus filter.', '',
            'Filters allowed on any developer volume:', '    WdFilter, SysmonDrv')
        $state = ConvertFrom-DevDriveQuery -Lines $lines
        $state.Enabled | Should -BeTrue
        $state.AntivirusAllowed | Should -BeTrue
        $state.AllowedFilters | Should -Be @('WdFilter', 'SysmonDrv')
    }

    It 'reports an empty allow list when none is set' {
        $state = ConvertFrom-DevDriveQuery -Lines @('Developer volumes are enabled.', '', 'Developer volumes are protected by antivirus filter.')
        @($state.AllowedFilters).Count | Should -Be 0
    }

    It 'tells a volume without antivirus protection apart' {
        (ConvertFrom-DevDriveQuery -Lines @('Developer volumes are enabled.', 'Developer volumes are not protected by antivirus filter.')).AntivirusAllowed | Should -BeFalse
    }

    It 'recognises an ordinary volume' {
        $state = ConvertFrom-DevDriveQuery -Lines @('This is not a developer volume.')
        $state.IsDevDrive | Should -BeFalse
        $state.IsTrusted | Should -BeFalse
    }

    It 'recognises a trusted Dev Drive' {
        $state = ConvertFrom-DevDriveQuery -Lines @('This is a trusted developer volume.')
        $state.IsDevDrive | Should -BeTrue
        $state.IsTrusted | Should -BeTrue
    }

    It 'leaves unknown (localised) output undecided instead of guessing' {
        $state = ConvertFrom-DevDriveQuery -Lines @('Utviklervolumer er aktivert.')
        $state.Enabled | Should -BeNullOrEmpty
        $state.IsDevDrive | Should -BeNullOrEmpty
    }
}

Describe 'Filter list merge' {
    It 'adds missing filters and keeps the existing order and spelling' {
        # The function returns the list as one object; the parentheses unroll it for Should.
        (Merge-FilterList -Current 'PrjFlt', 'wdfilter' -Wanted 'WdFilter', 'SysmonDrv') | Should -Be @('PrjFlt', 'wdfilter', 'SysmonDrv')
    }

    It 'handles an empty current list' {
        (Merge-FilterList -Current @() -Wanted 'WdFilter') | Should -Be @('WdFilter')
    }
}

Describe 'PATH update' {
    It 'replaces the old entry in place, ignoring case and a trailing backslash' {
        Get-UpdatedPathValue -PathValue 'C:\a;C:\Users\x\.cargo\bin\;C:\b' -Old 'c:\users\x\.CARGO\bin' -New 'S:\packages\cargo\bin' |
            Should -Be 'C:\a;S:\packages\cargo\bin;C:\b'
    }

    It 'matches an entry written with an environment variable and keeps the others unexpanded' {
        # A variable of the test's own, so this runs the same on Linux CI.
        $env:DEVDRIVE_TEST_HOME = 'C:\Users\x'
        try {
            Get-UpdatedPathValue -PathValue '%DEVDRIVE_TEST_HOME%\.cargo\bin;%USERPROFILE%\bin' -Old 'C:\Users\x\.cargo\bin' -New 'S:\cargo\bin' |
                Should -Be 'S:\cargo\bin;%USERPROFILE%\bin'
        } finally { Remove-Item Env:\DEVDRIVE_TEST_HOME -ErrorAction SilentlyContinue }
    }

    It 'appends the new entry when the old one is missing, and only once' {
        Get-UpdatedPathValue -PathValue 'C:\a' -Old 'C:\gone' -New 'S:\new' | Should -Be 'C:\a;S:\new'
        Get-UpdatedPathValue -PathValue 'C:\a;S:\new' -Old 'C:\gone' -New 'S:\new' | Should -Be 'C:\a;S:\new'
        Get-UpdatedPathValue -PathValue 'C:\old;S:\new' -Old 'C:\old' -New 'S:\new' | Should -Be 'S:\new'
    }
}

Describe 'MAVEN_OPTS' {
    It 'sets only the repository when nothing is set' {
        Get-MavenOptsValue -Current $null -Repository 'S:\packages\maven' | Should -Be '-Dmaven.repo.local=S:\packages\maven'
    }

    It 'keeps other options and replaces an existing repository' {
        Get-MavenOptsValue -Current '-Xmx2g -Dmaven.repo.local=C:\old' -Repository 'S:\m' | Should -Be '-Xmx2g -Dmaven.repo.local=S:\m'
        Get-MavenOptsValue -Current '-Xmx2g' -Repository 'S:\m' | Should -Be '-Xmx2g -Dmaven.repo.local=S:\m'
    }
}

Describe 'Cache map' {
    BeforeAll {
        $script:Map = Get-CacheMap -Root 'S:\packages' -UserProfile 'C:\Users\u' -LocalAppData 'C:\Users\u\AppData\Local' -AppData 'C:\Users\u\AppData\Roaming' -GoPath $null
    }

    It 'covers the caches Microsoft lists for Dev Drive and the ones this setup installs' {
        $names = @($script:Map | ForEach-Object Name)
        foreach ($expected in 'npm_config_cache', 'store-dir', 'cache-dir', 'BUN_INSTALL_CACHE_DIR', 'NUGET_PACKAGES', 'NUGET_HTTP_CACHE_PATH', 'PIP_CACHE_DIR',
            'UV_CACHE_DIR', 'CARGO_HOME', 'GOMODCACHE', 'GOCACHE', 'GRADLE_USER_HOME', 'MAVEN_OPTS', 'VCPKG_DEFAULT_BINARY_CACHE', 'PRE_COMMIT_HOME') {
            $names | Should -Contain $expected
        }
        ($names | Sort-Object -Unique).Count | Should -Be $names.Count
    }

    It 'puts every cache under the Dev Drive root and moves it from outside' {
        foreach ($entry in $script:Map) {
            $entry.Path | Should -BeLike 'S:\packages\*'
            foreach ($old in $entry.Old) { $old | Should -Not -BeLike 'S:\*' }
        }
    }

    It 'starts pre-commit afresh instead of moving hook environments that hold absolute paths' {
        @($script:Map | Where-Object { $_.Fresh } | ForEach-Object Name) | Should -Be @('PRE_COMMIT_HOME')
    }

    It 'falls back to %USERPROFILE%\go when GOPATH is not set' {
        ($script:Map | Where-Object Name -eq 'GOMODCACHE').Old | Should -Be @('C:\Users\u\go\pkg\mod')
    }
}

Describe 'Path helpers' {
    It 'compares paths without case or a trailing backslash' {
        Test-SamePath 'C:\A\' 'c:\a' | Should -BeTrue
        Test-SamePath 'C:\A' 'C:\B' | Should -BeFalse
        Test-SamePath '' 'C:\A' | Should -BeFalse
    }

    It 'tells whether a path is on a drive' {
        Test-PathOnDrive -Path 's:\packages\npm' -Letter 'S' | Should -BeTrue
        Test-PathOnDrive -Path 'C:\Users' -Letter 'S' | Should -BeFalse
        Test-PathOnDrive -Path '' -Letter 'S' | Should -BeFalse
    }
}

Describe 'Backup of the original projects folder' {
    BeforeAll {
        $script:Stamp = [datetime]::new(2026, 11, 23, 0, 33, 0)
    }

    It 'goes into the profile when the folder is on the same drive' {
        Get-BackupPath -Source 'C:\Users\u\Desktop\Prosjekter' -UserProfile 'C:\Users\u' -Stamp $script:Stamp |
            Should -Be 'C:\Users\u\Prosjekter-backup-20261123-0033'
        Get-BackupPath -Source 'c:\work\Projects\' -UserProfile 'C:\Users\u\' -Stamp $script:Stamp |
            Should -Be 'C:\Users\u\Projects-backup-20261123-0033'
    }

    It 'stays beside the folder on another drive, so moving it is a rename' {
        Get-BackupPath -Source 'D:\a\_temp\Projects' -UserProfile 'C:\Users\runneradmin' -Stamp $script:Stamp |
            Should -Be 'D:\a\_temp\Projects-backup-20261123-0033'
        Get-BackupPath -Source 'E:\Projects' -UserProfile 'C:\Users\u' -Stamp $script:Stamp |
            Should -Be 'E:\Projects-backup-20261123-0033'
        Get-BackupPath -Source '\\nas\share\Projects' -UserProfile 'C:\Users\u' -Stamp $script:Stamp |
            Should -Be '\\nas\share\Projects-backup-20261123-0033'
    }
}

Describe 'Projects already on the Dev Drive' {
    BeforeAll {
        $definition = $script:Functions | Where-Object { $_.Name -eq 'Get-ForeignEntry' }
        . ([scriptblock]::Create($definition.Extent.Text))
    }

    It 'looks before robocopy /MIR can delete anything there' {
        $move = $script:Functions | Where-Object { $_.Name -eq 'Move-ProjectFolder' }
        $commands = @($move.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))
        $guard = $commands | Where-Object { $_.GetCommandName() -eq 'Get-ForeignEntry' } | Select-Object -First 1
        $mirror = $commands | Where-Object { $_.GetCommandName() -match '^robocopy(\.exe)?$' -and $_.Extent.Text -match '/MIR' } | Select-Object -First 1
        $guard | Should -Not -BeNullOrEmpty
        $mirror | Should -Not -BeNullOrEmpty
        $guard.Extent.StartOffset | Should -BeLessThan $mirror.Extent.StartOffset
    }

    It 'finds nothing when the folder is missing, empty or holds only what the original has' {
        $src = Join-Path $TestDrive 'original'
        $dst = Join-Path $TestDrive 'devdrive'
        $null = New-Item -ItemType Directory -Path (Join-Path $src 'demo') -Force
        $null = New-Item -ItemType File -Path (Join-Path $src 'notes.txt') -Force
        @(Get-ForeignEntry -Source $src -Destination $dst) | Should -BeNullOrEmpty
        $null = New-Item -ItemType Directory -Path $dst -Force
        @(Get-ForeignEntry -Source $src -Destination $dst) | Should -BeNullOrEmpty
        # A run whose rename failed left this copy behind; robocopy leaves node_modules alone.
        $null = New-Item -ItemType Directory -Path (Join-Path $dst 'demo'), (Join-Path $dst 'node_modules') -Force
        $null = New-Item -ItemType File -Path (Join-Path $dst 'notes.txt') -Force
        @(Get-ForeignEntry -Source $src -Destination $dst) | Should -BeNullOrEmpty
    }

    It 'names what only the Dev Drive folder holds, hidden entries included' {
        $src = Join-Path $TestDrive 'original2'
        $dst = Join-Path $TestDrive 'devdrive2'
        $null = New-Item -ItemType Directory -Path (Join-Path $src 'demo'), (Join-Path $dst 'demo'), (Join-Path $dst 'new-project') -Force
        $hidden = New-Item -ItemType File -Path (Join-Path $dst '.env.local') -Force
        if ([IO.Path]::DirectorySeparatorChar -eq '\') { $hidden.Attributes = $hidden.Attributes -bor [IO.FileAttributes]::Hidden }
        $found = @(Get-ForeignEntry -Source $src -Destination $dst)
        $found.Count | Should -Be 2
        $found | Should -Contain 'new-project'
        $found | Should -Contain '.env.local'
    }
}

Describe 'Projects already on the Dev Drive, nested' {
    BeforeAll {
        $definition = $script:Functions | Where-Object { $_.Name -eq 'Get-ForeignEntry' }
        . ([scriptblock]::Create($definition.Extent.Text))
    }

    It 'finds work that exists only inside a project both folders have' {
        $src = Join-Path $TestDrive 'orig3'
        $dst = Join-Path $TestDrive 'dev3'
        $null = New-Item -ItemType File -Path (Join-Path (Join-Path (Join-Path $src 'app') 'src') 'main.c') -Force
        $null = New-Item -ItemType File -Path (Join-Path (Join-Path (Join-Path $dst 'app') 'src') 'main.c') -Force
        $null = New-Item -ItemType File -Path (Join-Path (Join-Path (Join-Path $dst 'app') 'src') 'new.c') -Force
        $null = New-Item -ItemType File -Path (Join-Path (Join-Path (Join-Path (Join-Path $dst 'app') 'node_modules') 'x') 'i.js') -Force
        $found = @(Get-ForeignEntry -Source $src -Destination $dst)
        $found.Count | Should -Be 1
        $found[0] | Should -Be (Join-Path (Join-Path 'app' 'src') 'new.c')
    }
}

Describe 'Projects already on the Dev Drive, edited there' {
    BeforeAll {
        $definition = $script:Functions | Where-Object { $_.Name -eq 'Get-ForeignEntry' }
        . ([scriptblock]::Create($definition.Extent.Text))
        $script:Pair = {
            param($Name, $SourceText, $DestinationText, $DestinationOffsetHours)
            $src = Join-Path $TestDrive "$Name-src"
            $dst = Join-Path $TestDrive "$Name-dst"
            $null = New-Item -ItemType Directory -Path $src, $dst -Force
            $a = Join-Path $src 'a.txt'
            $b = Join-Path $dst 'a.txt'
            [IO.File]::WriteAllText($a, $SourceText)
            [IO.File]::WriteAllText($b, $DestinationText)
            $base = [datetime]'2026-01-01T12:00:00Z'
            (Get-Item -LiteralPath $a).LastWriteTimeUtc = $base
            (Get-Item -LiteralPath $b).LastWriteTimeUtc = $base.AddHours($DestinationOffsetHours)
            @{ Source = $src; Destination = $dst }
        }
    }

    It 'refuses a file that was edited on the Dev Drive after the original' {
        $p = & $script:Pair 'newer' 'old' 'edited on the Dev Drive' 1
        $found = @(Get-ForeignEntry -Source $p.Source -Destination $p.Destination)
        $found.Count | Should -Be 1
        $found[0] | Should -Match 'a\.txt .*newer'
    }

    It 'lets a newer file through when its content is the same' {
        $p = & $script:Pair 'same' 'same text' 'same text' 1
        @(Get-ForeignEntry -Source $p.Source -Destination $p.Destination) | Should -BeNullOrEmpty
    }

    It 'lets an older file through, because robocopy replaces it with the newer original' {
        $p = & $script:Pair 'older' 'new' 'old content' -1
        @(Get-ForeignEntry -Source $p.Source -Destination $p.Destination) | Should -BeNullOrEmpty
    }

    It 'allows two seconds of timestamp granularity' {
        $p = & $script:Pair 'slack' 'a' 'b' 0
        (Get-Item -LiteralPath (Join-Path $p.Destination 'a.txt')).LastWriteTimeUtc = ([datetime]'2026-01-01T12:00:01Z')
        @(Get-ForeignEntry -Source $p.Source -Destination $p.Destination) | Should -BeNullOrEmpty
    }

    It 'refuses when a folder cannot be read, instead of treating it as empty' {
        $src = Join-Path $TestDrive 'unreadable-src'
        $dst = Join-Path $TestDrive 'unreadable-dst'
        $null = New-Item -ItemType Directory -Path (Join-Path $src 'locked'), (Join-Path $dst 'locked') -Force
        Mock Get-ChildItem { throw 'Access is denied' } -ParameterFilter { $LiteralPath -like '*unreadable-dst*locked' }
        $found = @(Get-ForeignEntry -Source $src -Destination $dst)
        $found.Count | Should -Be 1
        $found[0] | Should -Match 'locked.*cannot be read'
    }

    It 'still lets a run continue after git refreshed the index in the copy' {
        $src = Join-Path $TestDrive 'git-src'
        $dst = Join-Path $TestDrive 'git-dst'
        foreach ($root in $src, $dst) { $null = New-Item -ItemType Directory -Path (Join-Path (Join-Path $root 'repo') '.git') -Force }
        $base = [datetime]'2026-01-01T12:00:00Z'
        foreach ($root in $src, $dst) {
            [IO.File]::WriteAllText((Join-Path (Join-Path $root 'repo') 'a.txt'), 'x')
            [IO.File]::WriteAllText((Join-Path (Join-Path (Join-Path $root 'repo') '.git') 'index'), $(if ($root -eq $src) { 'index as committed' } else { 'index refreshed by git status' }))
            Get-ChildItem -LiteralPath $root -Recurse -File -Force | ForEach-Object { $_.LastWriteTimeUtc = $base }
        }
        (Get-Item -LiteralPath (Join-Path (Join-Path (Join-Path $dst 'repo') '.git') 'index')).LastWriteTimeUtc = $base.AddHours(1)
        @(Get-ForeignEntry -Source $src -Destination $dst) | Should -BeNullOrEmpty
    }

    It 'does the same with a real git status in the copy' {
        if (-not (Get-Command git -ErrorAction SilentlyContinue)) { Set-ItResult -Skipped -Because 'git is not installed'; return }
        $src = Join-Path $TestDrive 'realgit-src'
        $null = New-Item -ItemType Directory -Path $src -Force
        git -C $src init -q 2>$null
        [IO.File]::WriteAllText((Join-Path $src 'a.txt'), 'x')
        git -C $src add a.txt 2>$null
        git -C $src -c user.name=t -c user.email=t@example.invalid commit -q -m init 2>$null
        $dst = Join-Path $TestDrive 'realgit-dst'
        Copy-Item -LiteralPath $src -Destination $dst -Recurse -Force
        $srcFiles = Get-ChildItem -LiteralPath $src -Recurse -File -Force
        foreach ($f in $srcFiles) {
            $copy = Join-Path $dst $f.FullName.Substring($src.Length).TrimStart('\', '/')
            $target = Get-Item -LiteralPath $copy -Force
            $target.IsReadOnly = $false   # git writes its objects read-only
            $target.LastWriteTimeUtc = $f.LastWriteTimeUtc
        }
        git -c safe.directory='*' -C $dst status --porcelain 2>$null | Out-Null
        @(Get-ForeignEntry -Source $src -Destination $dst) | Should -BeNullOrEmpty
    }
}

Describe 'A VHDX left unformatted by a stopped run' {
    It 'explains an empty or unformatted disk and leaves a prepared one alone' -ForEach @(
        @{ Parts = 0; Fs = ''; Expected = 'no partition' }
        @{ Parts = 1; Fs = ''; Expected = 'without a file system' }
        @{ Parts = 1; Fs = 'RAW'; Expected = 'without a file system' }
        @{ Parts = 1; Fs = 'ReFS'; Expected = $null }
    ) {
        $problem = Get-VhdProblem -PartitionCount $Parts -FileSystem $Fs
        if ($Expected) { $problem | Should -Match $Expected } else { $problem | Should -BeNullOrEmpty }
    }

    It 'names the problem instead of only asking for a drive letter, and never formats' {
        $setup = $script:Functions | Where-Object { $_.Name -eq 'Invoke-DevDriveSetup' }
        $setup.Body.Extent.Text | Should -Match 'Get-VhdProblem'
        $setup.Body.Extent.Text | Should -Match 'Nothing was formatted'
    }
}

Describe 'Projects already on the Dev Drive, original changed shape' {
    BeforeAll {
        $definition = $script:Functions | Where-Object { $_.Name -eq 'Get-ForeignEntry' }
        . ([scriptblock]::Create($definition.Extent.Text))
    }

    It 'refuses a file where the original is now a folder' {
        $src = Join-Path $TestDrive 'shape-src'
        $dst = Join-Path $TestDrive 'shape-dst'
        $null = New-Item -ItemType Directory -Path (Join-Path $src 'a.txt'), $dst -Force
        [IO.File]::WriteAllText((Join-Path $dst 'a.txt'), 'work')
        $found = @(Get-ForeignEntry -Source $src -Destination $dst)
        $found.Count | Should -Be 1
        $found[0] | Should -Match 'a\.txt .*folder'
    }

    It 'refuses a file whose original cannot be read' {
        $src = Join-Path $TestDrive 'unread-src'
        $dst = Join-Path $TestDrive 'unread-dst'
        $null = New-Item -ItemType Directory -Path $src, $dst -Force
        [IO.File]::WriteAllText((Join-Path $src 'a.txt'), 'x')
        [IO.File]::WriteAllText((Join-Path $dst 'a.txt'), 'x')
        Mock Get-Item { $null } -ParameterFilter { $LiteralPath -like '*unread-src*a.txt' }
        $found = @(Get-ForeignEntry -Source $src -Destination $dst)
        $found.Count | Should -Be 1
        $found[0] | Should -Match 'a\.txt .*cannot be read'
    }
}

Describe 'The last copy before the old folder is given up' {
    BeforeAll {
        $definition = $script:Functions | Where-Object { $_.Name -eq 'Copy-LateChange' }
        . ([scriptblock]::Create($definition.Extent.Text))
        $script:Notes = New-Object System.Collections.Generic.List[string]
        function Write-Note { param([string]$Text) $script:Notes.Add($Text) }
    }

    It 'says where the newest files may be when robocopy fails, and does not throw' {
        function robocopy.exe { $global:LASTEXITCODE = 8 }
        $script:Notes.Clear()
        { Copy-LateChange -From 'D:\backup' -To 'X:\Prosjekter' } | Should -Not -Throw
        $script:Notes.Count | Should -Be 1
        $script:Notes[0] | Should -Match 'D:\\backup'
        $script:Notes[0] | Should -Match 'compare'
    }

    It 'stays quiet when robocopy succeeds or only copies files' {
        function robocopy.exe { $global:LASTEXITCODE = 1 }
        $script:Notes.Clear()
        Copy-LateChange -From 'D:\backup' -To 'X:\Prosjekter'
        $script:Notes.Count | Should -Be 0
    }

    It 'is what Move-ProjectFolder calls after the switch' {
        $move = $script:Functions | Where-Object { $_.Name -eq 'Move-ProjectFolder' }
        $move.Body.Extent.Text | Should -Match 'Copy-LateChange -From \$backup -To \$Destination'
    }
}

Describe 'Dev Drive check without English fsutil output' {
    It 'rejects only a volume that is known not to be a Dev Drive, or an unreadable one that is not ReFS' -ForEach @(
        @{ Known = $true; Fs = 'NTFS'; Expected = $false }
        @{ Known = $false; Fs = 'ReFS'; Expected = $true }
        @{ Known = $null; Fs = 'ReFS'; Expected = $false }
        @{ Known = $null; Fs = 'NTFS'; Expected = $true }
    ) {
        Test-NotDevDrive -IsDevDrive $Known -FileSystem $Fs | Should -Be $Expected
    }

    It 'does not overwrite the allowed filter list when it could not be read' {
        foreach ($name in 'Set-DevDriveFilter', 'Merge-FilterList', 'Invoke-DevDriveQuery') {
            . ([scriptblock]::Create(($script:Functions | Where-Object { $_.Name -eq $name }).Extent.Text))
        }
        function Write-Note { param([string]$Text) $null = $Text }
        function Write-Detail { param([string]$Text) $null = $Text }
        Mock Invoke-DevDriveQuery { [pscustomobject]@{ Enabled = $null; AllowedFilters = $null } }
        Mock Merge-FilterList { throw 'the unread list must not be merged and written back' }
        { Set-DevDriveFilter -Wanted @('WdFilter') } | Should -Not -Throw
        Should -Invoke Merge-FilterList -Times 0
    }
}

Describe 'Diskpart script encoding' {
    It 'refuses a VHDX path diskpart would read wrongly' {
        . ([scriptblock]::Create(($script:Functions | Where-Object { $_.Name -eq 'New-DevDriveVhd' }).Extent.Text))
        { New-DevDriveVhd -Path ('D:\Pr' + [char]0xF8 + 'sjekter\DevDrive.vhdx') -SizeGB 50 -WhatIf } | Should -Throw '*non-ASCII*'
    }
}

Describe 'A failed junction after the rename' {
    It 'puts the original folder back' {
        $move = $script:Functions | Where-Object { $_.Name -eq 'Move-ProjectFolder' }
        $junction = @($move.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and
                    $n.GetCommandName() -eq 'New-Item' -and $n.Extent.Text -match 'Junction' }, $true))
        $junction.Count | Should -Be 1
        $try = $junction[0].Parent
        while ($try -and $try -isnot [System.Management.Automation.Language.TryStatementAst]) { $try = $try.Parent }
        $try | Should -Not -BeNullOrEmpty
        $try.CatchClauses[0].Body.Extent.Text | Should -Match '\[IO\.Directory\]::Move\(\$backup'
    }
}

Describe 'Folder of an existing VHDX' {
    BeforeAll {
        $definition = $script:Functions | Where-Object { $_.Name -eq 'Test-OwnVhdFolder' }
        . ([scriptblock]::Create($definition.Extent.Text))
    }

    It 'takes a folder that holds nothing but virtual disks' {
        $folder = Join-Path $TestDrive 'DevDrive'
        $null = New-Item -ItemType Directory -Path $folder
        Test-OwnVhdFolder -Path $folder | Should -BeTrue
        $null = New-Item -ItemType File -Path (Join-Path $folder 'DevDrive.vhdx'), (Join-Path $folder 'Old.VHD')
        Test-OwnVhdFolder -Path $folder | Should -BeTrue
    }

    It 'leaves alone a folder with anything else in it, a drive root and a missing folder' {
        $notes = Join-Path $TestDrive 'Notes'
        $null = New-Item -ItemType Directory -Path $notes
        $null = New-Item -ItemType File -Path (Join-Path $notes 'DevDrive.vhdx'), (Join-Path $notes 'notes.txt')
        Test-OwnVhdFolder -Path $notes | Should -BeFalse
        $nested = Join-Path $TestDrive 'Nested'
        $null = New-Item -ItemType Directory -Path (Join-Path $nested 'VMs') -Force
        $null = New-Item -ItemType File -Path (Join-Path $nested 'DevDrive.vhdx')
        Test-OwnVhdFolder -Path $nested | Should -BeFalse
        Test-OwnVhdFolder -Path ([IO.Path]::GetPathRoot($TestDrive)) | Should -BeFalse
        Test-OwnVhdFolder -Path (Join-Path $TestDrive 'missing') | Should -BeFalse
    }

    It 'leaves alone a folder reached through a link' {
        $target = Join-Path $TestDrive 'Target'
        $null = New-Item -ItemType Directory -Path $target
        $link = Join-Path $TestDrive 'Link'
        # A junction needs no privilege on Windows; elsewhere a symbolic link stands in for it.
        $type = if ([IO.Path]::DirectorySeparatorChar -eq '\') { 'Junction' } else { 'SymbolicLink' }
        $null = New-Item -ItemType $type -Path $link -Target $target
        Test-OwnVhdFolder -Path $link | Should -BeFalse
    }
}
