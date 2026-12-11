<#
  Personal Windows 11 Pro installer to run after a factory reset.
  Run in an ELEVATED PowerShell:
    irm https://github.com/26zl/personal-windows-setup/raw/main/setup.ps1 | iex
  Preview every step without changing anything:
    & ([scriptblock]::Create((irm https://github.com/26zl/personal-windows-setup/raw/main/setup.ps1))) -WhatIf
  Unattended: -Yes answers y to every prompt, -Skip <step,...> answers n for those steps,
  and a session without a console answers n. The hardening pass still asks per change.
  Add software by dropping its winget ID into a list below (winget search <name>).
  Re-running skips installed apps. Failures are listed at the end and make the run end in an
  error (exit code 1 when run as a file). Every run writes a full transcript plus a timestamped
  event log to %LOCALAPPDATA%\windows-setup\logs, kept for 90 days.
  On a brand-new machine: run once, REBOOT (to finish Windows features + WSL2), then
  run again - the second pass completes steps that were waiting on PATH or WSL.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    # Answer y to every opt-in prompt (use -Skip to leave steps out).
    [switch]$Yes,
    # Opt-in steps to answer n to without asking.
    [ValidateSet('Scoop', 'GitHub', 'Neovim', 'NeovimWsl', 'Hardening', 'ClaudeCode', 'DualBoot', 'Hibernation',
        'RtcUtc', 'RtcLocal', 'Upgrade', 'DiskCleanup', 'TweakTools', 'Win11Debloat', 'Winhance', 'PowerShellPerfect', 'DevDrive')]
    [string[]]$Skip = @(),
    # Branch, tag or commit of this repo to fetch install-sysmon.ps1 and harden-extras.ps1 from
    # when no local copy exists; pin it to the ref this setup.ps1 came from.
    [ValidatePattern('^(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$')]
    [string]$RepoRef = 'main'
)

if ($env:NO_COLOR) {
    # https://no-color.org: the same output without colours.
    function Write-Host {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'Forwards to the real Write-Host without colours when NO_COLOR is set.')]
        param(
            [Parameter(Position = 0, ValueFromPipeline, ValueFromRemainingArguments)][object]$Object,
            [switch]$NoNewline, [object]$Separator,
            [System.ConsoleColor]$ForegroundColor, [System.ConsoleColor]$BackgroundColor
        )
        process {
            $null = $PSBoundParameters.Remove('ForegroundColor')
            $null = $PSBoundParameters.Remove('BackgroundColor')
            Microsoft.PowerShell.Utility\Write-Host @PSBoundParameters
        }
    }
}

try   { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13 }
catch { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 }

# admin + winget guards; a -WhatIf preview changes nothing, so it runs without elevation
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $WhatIfPreference -and -not ([Security.Principal.WindowsPrincipal]$identity).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "Run this in an ELEVATED PowerShell (right-click > Run as administrator)." -ForegroundColor Red
    return
}
if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
    Write-Host "winget not found. Install 'App Installer' from the Microsoft Store, then re-run." -ForegroundColor Red
    return
}
# Restored at the end: with iex this is the caller's own session.
$previousErrorAction = $ErrorActionPreference
$ErrorActionPreference = 'Continue'

# Pins. The scripts this repo ships are checked against these when they are downloaded;
# refresh them with Get-FileHash in the same commit as the file (CI checks they match).
$RepoRaw            = "https://github.com/26zl/personal-windows-setup/raw/$RepoRef"
$sysmonScriptSha256 = '612F801B46BDDD694DAC01FE0CF821DE7D06535AF9C1605A20ADB8A333D03CC6'
$hardenScriptSha256 = 'BAB8769CC69F084649131B8F96417BBFE54DFE1B3AAAE38989F37BDB11EFDC61'
$devDriveScriptSha256 = 'C31F20BC8A572F494939BE34EBAA4BF52644BE4DD20D090B6D1263E61F045EA5'
# Installers from the owner's other repos: one commit each, plus the file's SHA-256.
$nvimInstallerCommit = '55ea8ac1ceb2b0a977243a5f190911a6b1015178'
$nvimInstallerSha256 = '3BA806439D39B7819A4C34FD298D0119FD932A32BD38F81C8985FFC7DBA2E2B1'
$pspCommit           = 'd6a955015831e7e9312f72aa93ed0dc9fb843f20'
$pspSetupSha256      = '9CA52E0F55675029D48DB344CC9D4E41BA55B9C7C0350AA5A12C0DE5C3FA89AF'
# PowerShellPerfect's own bundle check (profile, theme.json, terminal-config.json at $pspCommit).
$pspBundleSha256     = '88C27D21F36318093A37BACD7A5C1879E630134E53236DD24F6382812C02306B'
# Neovim for WSL: the release tarball and the SHA-256 GitHub publishes for it.
$nvimTarballVersion  = 'v0.12.6'
$nvimTarballSha256   = '474430d53e6264f6d6dd18db42d6dc9df3a1b56ca9e88a325bbf860e1a811d87'

# Persist a transcript and event summary outside the temporary directory; a preview writes nothing.
$logDir   = Join-Path $env:LOCALAPPDATA 'windows-setup\logs'
$stamp    = '{0:yyyyMMdd-HHmmss}' -f (Get-Date)
$runStart = Get-Date
$log      = $null
$eventLog = $null
if (-not $WhatIfPreference) {
    try { $null = New-Item $logDir -ItemType Directory -Force } catch { $logDir = $env:TEMP }
    # Keep 90 days of run logs.
    Get-ChildItem -LiteralPath $logDir -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^(transcript|events)-\d{8}-\d{6}\.log$' -and $_.LastWriteTime -lt (Get-Date).AddDays(-90) } |
        Remove-Item -Force -ErrorAction SilentlyContinue
    $log      = Join-Path $logDir "transcript-$stamp.log"
    $eventLog = Join-Path $logDir "events-$stamp.log"
    try { Start-Transcript -Path $log -Append | Out-Null } catch { $log = $null }
}
if ($Yes)  { Write-Host "Answering y to every prompt (-Yes)." -ForegroundColor DarkGray }
if ($Skip) { Write-Host "Answering n for: $($Skip -join ', ') (-Skip)" -ForegroundColor DarkGray }

function Write-Event {
    param([string]$Level, [string]$Message)
    if (-not $eventLog) { return }
    try   { "[{0:yyyy-MM-dd HH:mm:ss}] [{1,-4}] {2}" -f (Get-Date), $Level, $Message | Add-Content $eventLog -Encoding UTF8 }
    catch { Write-Verbose -Message "event log not written: $($_.Exception.Message)" }   # never let logging break the run
}
$osCaption = (Get-CimInstance Win32_OperatingSystem).Caption
Write-Event 'INFO' "run started - user=$env:USERNAME host=$env:COMPUTERNAME os=$osCaption"

# A list rather than an array: functions add to it in place, which also works when the script
# runs as a script block, where $script: would point at the caller's session instead.
$Failed = New-Object System.Collections.Generic.List[string]
$WingetOk = 0, -1978335189, -1978335135
# 0x8A15007D: winget 1.30 will not install a user-scope portable package from an elevated session.
$WingetUserScopeRefused = -1978335107

function Confirm-Step {
    # One answer path for every opt-in step: -Skip and a session without a console say n,
    # -Yes says y, -WhatIf only reports the question.
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Question)
    if ($Skip -contains $Name) { Write-Host "    $Name skipped (-Skip)" -ForegroundColor DarkGray; return $false }
    if ($WhatIfPreference) { Write-Host "    What if: would ask '$($Question.Trim())'" -ForegroundColor DarkGray; return $false }
    if ($Yes) { Write-Host "    $($Question.Trim()) y (-Yes)" -ForegroundColor DarkGray; return $true }
    try { return (([string](Read-Host "$Question Type y (anything else skips)")) -match '^(y|yes)$') }
    catch { Write-Host "    no console to ask - answering n" -ForegroundColor DarkGray; return $false }
}

function Test-WhatIf {
    # True under -WhatIf, after printing the change that would have been made.
    param([Parameter(Mandatory)][string]$Action)
    if (-not $WhatIfPreference) { return $false }
    Write-Host "    What if: $Action" -ForegroundColor DarkGray
    $true
}

function New-StagingDirectory {
    # Admin-only folder under %SystemRoot%\Temp, so a non-elevated process cannot swap a
    # verified file before it runs.
    [CmdletBinding(SupportsShouldProcess)]
    param()
    $path = Join-Path $env:SystemRoot ('Temp\windows-setup-' + [guid]::NewGuid().ToString('N'))
    if (-not $PSCmdlet.ShouldProcess($path, 'create admin-only staging folder')) { return $null }
    $admins = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $system = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($admins)
    foreach ($sid in $admins, $system) {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
    }
    if ($PSVersionTable.PSEdition -eq 'Core') { $null = [System.IO.FileSystemAclExtensions]::CreateDirectory($acl, $path) }
    else { $null = [System.IO.Directory]::CreateDirectory($path, $acl) }
    $path
}

function Remove-StagedFile {
    # Deletes the staging folder a verified download sits in, and nothing else.
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$Path)
    if (-not $Path) { return }
    $dir = Split-Path -Parent $Path
    $isStaging = ((Split-Path -Parent $dir) -eq (Join-Path $env:SystemRoot 'Temp')) -and
                 ((Split-Path -Leaf $dir) -match '^windows-setup-[0-9a-f]{32}$')
    if ($isStaging -and $PSCmdlet.ShouldProcess($dir, 'remove staging folder')) {
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Save-VerifiedDownload {
    # Returns the downloaded file's path only when its SHA-256 matches the pin.
    param([Parameter(Mandatory)][string]$Uri, [Parameter(Mandatory)][string]$Sha256, [Parameter(Mandatory)][string]$FileName)
    $path = Join-Path (New-StagingDirectory) $FileName
    try {
        Invoke-WebRequest $Uri -OutFile $path -UseBasicParsing -TimeoutSec 300
        $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        if ($actual -ne $Sha256) { throw "SHA-256 mismatch for $Uri (pinned $Sha256, got $actual)" }
    } catch {
        Remove-StagedFile $path
        throw
    }
    $path
}

function Resolve-OwnScript {
    # The copy next to this script wins (a clone); otherwise the file at $RepoRef, checked against its pin.
    param([Parameter(Mandatory)][string]$RelativePath, [Parameter(Mandatory)][string]$Sha256)
    if ($PSScriptRoot) {
        $local = Join-Path $PSScriptRoot $RelativePath
        if (Test-Path -LiteralPath $local) { return $local }
    }
    Save-VerifiedDownload -Uri "$RepoRaw/$RelativePath" -Sha256 $Sha256 -FileName (Split-Path -Leaf $RelativePath)
}

function Install-App {
    # --no-upgrade keeps re-runs additive; upgrades happen only in the opt-in step at the end.
    param([string]$Id, [string]$Source = 'winget')
    Write-Host "==> $Id" -ForegroundColor Cyan
    if (Test-WhatIf "winget install --id $Id --source $Source") { return }
    winget install --id $Id --exact --source $Source --silent --no-upgrade --accept-source-agreements --accept-package-agreements
    if ($LASTEXITCODE -eq $WingetUserScopeRefused) {
        # Portable packages default to the user profile, which winget 1.30 refuses from an
        # elevated session - and this script always runs elevated. Machine scope puts them
        # under Program Files instead, writable only by administrators, which is also the
        # better place for tools an elevated shell runs.
        Write-Host "    winget refuses a user-scope portable package from an elevated session - installing it machine-wide" -ForegroundColor DarkGray
        Write-Event 'INFO' "$Id refused in user scope from an elevated session (0x8A15007D), retrying with --scope machine"
        winget install --id $Id --exact --source $Source --scope machine --silent --no-upgrade --accept-source-agreements --accept-package-agreements
    }
    if ($LASTEXITCODE -eq 0) { Write-Event 'OK' "$Id installed" ; return }
    if ($WingetOk -contains $LASTEXITCODE) { Write-Event 'SKIP' "$Id already installed (exit $LASTEXITCODE)"; return }
    Write-Host "    FAILED: $Id (exit $LASTEXITCODE)" -ForegroundColor Yellow
    Write-Event 'FAIL' "$Id (exit $LASTEXITCODE)"
    $Failed.Add($Id)
}

function Invoke-Msys2Update {
    # pacman -Syuu until pacman has nothing left to do. A core update (msys2-runtime, pacman,
    # bash) ends by closing every process of that MSYS2 install - its own shell and any open
    # MSYS2 window included - so it can take three rounds. Judged on the output, not the exit code.
    param([Parameter(Mandatory)][string]$Bash)
    $out = ''
    for ($round = 1; $round -le 3; $round++) {
        $out = (& $Bash -lc 'pacman -Syuu --noconfirm 2>&1' 2>&1 | Out-String)
        if ($out -match '(?s)Starting full system upgrade.*there is nothing to do') { return $true }
    }
    Write-Host "    pacman did not finish the update. Its last lines:" -ForegroundColor Yellow
    $out -split "`n" | Where-Object { $_.Trim() } | Select-Object -Last 5 |
        ForEach-Object { Write-Host "      $($_.Trim())" -ForegroundColor Yellow }
    return $false
}

function Invoke-Child {
    param([string]$Command)
    powershell -NoProfile -ExecutionPolicy Bypass -Command "[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; $Command"
}

function Invoke-Tool {
    # Runs a tweak tool in its own window. -Command fetches an unpinned script; -PinnedScript is
    # @{ Uri; Sha256; Arguments } for a script checked against its pin before it runs.
    param([string]$Step, [string]$Name, [string]$Command, [hashtable]$PinnedScript)
    Write-Host ""
    Write-Host "  Tool: $Name" -ForegroundColor White
    if (-not (Confirm-Step $Step "  Run it?")) {
        Write-Host "    skipped $Name" -ForegroundColor DarkGray; Write-Event 'SKIP' "$Name skipped"; return
    }
    $staged = $null
    try {
        if ($PinnedScript) {
            $staged = Save-VerifiedDownload -Uri $PinnedScript.Uri -Sha256 $PinnedScript.Sha256 -FileName 'setup.ps1'
            $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $staged)) + $PinnedScript.Arguments
        } else {
            $full = "[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; $Command"
            $enc  = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($full))
            $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $enc)
        }
        Write-Host "    launching in a new window - this window's output is preserved..." -ForegroundColor DarkGray
        $proc = Start-Process powershell -PassThru -Wait -ArgumentList $arguments
        if ($proc.ExitCode -ne 0) { Write-Host "    $Name reported exit $($proc.ExitCode)" -ForegroundColor Yellow; Write-Event 'FAIL' "$Name (exit $($proc.ExitCode))"; $Failed.Add("$Name (external)") }
        else { Write-Event 'OK' "$Name completed" }
    } catch {
        Write-Host "    $Name not run: $($_.Exception.Message)" -ForegroundColor Yellow
        Write-Event 'FAIL' "$Name - $($_.Exception.Message)"
        $Failed.Add($Name)
    } finally {
        Remove-StagedFile $staged
    }
}


function New-SetupRestorePoint {
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$Description)
    # Best effort. Lifts the 24h creation throttle so both restore points get created, then restores it.
    $srKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore'
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "create System Restore point '$Description'")) { return }
    try {
        Enable-ComputerRestore -Drive "$env:SystemDrive\" -ErrorAction Stop
    } catch {
        Write-Host "    could not enable System Protection: $($_.Exception.Message)" -ForegroundColor Yellow
        Write-Event 'WARN' "restore point '$Description' - Enable-ComputerRestore failed: $($_.Exception.Message)"
        return
    }
    $hadFreq  = $false
    $prevFreq = $null
    try {
        $existing = Get-ItemProperty $srKey -Name SystemRestorePointCreationFrequency -ErrorAction SilentlyContinue
        if ($null -ne $existing) { $hadFreq = $true; $prevFreq = $existing.SystemRestorePointCreationFrequency }
        Set-ItemProperty $srKey -Name SystemRestorePointCreationFrequency -Value 0 -Type DWord -ErrorAction SilentlyContinue
        Checkpoint-Computer -Description $Description -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop
        Write-Host "    restore point created: $Description" -ForegroundColor DarkGray
        Write-Event 'OK' "restore point created: $Description"
    } catch {
        Write-Host "    restore point failed: $($_.Exception.Message)" -ForegroundColor Yellow
        Write-Event 'WARN' "restore point '$Description' failed: $($_.Exception.Message)"
    } finally {
        if ($hadFreq) { Set-ItemProperty $srKey -Name SystemRestorePointCreationFrequency -Value $prevFreq -Type DWord -ErrorAction SilentlyContinue }
        else          { Remove-ItemProperty $srKey -Name SystemRestorePointCreationFrequency -ErrorAction SilentlyContinue }
    }
}

try {

# Restore point before any changes.
Write-Host "`n=== System Restore point (before) ===" -ForegroundColor Magenta
New-SetupRestorePoint "Before windows-setup ($stamp)"

# winget apps
$winget = @(
    # core dev
    'Microsoft.PowerShell'            # PowerShell 7
    'Microsoft.WindowsTerminal'
    'Git.Git'
    'GitHub.cli'
    'GitHub.GitHubDesktop'
    'Microsoft.VisualStudioCode'
    'Neovim.Neovim'                   # Neovim (my config is cloned in below)
    '7zip.7zip'
    'Microsoft.VCRedist.2015+.x64'    # C++ runtimes many apps need
    'Casey.Just'                      # command runner (justfiles)
    'jqlang.jq'                       # JSON processor
    'BurntSushi.ripgrep.MSVC'         # ripgrep - Telescope live-grep (nvim)
    'sharkdp.fd'                      # fd - Telescope file finding (nvim)
    'Google.PlatformTools'           # Android adb + fastboot

    # languages
    'Python.Python.3.14'              # official python.org build (PSF) - not the choco wrapper
    'OpenJS.NodeJS.LTS'               # npm + corepack (yarn/pnpm)
    'GoLang.Go'
    'Rustlang.Rustup'
    'EclipseAdoptium.Temurin.21.JDK'  # Java 21 LTS
    'Microsoft.DotNet.SDK.10'         # .NET 10 LTS
    'RubyInstallerTeam.Ruby.3.4'      # Ruby 3.4

    # native build toolchains (C/C++, Rust MSVC, native node/python modules)
    'Microsoft.VisualStudio.BuildTools'       # rolling latest (2022/2026/...); VCTools workload added below
    'LLVM.LLVM'
    # MSYS2.MSYS2 is installed after this loop (winget can't correlate C:\msys64 - see below)

    # package managers
    'pnpm.pnpm'
    # Bun is handled after this loop (winget 1.30 cannot install it - see below)
    'Chocolatey.Chocolatey'
    'astral-sh.uv'                    # fast Python package/project manager
    'Devolutions.UniGetUI'           # GUI for winget/scoop/choco/pip/npm (formerly WingetUI)

    # containers / database / api
    'Docker.DockerDesktop'
    'DBeaver.DBeaver.Community'
    'Bruno.Bruno'

    # ai / local llm
    'Ollama.Ollama'                   # local LLM runtime (listens on localhost:11434)
    # Nvidia.CUDA is not in this list - it is several GB and useless without an NVIDIA
    # GPU, so it is installed further down only when one is actually present.

    # sysadmin / networking
    'Microsoft.PowerToys'
    # Sysinternals Suite is a Store app - see the Store apps section
    'WinSCP.WinSCP'
    'PuTTY.PuTTY'
    'Mobatek.MobaXterm'
    'Tailscale.Tailscale'
    'WireGuard.WireGuard'
    'MullvadVPN.MullvadVPN'           # Mullvad VPN

    # tools
    'KeePassXCTeam.KeePassXC'

    # privacy / debloat
    'OO-Software.ShutUp10'            # run it afterwards to apply tweaks

    # browser
    'Google.Chrome'
    # Tor Browser is installed below.

    # cleanup / maintenance
    'Malwarebytes.Malwarebytes'       # anti-malware; free on-demand scanner after the trial
    'Malwarebytes.AdwCleaner'
    'BleachBit.BleachBit'
    'lostindark.DriverStoreExplorer'

    # usb imaging / apps
    'Rufus.Rufus'
    'Balena.Etcher'
    'Valve.Steam'

)
Write-Host "`n=== winget apps ($($winget.Count)) ===" -ForegroundColor Magenta
foreach ($pkg in $winget) { Install-App $pkg }

# Bun: winget 1.30 cannot install Oven-sh.Bun (microsoft/winget-cli#6694, "Hash not found for
# hardlink target"), and a failed attempt leaves an empty uninstall key behind that makes every
# later attempt fail as well. So winget is not asked: an install from Bun's own installer in
# ~\.bun is left alone (the upgrade step at the end runs 'bun upgrade'), and without one the run
# says how to get it. Move 'Oven-sh.Bun' back into the list above once that issue is fixed.
$bunExe = Join-Path $env:USERPROFILE '.bun\bin\bun.exe'
$bunOnPath = Get-Command bun -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
Write-Host "==> Bun" -ForegroundColor Cyan
if (Test-Path -LiteralPath $bunExe) {
    Write-Host "    already installed in ~\.bun (skipped; the upgrade step runs 'bun upgrade')" -ForegroundColor DarkGray
    Write-Event 'SKIP' "Bun already installed ($bunExe)"
} elseif ($bunOnPath) {
    Write-Host "    already on PATH at $($bunOnPath.Source) (skipped)" -ForegroundColor DarkGray
    Write-Event 'SKIP' "Bun already on PATH ($($bunOnPath.Source))"
} elseif (-not (Test-WhatIf 'report that Bun needs its own installer (winget cannot install it)')) {
    Write-Host "    not installed, and winget cannot install it yet (microsoft/winget-cli#6694)." -ForegroundColor Yellow
    Write-Host "    From a terminal without admin rights, run Bun's own installer:" -ForegroundColor Yellow
    Write-Host '      powershell -c "irm bun.sh/install.ps1 | iex"' -ForegroundColor Yellow
    Write-Event 'FAIL' 'Bun not installed (winget cannot install Oven-sh.Bun: microsoft/winget-cli#6694)'
    $Failed.Add('Bun (needs its own installer - see the note above)')
}

# CUDA is several GB and useless without an NVIDIA GPU, so it is gated on the hardware.
Write-Host "`n=== CUDA toolkit (NVIDIA GPU only) ===" -ForegroundColor Magenta
$nvidiaGpu = @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match '(?i)nvidia' -or $_.AdapterCompatibility -match '(?i)nvidia' })
if ($nvidiaGpu.Count -gt 0) {
    Write-Host "    found $($nvidiaGpu[0].Name)" -ForegroundColor DarkGray
    Install-App 'Nvidia.CUDA'
} else {
    Write-Host "    no NVIDIA GPU detected - skipping the CUDA toolkit (several GB, no use without one)" -ForegroundColor DarkGray
    Write-Event 'SKIP' 'Nvidia.CUDA skipped - no NVIDIA GPU present'
}

# The MSYS2 installer exits 1 when <SystemDrive>\msys64 exists and winget cannot correlate the
# install, so a plain Install-App would "fail" (0x8A150006) on every re-run.
$msys2Root = Join-Path "$env:SystemDrive\" 'msys64'
$msys2Bash = Join-Path $msys2Root 'usr\bin\bash.exe'
$msys2Pre  = Test-Path $msys2Bash
# The C compiler MSYS2 recommends (UCRT64) and GNU make, installed with pacman below.
$msys2Packages = 'make mingw-w64-ucrt-x86_64-gcc'
if ($msys2Pre) { Write-Host "==> MSYS2.MSYS2" -ForegroundColor Cyan } else { Install-App 'MSYS2.MSYS2' }
# An interrupted install leaves bash.exe behind, so probe pacman. Judge its output, not
# $LASTEXITCODE: a blocked bash.exe raises a non-terminating error and sets no exit code.
$msys2Ok = $false
$msys2Probe = ''
if (Test-Path $msys2Bash) {
    try { $msys2Probe = (& $msys2Bash -lc 'pacman --version' 2>&1 | Out-String) } catch { $msys2Probe = '' }
    $msys2Ok = ($msys2Probe -match '(?i)pacman v\d|libalpm')
}
if ($msys2Ok) {
    if ($msys2Pre) {
        Write-Host "    already installed (skipped; $msys2Root present and pacman answers)" -ForegroundColor DarkGray
        Write-Event 'SKIP' "MSYS2.MSYS2 already installed ($msys2Root)"
    }
    # The version winget sees stays at the installer's date, so 'winget upgrade' would list MSYS2
    # forever, yet its manifest denies the upgrade. The pin hides it there; pacman keeps MSYS2
    # current in the upgrade step at the end. Adding a pin that exists changes nothing.
    if (-not (Test-WhatIf 'winget pin add --id MSYS2.MSYS2')) {
        winget pin add --id MSYS2.MSYS2 --exact --accept-source-agreements | Out-Null
        Write-Event 'INFO' "MSYS2.MSYS2 pinned in winget (exit $LASTEXITCODE)"
    }

    # gcc and make. pacman installs only against a current package database (a partial upgrade
    # can break MSYS2), so when either is missing, MSYS2 is brought up to date first. Once both
    # are there, re-runs leave them alone; upgrading them is the update step's job.
    Write-Host "==> MSYS2 packages: $msys2Packages" -ForegroundColor Cyan
    $msys2Missing = (& $msys2Bash -lc "pacman -T $msys2Packages" 2>&1 | Out-String).Trim()
    if (-not $msys2Missing) {
        Write-Host "    already installed (skipped)" -ForegroundColor DarkGray
        Write-Event 'SKIP' "MSYS2 packages already installed ($msys2Packages)"
    } elseif (-not (Test-WhatIf "pacman -Syuu, then pacman -S --needed $msys2Packages")) {
        if (Invoke-Msys2Update -Bash $msys2Bash) {
            $null = & $msys2Bash -lc "pacman -S --needed --noconfirm $msys2Packages 2>&1" 2>&1
            $msys2Missing = (& $msys2Bash -lc "pacman -T $msys2Packages" 2>&1 | Out-String).Trim()
        }
        if ($msys2Missing) {
            Write-Host "    FAILED: still missing: $($msys2Missing -replace '\s+', ' ')" -ForegroundColor Yellow
            Write-Event 'FAIL' "MSYS2 packages missing after pacman ($($msys2Missing -replace '\s+', ' '))"
            $Failed.Add("MSYS2 packages ($msys2Packages)")
        } else {
            Write-Event 'OK' "MSYS2 packages installed ($msys2Packages)"
        }
    }
    # make forks a shell for every recipe. Under system-wide mandatory ASLR that fails for an
    # MSYS2 program without its own exception, and exceptions made for the programs present at
    # the time do not cover a make.exe installed later. The failure is random - the DLLs land
    # at a new address in every process, and now and then the child's happens to match - so
    # five recipes run, each forking twice, and all five must print before make counts as working.
    if (-not $msys2Missing -and -not $WhatIfPreference) {
        $makeProbe = (& $msys2Bash -lc "printf '.PHONY: all p1 p2 p3 p4 p5\nall: p1 p2 p3 p4 p5\np1 p2 p3 p4 p5:\n\t@echo make-fork-ok | cat\n' | make -f -" 2>&1 | Out-String)
        if (([regex]::Matches($makeProbe, 'make-fork-ok')).Count -lt 5) {
            $makeExe = Join-Path $msys2Root 'usr\bin\make.exe'
            if ($makeProbe -match 'child_info_fork|dofork|fork: retry|0xC0000142|Loaded to different address') {
                Write-Host "    make cannot fork. Mandatory ASLR relocates the MSYS2 DLLs, which need the same address" -ForegroundColor Yellow
                Write-Host "    in parent and child; give make.exe the exception the other MSYS2 programs have:" -ForegroundColor Yellow
                Write-Host "      Set-ProcessMitigation -Name '$makeExe' -Disable ForceRelocateImages" -ForegroundColor Yellow
                Write-Event 'FAIL' "make cannot fork at $makeExe (mandatory ASLR?)"
            } else {
                Write-Host "    make did not run a recipe. Its last lines:" -ForegroundColor Yellow
                $makeProbe -split "`n" | Where-Object { $_.Trim() } | Select-Object -Last 3 |
                    ForEach-Object { Write-Host "      $($_.Trim())" -ForegroundColor Yellow }
                Write-Event 'FAIL' "make did not run a recipe at $makeExe"
            }
            $Failed.Add('MSYS2 make (cannot run a recipe - see the note above)')
        }
    }
} elseif (-not $WhatIfPreference) {
    # For the two known causes below, a reinstall fails the same way, so name the actual fix.
    Write-Host "    MSYS2 does not run from $msys2Root." -ForegroundColor Yellow
    if ($msys2Probe -match '(?i)access is denied|blocked') {
        Write-Host "    bash.exe is blocked from starting. Windows ships its own bash.exe in System32, so" -ForegroundColor Yellow
        Write-Host "    the ASR rule 'copied or impersonated system tools' treats this one as an impostor:" -ForegroundColor Yellow
        Write-Host "      Add-MpPreference -AttackSurfaceReductionOnlyExclusions '$msys2Root\*'" -ForegroundColor Yellow
        Write-Event 'FAIL' "MSYS2 blocked from starting at $msys2Root (ASR?)"
    } elseif ($msys2Probe -match '0xC0000142|dofork|fork: retry') {
        Write-Host "    bash starts but fork() fails. Mandatory ASLR relocates msys-2.0.dll, which MSYS2" -ForegroundColor Yellow
        Write-Host "    needs at the same address in parent and child:" -ForegroundColor Yellow
        Write-Host "      'bash.exe','sh.exe','pacman.exe' | ForEach-Object { Set-ProcessMitigation -Name `$_ -Disable ForceRelocateImages }" -ForegroundColor Yellow
        Write-Event 'FAIL' "MSYS2 fork fails at $msys2Root (mandatory ASLR?)"
    } else {
        Write-Host "    The installation is incomplete. Remove the folder and re-run this script:" -ForegroundColor Yellow
        Write-Host "      Remove-Item '$msys2Root' -Recurse -Force" -ForegroundColor Yellow
        Write-Event 'FAIL' "MSYS2 incomplete at $msys2Root (bash/pacman did not run)"
    }
    if ($Failed -notcontains 'MSYS2.MSYS2') { $Failed.Add("MSYS2.MSYS2 (does not run - see the note above)") }
}

# Tor Browser (Install-App prints its own header, so only the skip branch prints one).
$torExe = Join-Path ([Environment]::GetFolderPath('Desktop')) 'Tor Browser\Browser\firefox.exe'
if (Test-Path $torExe) {
    Write-Host "==> TorProject.TorBrowser" -ForegroundColor Cyan
    Write-Host "    already installed (skipped reinstall)" -ForegroundColor DarkGray
    Write-Event 'SKIP' 'TorProject.TorBrowser already installed'
} else {
    Install-App 'TorProject.TorBrowser'
}

# Discord self-updates and reinstalls badly via winget while open, so only install when missing.
if (Test-Path (Join-Path $env:LOCALAPPDATA 'Discord\Update.exe')) {
    Write-Host "==> Discord.Discord" -ForegroundColor Cyan
    Write-Host "    already installed (skipped; Discord updates itself)" -ForegroundColor DarkGray
    Write-Event 'SKIP' 'Discord already installed'
} else {
    Install-App 'Discord.Discord'
}

# BuildTools ships no workloads, so add the VCTools workload (C++ compiler, linker, SDK).
Write-Host "`n=== MSVC C++ build toolset ===" -ForegroundColor Magenta
$vsInstaller = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer'
$vswhere     = Join-Path $vsInstaller 'vswhere.exe'
$vsSetup     = Join-Path $vsInstaller 'setup.exe'
$vcComponent = 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64'
if (Test-WhatIf 'add the VCTools workload to the newest Build Tools install') {
} elseif (-not (Test-Path $vswhere)) {
    Write-Host "    vswhere not found - BuildTools didn't install; re-run after it does" -ForegroundColor Yellow
    Write-Event 'FAIL' 'VC++ toolset - vswhere missing (BuildTools not installed)'
    $Failed.Add('VC++ toolset (BuildTools missing)')
} else {
    # Target the newest Build Tools: the rolling winget package installs a new year beside the
    # old one, and "-products * -requires VC.Tools" alone would match the old install.
    $vcHave = @(& $vswhere -products * -requires $vcComponent -property installationPath 2>$null | Where-Object { $_ })
    $btAll  = @(& $vswhere -products 'Microsoft.VisualStudio.Product.BuildTools' -property installationPath 2>$null | Where-Object { $_ })
    $btPath = @(& $vswhere -products 'Microsoft.VisualStudio.Product.BuildTools' -latest -property installationPath 2>$null |
                Where-Object { $_ }) | Select-Object -First 1
    if ($btAll.Count -gt 1) {
        Write-Host "    note: $($btAll.Count) Build Tools installs are present - the rolling package added a new one beside the old:" -ForegroundColor Yellow
        $btAll | ForEach-Object { Write-Host "      $_" -ForegroundColor DarkGray }
        Write-Host "      Keep the newest and remove the rest from the Visual Studio Installer when convenient." -ForegroundColor DarkGray
        Write-Event 'WARN' "multiple Build Tools installs present: $($btAll -join ' | ')"
    }
    $vcInBt = [bool]($btPath -and ($vcHave | Where-Object { $_.TrimEnd('\') -eq $btPath.TrimEnd('\') }))
    if ($vcInBt) {
        Write-Host "    already installed ($btPath)" -ForegroundColor DarkGray
        Write-Event 'SKIP' "VC++ toolset already installed ($btPath)"
    } elseif (-not $btPath -and $vcHave.Count -gt 0) {
        # No Build Tools at all, but a full Visual Studio carries the toolset - nothing to add.
        Write-Host "    already installed ($($vcHave[0])) - no Build Tools install to extend" -ForegroundColor DarkGray
        Write-Event 'SKIP' "VC++ toolset already installed ($($vcHave[0]))"
    } elseif (-not (Test-Path $vsSetup)) {
        Write-Host "    VS setup.exe not found (skipped)" -ForegroundColor Yellow
        Write-Event 'FAIL' 'VC++ toolset - VS setup.exe missing'
        $Failed.Add('VC++ toolset (setup.exe missing)')
    } else {
        if (-not $btPath) {
            # No hardcoded path: the BuildTools directory tracks the year (2022 -> 2026 -> ...).
            # If vswhere can't report it, BuildTools isn't ready - re-run after it installs.
            Write-Host "    BuildTools install path not found via vswhere - skipping VCTools (re-run after BuildTools installs)" -ForegroundColor Yellow
            Write-Event 'FAIL' 'VC++ toolset - BuildTools installationPath not found via vswhere'
            $Failed.Add('VC++ toolset (BuildTools path not found)')
        } else {
            Write-Host "==> adding VCTools workload to $btPath (compiler + linker + SDK, multi-GB download)" -ForegroundColor Cyan
            # no --wait: installer 4.x rejects it (exit 87); Start-Process -Wait blocks instead.
            # quote the path: Start-Process space-joins its args without quoting.
            $vsArgs = @(
                'modify', '--installPath', ('"{0}"' -f $btPath),
                '--add', 'Microsoft.VisualStudio.Workload.VCTools', '--includeRecommended',
                '--passive', '--norestart'
            )
            $proc = Start-Process $vsSetup -ArgumentList $vsArgs -Wait -PassThru
            # Trust vswhere over the exit code, and check only the install that was modified.
            $vcNow = @(& $vswhere -products * -requires $vcComponent -property installationPath 2>$null |
                       Where-Object { $_ -and $_.TrimEnd('\') -eq $btPath.TrimEnd('\') })
            if ($vcNow.Count -gt 0) {
                Write-Host "    MSVC C++ toolset installed (cl.exe, link.exe, CRT, Windows SDK)" -ForegroundColor DarkGray
                Write-Event 'OK' 'VC++ toolset (VCTools workload) installed'
                if ($proc.ExitCode -eq 3010) { Write-Host "    reboot required to finish" -ForegroundColor Yellow }
            } else {
                Write-Host "    VCTools install failed (exit $($proc.ExitCode)) - component still missing" -ForegroundColor Yellow
                Write-Event 'FAIL' "VC++ toolset (exit $($proc.ExitCode))"
                $Failed.Add('VC++ toolset (VCTools workload)')
            }
        }
    }
}

# Dev Drive: a trusted ReFS volume for repositories and package caches (devdrive/setup-devdrive.ps1).
# It comes after the toolchains so it can move the caches they created; a re-run only fixes what is missing.
Write-Host "`n=== Dev Drive (opt in) ===" -ForegroundColor Magenta
if (Confirm-Step 'DevDrive' "Create a Dev Drive (150 GB ReFS VHDX that grows as needed) for projects and move the package caches to it?") {
    $devDriveScript = $null
    try {
        $devDriveScript = Resolve-OwnScript 'devdrive/setup-devdrive.ps1' $devDriveScriptSha256
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $devDriveScript
        if ($LASTEXITCODE -eq 0) { Write-Event 'OK' 'Dev Drive set up' }
        else {
            Write-Host "    setup-devdrive.ps1 failed (exit $LASTEXITCODE) - see above" -ForegroundColor Yellow
            Write-Event 'FAIL' "Dev Drive (exit $LASTEXITCODE)"
            $Failed.Add('Dev Drive')
        }
    } catch {
        Write-Host "    setup-devdrive.ps1 not run: $($_.Exception.Message)" -ForegroundColor Yellow
        Write-Event 'FAIL' "Dev Drive - $($_.Exception.Message)"
        $Failed.Add('Dev Drive')
    } finally {
        Remove-StagedFile $devDriveScript
    }
}

Write-Host "`n=== Store apps ===" -ForegroundColor Magenta
Install-App '9P7GGFL7DX57' 'msstore'   # Harden System Security
Install-App '9MSMLRH6LZF3' 'msstore'   # Windows Notepad
# winget's Microsoft.Sysinternals.Suite pins the hash of a URL whose zip Microsoft replaces at every release, so it stops upgrading.
Install-App '9P7KNL5RWT25' 'msstore'   # Sysinternals Suite
# AppControl Manager (same author): Install-App '9PNG1JDDTGP8' 'msstore'

# Microsoft 365 Personal/Family: Microsoft's click-to-run bootstrapper, fetched at run time and run only
# with a valid Microsoft signature. winget's Microsoft.Office is the enterprise product, which a consumer
# subscription does not activate. Skipped when Word exists, so a second Office product is never added.
Write-Host "`n=== Microsoft Office ===" -ForegroundColor Magenta
$word = Join-Path $env:ProgramFiles 'Microsoft Office\root\Office16\WINWORD.EXE'
if (Test-Path $word) {
    Write-Host "==> Microsoft 365" -ForegroundColor Cyan
    Write-Host "    already installed (skipped)" -ForegroundColor DarkGray
    Write-Event 'SKIP' 'Microsoft Office already installed'
} else {
    Write-Host "==> Microsoft 365 (O365HomePremRetail)" -ForegroundColor Cyan
    # Office language follows the regional format, the same choice the Office download page makes.
    $officeLanguage = (Get-Culture).Name.ToLowerInvariant()
    if ($officeLanguage -notmatch '^[a-z]{2,3}-[a-z]{2,4}$') { $officeLanguage = 'en-us' }
    $officeUrl = "https://c2rsetup.officeapps.live.com/c2r/download.aspx?ProductreleaseID=O365HomePremRetail&platform=x64&language=$officeLanguage&version=O16GA"
    if (-not (Test-WhatIf "download Microsoft's Office bootstrapper ($officeLanguage) and run it")) {
        $officeSetup = $null
        try {
            $officeSetup = Join-Path (New-StagingDirectory) 'OfficeSetup.exe'
            Invoke-WebRequest $officeUrl -OutFile $officeSetup -UseBasicParsing -TimeoutSec 300
            $sig = Get-AuthenticodeSignature -LiteralPath $officeSetup
            if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'CN=Microsoft Corporation(,|$)') {
                throw "signature check failed (status $($sig.Status))"
            }
            $officeProc = Start-Process $officeSetup -Wait -PassThru
            # The bootstrapper can hand off and exit early, so trust the installed binary over the exit code.
            if (Test-Path $word) {
                Write-Event 'OK' "Microsoft 365 installed (setup exit $($officeProc.ExitCode))"
            } else {
                Write-Host "    Office setup exited ($($officeProc.ExitCode)) but WINWORD.EXE isn't there yet - check manually" -ForegroundColor Yellow
                Write-Event 'WARN' "Microsoft Office not verified (setup exit $($officeProc.ExitCode))"
                $Failed.Add('Microsoft Office (verify manually)')
            }
        } catch {
            Write-Host "    Office install failed: $($_.Exception.Message)" -ForegroundColor Yellow
            Write-Event 'FAIL' "Microsoft Office - $($_.Exception.Message)"
            $Failed.Add('Microsoft Office')
        } finally {
            Remove-StagedFile $officeSetup
        }
    }
}

Write-Host "`n=== Desktop shortcuts (portable apps) ===" -ForegroundColor Magenta
$desktop = [Environment]::GetFolderPath('Desktop')
# Portable packages sit in the user profile, or under Program Files when Install-App had to
# install them machine-wide. A root that does not exist is skipped (SilentlyContinue below).
$pkgRoot = (Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Packages'), (Join-Path $env:ProgramFiles 'WinGet\Packages')
$portables = @{
    'OO-Software.ShutUp10'            = 'shutup10.exe'   # O&O ShutUp10++ renamed the exe from OOSU10.exe
    'lostindark.DriverStoreExplorer' = 'RAPR.exe'
    'Malwarebytes.AdwCleaner'        = 'adwcleaner.exe'
    'Rufus.Rufus'                    = 'rufus*.exe'
}
$shell = New-Object -ComObject WScript.Shell
foreach ($id in $portables.Keys) {
    $exe = Get-ChildItem $pkgRoot -Recurse -Filter $portables[$id] -ErrorAction SilentlyContinue |
           Where-Object FullName -like "*$id*" | Select-Object -First 1
    if (-not $exe) { Write-Host "    $id : exe not found (skipped)" -ForegroundColor DarkGray; continue }
    $name = ($id -split '\.')[-1]
    if (Test-WhatIf "Desktop shortcut $name.lnk -> $($exe.FullName)") { continue }
    $lnk = $shell.CreateShortcut((Join-Path $desktop "$name.lnk"))
    $lnk.TargetPath = $exe.FullName
    $lnk.Save()
    Write-Host "    $name -> Desktop" -ForegroundColor DarkGray
}
# Sysinternals: the Store app's alias folder holds one launcher per tool.
$sysDir = Get-Item (Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\Microsoft.SysinternalsSuite_8wekyb3d8bbwe') -ErrorAction SilentlyContinue
if ($sysDir -and (Test-WhatIf "Desktop shortcut Sysinternals.lnk -> $($sysDir.FullName)")) {
} elseif ($sysDir) {
    $lnk = $shell.CreateShortcut((Join-Path $desktop 'Sysinternals.lnk'))
    $lnk.TargetPath = $sysDir.FullName
    $lnk.Save()
    Write-Host "    Sysinternals -> Desktop" -ForegroundColor DarkGray
} else {
    Write-Host "    Sysinternals : folder not found (skipped)" -ForegroundColor DarkGray
}

# Scoop's installer from get.scoop.sh changes upstream and cannot be hash-pinned, so it runs elevated only after a y.
Write-Host "`n=== Scoop ===" -ForegroundColor Magenta
if (Get-Command scoop -ErrorAction SilentlyContinue) {
    Write-Host "    already installed" -ForegroundColor DarkGray
    Write-Event 'SKIP' 'Scoop already installed'
} elseif (Confirm-Step 'Scoop' "Install Scoop? It runs an unpinned script from get.scoop.sh as Administrator.") {
    Invoke-Child "& ([scriptblock]::Create((Invoke-RestMethod https://get.scoop.sh))) -RunAsAdmin"
    if ($LASTEXITCODE -ne 0) { Write-Host "    Scoop reported exit $LASTEXITCODE" -ForegroundColor Yellow; Write-Event 'FAIL' "Scoop (exit $LASTEXITCODE)"; $Failed.Add('Scoop') }
    else { Write-Event 'OK' 'Scoop installed' }
} else {
    Write-Host "    skipped Scoop" -ForegroundColor DarkGray
    Write-Event 'SKIP' 'Scoop skipped by user'
}

Write-Host "`n=== pipx ===" -ForegroundColor Magenta
$env:Path = [Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User')
if (Test-WhatIf 'python -m pip install --user --upgrade pipx') {
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    python -m pip install --user --upgrade pipx
    if ($LASTEXITCODE -eq 0) { python -m pipx ensurepath; Write-Event 'OK' 'pipx installed' }
    else { Write-Host "    pipx install failed (exit $LASTEXITCODE)" -ForegroundColor Yellow; Write-Event 'FAIL' "pipx (exit $LASTEXITCODE)"; $Failed.Add('pipx') }
} else {
    Write-Host "    python not on PATH yet - after reboot run: python -m pip install --user pipx" -ForegroundColor Yellow
    Write-Event 'WARN' 'pipx deferred - python not on PATH this run'
    $Failed.Add('pipx (python not found this run)')
}

# GitHub sign-in + git identity (opt in). Safe under elevation on Windows (same user).
Write-Host "`n=== GitHub sign-in & git identity (opt in) ===" -ForegroundColor Magenta
$env:Path = [Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User')
if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
    Write-Host "    gh not on PATH yet - after reboot run: gh auth login --web; gh auth setup-git" -ForegroundColor Yellow
    Write-Event 'WARN' 'GitHub sign-in deferred - gh not on PATH this run'
} elseif (Confirm-Step 'GitHub' "Sign in to GitHub and set your git identity now?") {
    gh auth status 2>$null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "    opening your browser to log in..." -ForegroundColor DarkGray
        # gh prints a one-time device code; pause the transcript so it never lands on disk.
        if ($log) {
            try { Stop-Transcript | Out-Null }
            catch { Write-Host "    could not pause the transcript - the one-time code will land in $log" -ForegroundColor Yellow }
        }
        gh auth login --hostname github.com --git-protocol https --web
        if ($log) { try { Start-Transcript -Path $log -Append | Out-Null } catch { $log = $null } }
    } else {
        Write-Host "    already logged in to GitHub" -ForegroundColor DarkGray
    }
    if ($LASTEXITCODE -eq 0) {
        gh auth setup-git
        git config --global init.defaultBranch main
        git config --global pull.rebase false
        git config --global push.autoSetupRemote true
        $login = (gh api user --jq .login              2>$null); $login = "$login".Trim()
        $ghId  = (gh api user --jq .id                  2>$null); $ghId  = "$ghId".Trim()
        $email = (gh api user --jq '.email // empty'    2>$null); $email = "$email".Trim()
        if ($login) {
            if (-not $email) { $email = "$ghId+$login@users.noreply.github.com" }
            git config --global user.name  $login
            git config --global user.email $email
            Write-Host "    git identity: $(git config --global user.name) <$(git config --global user.email)>" -ForegroundColor DarkGray
            Write-Event 'OK' "GitHub sign-in + git identity set ($login)"
        } else {
            Write-Host "    signed in, but couldn't read the account - git identity left unchanged" -ForegroundColor Yellow
            Write-Event 'WARN' 'GitHub signed in but gh api user returned empty - identity unchanged'
        }
    } else {
        Write-Host "    GitHub login not completed - git identity left unchanged" -ForegroundColor Yellow
        Write-Event 'WARN' 'GitHub login not completed'
    }
} else {
    Write-Host "    skipped GitHub sign-in" -ForegroundColor DarkGray
    Write-Event 'SKIP' 'GitHub sign-in skipped by user'
}

# Neovim config: 26zl/nvim's install.ps1, pinned to a commit and its content. It clones the
# config from that repo (backing up an existing one); some plugins need a C compiler.
Write-Host "`n=== Neovim config (opt in) ===" -ForegroundColor Magenta
$env:Path = [Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User')
$nvimCfg = Join-Path $env:LOCALAPPDATA 'nvim'
if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    Write-Host "    git not on PATH yet - re-run this script after a reboot to set up the Neovim config" -ForegroundColor Yellow
    Write-Event 'WARN' 'Neovim config deferred - git not on PATH this run'
    $Failed.Add('Neovim config (git not found this run)')
} elseif (Confirm-Step 'Neovim' "Install the Neovim config from 26zl/nvim (installer pinned to $($nvimInstallerCommit.Substring(0, 7)))?") {
    $nvimInstaller = $null
    try {
        $nvimInstaller = Save-VerifiedDownload -Uri "https://github.com/26zl/nvim/raw/$nvimInstallerCommit/install.ps1" -Sha256 $nvimInstallerSha256 -FileName 'install.ps1'
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $nvimInstaller
    } catch {
        Write-Host "    Neovim installer not run: $($_.Exception.Message)" -ForegroundColor Yellow
    } finally {
        Remove-StagedFile $nvimInstaller
    }
    if (Test-Path (Join-Path $nvimCfg 'init.lua')) {
        Write-Host "    Neovim config ready -> $nvimCfg (plugins install on first 'nvim' launch)" -ForegroundColor DarkGray
        Write-Event 'OK' 'Neovim config installed via install.ps1'
    } else {
        Write-Host "    Neovim config install failed - see output above" -ForegroundColor Yellow
        Write-Event 'FAIL' 'Neovim config (install.ps1)'
        $Failed.Add('Neovim config')
    }
} else {
    Write-Host "    skipped Neovim config" -ForegroundColor DarkGray
    Write-Event 'SKIP' 'Neovim config skipped'
}
# Same config in WSL Debian (opt in): official Neovim tarball + deps + clone, run as root by a bash
# that reads the script on stdin, so no user-writable file sits between writing and running it.
$wslReady = $false
try { wsl.exe -d Debian -u root -- true 2>$null; $wslReady = ($LASTEXITCODE -eq 0) } catch { $wslReady = $false }
if (-not $wslReady) {
    Write-Host "    WSL Debian not ready yet (finishes after reboot) - re-run to set up Neovim there, or see the nvim README" -ForegroundColor DarkGray
    Write-Event 'INFO' 'Neovim/WSL skipped - Debian not ready this run'
} elseif (Confirm-Step 'NeovimWsl' "Set up the same Neovim in WSL Debian too?") {
    $wslScript = @'
{
set -e
trap 'rm -f /tmp/nvim.tar.gz' EXIT
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq git curl ripgrep fd-find build-essential unzip ca-certificates >/dev/null
if ! command -v nvim >/dev/null 2>&1 || ! nvim --version | head -1 | grep -qE 'v0\.(1[1-9]|[2-9][0-9])'; then
  curl -fsSLo /tmp/nvim.tar.gz https://github.com/neovim/neovim/releases/download/NVIM_TARBALL_VERSION/nvim-linux-x86_64.tar.gz
  echo "NVIM_TARBALL_SHA256  /tmp/nvim.tar.gz" | sha256sum -c -
  rm -rf /opt/nvim-linux-x86_64
  tar -C /opt -xzf /tmp/nvim.tar.gz
  ln -sf /opt/nvim-linux-x86_64/bin/nvim /usr/local/bin/nvim
fi
command -v fdfind >/dev/null 2>&1 && ln -sf "$(command -v fdfind)" /usr/local/bin/fd || true
u=$(getent passwd 1000 | cut -d: -f1)
h=$(getent passwd 1000 | cut -d: -f6)
if [ -n "$u" ] && [ ! -f "$h/.config/nvim/init.lua" ]; then
  runuser -u "$u" -- git clone https://github.com/26zl/nvim "$h/.config/nvim"
fi
echo "WSL_NVIM_DONE $(nvim --version | head -1)"
} </dev/null
exit
'@ -replace "`r`n", "`n" -replace 'NVIM_TARBALL_VERSION', $nvimTarballVersion -replace 'NVIM_TARBALL_SHA256', $nvimTarballSha256
    # The braces make bash read the whole script before running it and keep stdin from its commands;
    # the newline after exit ends bash before the line break PowerShell appends to piped text.
    & {
        $OutputEncoding = New-Object Text.UTF8Encoding($false)
        "$wslScript`n" | wsl.exe -d Debian -u root -- bash -s
    }
    if ($LASTEXITCODE -eq 0) {
        Write-Host "    Neovim set up in WSL Debian (run 'nvim' inside WSL; plugins install on first launch)" -ForegroundColor DarkGray
        Write-Event 'OK' 'Neovim installed + configured in WSL Debian'
    } else {
        Write-Host "    WSL Neovim setup reported exit $LASTEXITCODE" -ForegroundColor Yellow
        Write-Event 'FAIL' "Neovim/WSL setup (exit $LASTEXITCODE)"
        $Failed.Add('Neovim (WSL)')
    }
} else {
    Write-Host "    skipped WSL Neovim setup" -ForegroundColor DarkGray
    Write-Event 'SKIP' 'Neovim/WSL skipped by user'
}

Write-Host "`n=== Windows features ===" -ForegroundColor Magenta
if ($osCaption -match 'Home') {
    Write-Host "    Sandbox + Hyper-V skipped - need Windows Pro/Enterprise/Education" -ForegroundColor DarkGray
    Write-Event 'SKIP' 'Sandbox + Hyper-V skipped (Windows Home)'
} else {
    foreach ($f in 'Containers-DisposableClientVM','Microsoft-Hyper-V-All') {
        # Win32_OptionalFeature.InstallState is numeric (1 = Enabled), so this works on any display
        # language and under PowerShell 7, unlike dism.exe text or Get-WindowsOptionalFeature.
        $featureState = $null
        try {
            $optionalFeature = Get-CimInstance -ClassName Win32_OptionalFeature -Filter "Name='$f'" -ErrorAction Stop
            if ($optionalFeature) {
                $featureState = switch ([int]$optionalFeature.InstallState) {
                    1       { 'Enabled' }
                    2       { 'Disabled' }
                    3       { 'Absent' }
                    default { $null }
                }
            }
        } catch {
            Write-Host "    could not read the state of $f ($($_.Exception.Message)) - trying to enable it" -ForegroundColor DarkGray
        }
        if ($featureState -eq 'Enabled') {
            Write-Host "    $f already enabled" -ForegroundColor DarkGray
            Write-Event 'SKIP' "feature $f already enabled"
            continue
        }
        if (Test-WhatIf "dism /online /enable-feature /featurename:$f /all") { continue }
        dism.exe /online /enable-feature "/featurename:$f" /all /norestart | Out-Null
        if ($LASTEXITCODE -eq 0 -or $LASTEXITCODE -eq 3010) {
            Write-Host "    $f enabled (reboot to finish)" -ForegroundColor DarkGray
            Write-Event 'OK' "feature $f enabled (reboot to finish)"
        } else {
            Write-Host "    feature failed: $f (dism exit $LASTEXITCODE)" -ForegroundColor Yellow
            Write-Event 'FAIL' "feature $f (dism exit $LASTEXITCODE)"
            $Failed.Add("feature: $f")
        }
    }
}
# WSL2 with Debian (wsl --install errors with ERROR_ALREADY_EXISTS on re-runs)
$env:WSL_UTF8 = '1'   # wsl.exe emits UTF-16 by default, which garbles captured output
$wslDistros = (wsl.exe --list --quiet 2>$null) -replace "`0", '' |
              ForEach-Object { $_.Trim() } | Where-Object { $_ }
if ($wslDistros -contains 'Debian') {
    Write-Host "    Debian (WSL) already installed" -ForegroundColor DarkGray
    Write-Event 'SKIP' 'Debian (WSL) already installed'
} elseif (-not (Test-WhatIf 'wsl --install -d Debian')) {
    wsl --install -d Debian
    if ($LASTEXITCODE -ne 0) { Write-Host "    WSL/Debian returned exit $LASTEXITCODE - verify after reboot: wsl -l -v" -ForegroundColor Yellow; Write-Event 'FAIL' "WSL2/Debian (exit $LASTEXITCODE)"; $Failed.Add('WSL2/Debian') }
    else { Write-Event 'OK' 'WSL2/Debian install initiated (finishes after reboot)' }
}

# Verify Sysmon by service state because the child script's exit code is not the whole story.
Write-Host "`n=== Sysmon (system activity logging) ===" -ForegroundColor Magenta
if (-not (Test-WhatIf 'run sysmon/install-sysmon.ps1 (install Sysmon or reapply its configuration)')) {
    $sysmonScript = $null
    try {
        $sysmonScript = Resolve-OwnScript 'sysmon/install-sysmon.ps1' $sysmonScriptSha256
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $sysmonScript -RepoRef $RepoRef
    } catch {
        Write-Host "    install-sysmon.ps1 not run: $($_.Exception.Message)" -ForegroundColor Yellow
    } finally {
        Remove-StagedFile $sysmonScript
    }
    $sysmonSvc = Get-CimInstance Win32_Service -Filter "Name='Sysmon' OR Name='Sysmon64'" -ErrorAction SilentlyContinue |
                 Select-Object -First 1
    if ($null -ne $sysmonSvc -and $sysmonSvc.State -eq 'Running') {
        Write-Host "    Sysmon running (service $($sysmonSvc.Name))" -ForegroundColor DarkGray
        Write-Event 'OK' "Sysmon running (service $($sysmonSvc.Name))"
    } else {
        Write-Host "    Sysmon not running after setup - see output above" -ForegroundColor Yellow
        Write-Event 'FAIL' 'Sysmon not running after install-sysmon.ps1'
        $Failed.Add('Sysmon')
    }
}

# ConfigureDefender (AndyFul): Defender settings GUI. Installed + verified only, never auto-run.
Write-Host "`n=== ConfigureDefender (Defender settings GUI) ===" -ForegroundColor Magenta
# Program Files rather than the user profile: it runs elevated, so only administrators may replace it.
$cdDir = Join-Path $env:ProgramFiles 'ConfigureDefender'
$cdExe = Join-Path $cdDir 'ConfigureDefender.exe'
$cdUrl = 'https://github.com/AndyFul/ConfigureDefender/raw/master/ConfigureDefender.exe'
# pinned hash of AndyFul's signed build; refresh with Get-FileHash if he ships a new one
$cdSha256 = 'BD7630B6AD94F8ED2024E5E98A24B6FEDBB5F2B8A058B70C8FFEEFE98A7DCCA2'
if (-not (Test-WhatIf "install ConfigureDefender to $cdExe and add a Desktop shortcut")) {
    $cdStaged = $null
    try {
        # Verified in the admin-only staging folder, then copied so it takes the Program Files permissions.
        $cdStaged = Save-VerifiedDownload -Uri $cdUrl -Sha256 $cdSha256 -FileName 'ConfigureDefender.exe'
        $sig = Get-AuthenticodeSignature $cdStaged
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Andrzej Pluta') {
            throw "signature check failed (status $($sig.Status))"
        }
        $null = New-Item $cdDir -ItemType Directory -Force
        Copy-Item -LiteralPath $cdStaged -Destination $cdExe -Force
        # A copy in the user profile could be replaced without elevation, so it goes.
        $cdOld = Join-Path $env:LOCALAPPDATA 'windows-setup\tools\ConfigureDefender.exe'
        if (Test-Path -LiteralPath $cdOld) { Remove-Item -LiteralPath $cdOld -Force -ErrorAction SilentlyContinue }
        if (-not $desktop) { $desktop = [Environment]::GetFolderPath('Desktop') }
        if (-not $shell)   { $shell   = New-Object -ComObject WScript.Shell }
        $lnk = $shell.CreateShortcut((Join-Path $desktop 'ConfigureDefender.lnk'))
        $lnk.TargetPath = $cdExe
        $lnk.Save()
        Write-Host "    installed (not configured) -> $cdExe" -ForegroundColor DarkGray
        Write-Host "    Desktop shortcut added; open it and choose a protection level yourself." -ForegroundColor DarkGray
        Write-Event 'OK' 'ConfigureDefender installed (verified, not configured)'
    } catch {
        Write-Host "    ConfigureDefender failed: $($_.Exception.Message)" -ForegroundColor Yellow
        Write-Event 'FAIL' "ConfigureDefender - $($_.Exception.Message)"
        $Failed.Add('ConfigureDefender')
    } finally {
        Remove-StagedFile $cdStaged
    }
}

# Optional hardening pass: the settings Harden System Security and ConfigureDefender leave
# alone. Its own prompts drive it - read-only until each change is confirmed there.
Write-Host "`n=== Optional hardening (opt in) ===" -ForegroundColor Magenta
Write-Host "Five ASR rules to Block, NetBIOS off, AutoPlay off, NTLMv2-only, hidden admin shares off, quarantine retention, Defender exclusion review." -ForegroundColor DarkGray
Write-Host "It reports the current state first and asks before every single change." -ForegroundColor DarkGray
if (Confirm-Step 'Hardening' "Run the optional hardening pass?") {
    $hardenScript = $null
    try {
        $hardenScript = Resolve-OwnScript 'hardening/harden-extras.ps1' $hardenScriptSha256
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $hardenScript
        Write-Event 'INFO' 'optional hardening pass ran (its own prompts decided what was applied)'
    } catch {
        Write-Host "    hardening pass not run: $($_.Exception.Message)" -ForegroundColor Yellow
        Write-Event 'FAIL' "hardening pass - $($_.Exception.Message)"
        $Failed.Add('Hardening pass')
    } finally {
        Remove-StagedFile $hardenScript
    }
} else {
    Write-Host "    skipped optional hardening" -ForegroundColor DarkGray
    Write-Event 'SKIP' 'optional hardening skipped by user'
}

# Claude Code - the native installer keeps itself updated, so only run it when claude is missing.
Write-Host "`n=== Claude Code (official native installer, opt in) ===" -ForegroundColor Magenta
$claudeExe = Join-Path $env:USERPROFILE '.local\bin\claude.exe'
if ((Get-Command claude -ErrorAction SilentlyContinue) -or (Test-Path $claudeExe)) {
    Write-Host "    already installed (skipped; it self-updates)" -ForegroundColor DarkGray
    Write-Event 'SKIP' 'Claude Code already installed'
} elseif (Confirm-Step 'ClaudeCode' "Install Claude Code? Its installer (claude.ai/install.ps1) changes upstream, cannot be pinned and runs as Administrator.") {
    Invoke-Child "& ([scriptblock]::Create((Invoke-RestMethod https://claude.ai/install.ps1)))"
    if ($LASTEXITCODE -ne 0) { Write-Host "    Claude Code reported exit $LASTEXITCODE" -ForegroundColor Yellow; Write-Event 'FAIL' "Claude Code (exit $LASTEXITCODE)"; $Failed.Add('Claude Code') }
    else { Write-Event 'OK' 'Claude Code installed (native installer)' }
} else {
    Write-Host "    skipped Claude Code" -ForegroundColor DarkGray
    Write-Event 'SKIP' 'Claude Code skipped'
}

# System integrity: DISM first (repairs the component store), then SFC (uses it).
Write-Host "`n=== System integrity (DISM + SFC) ===" -ForegroundColor Magenta
if (-not (Test-WhatIf 'DISM ScanHealth, RestoreHealth when corruption is found, then sfc /scannow')) {
Write-Host "==> ScanHealth (checking the component store - can take a few minutes)" -ForegroundColor Cyan
# Repair-WindowsImage returns ImageHealthState as an enum, independent of display language.
# The DISM module can throw "Class not registered" under PowerShell 7, so try it in-process,
# then through Windows PowerShell, and only then fall back to dism.exe text.
$storeHealthy = $false
$scanReported = $false
$scanState = $null
try {
    $scanState = [string](Repair-WindowsImage -Online -ScanHealth -ErrorAction Stop).ImageHealthState
}
catch {
    Write-Host "    Repair-WindowsImage unavailable here ($(($_.Exception.Message -replace '\s+', ' ').Trim()))" -ForegroundColor DarkGray
    $winPs = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path $winPs) {
        Write-Host "    retrying through Windows PowerShell" -ForegroundColor DarkGray
        try {
            $raw = & $winPs -NoProfile -NonInteractive -Command `
                '(Repair-WindowsImage -Online -ScanHealth -ErrorAction Stop).ImageHealthState' 2>$null
            if ($LASTEXITCODE -eq 0) { $scanState = ([string]$raw).Trim() }
        } catch {
            Write-Host "    Windows PowerShell attempt failed too" -ForegroundColor DarkGray
        }
    }
}
if ($scanState) {
    $storeHealthy = ($scanState -eq 'Healthy')
    $scanReported = $true
    Write-Host "    ImageHealthState: $scanState" -ForegroundColor DarkGray
}
if (-not $scanReported) {
    $dismScan = dism.exe /online /cleanup-image /scanhealth /norestart 2>&1 | Out-String
    $scanExit = $LASTEXITCODE
    ($dismScan -split "`r?`n" | Where-Object { $_ -match '\S' } | Select-Object -Last 2) |
        ForEach-Object { Write-Host "    $($_.Trim())" -ForegroundColor DarkGray }
    # Without the cmdlet there is no language-independent signal, so fall back to the
    # English string and accept that a localized Windows takes the repair path.
    $storeHealthy = ($scanExit -eq 0 -and $dismScan -match 'No component store corruption detected')
}
if ($storeHealthy) {
    Write-Host "    component store is healthy" -ForegroundColor DarkGray
    Write-Event 'OK' 'ScanHealth - no corruption'
} else {
    Write-Host "==> corruption indicated - DISM /RestoreHealth (may download from Windows Update)" -ForegroundColor Cyan
    dism.exe /online /cleanup-image /restorehealth /norestart
    if ($LASTEXITCODE -eq 0) {
        Write-Host "    component store repaired" -ForegroundColor DarkGray
        Write-Event 'OK' 'DISM RestoreHealth succeeded'
    } else {
        Write-Host "    DISM RestoreHealth exit $LASTEXITCODE - see %WINDIR%\Logs\DISM\dism.log" -ForegroundColor Yellow
        Write-Event 'FAIL' "DISM RestoreHealth (exit $LASTEXITCODE)"
        $Failed.Add('DISM RestoreHealth')
    }
}
Write-Host "==> sfc /scannow (verifying system files)" -ForegroundColor Cyan
sfc.exe /scannow
$sfcExit = $LASTEXITCODE
if ($sfcExit -eq 0) {
    Write-Host "    SFC finished" -ForegroundColor DarkGray
    Write-Event 'OK' 'sfc /scannow finished (exit 0)'
} else {
    Write-Host "    sfc /scannow exit $sfcExit - review %WINDIR%\Logs\CBS\CBS.log if it could not fix a file" -ForegroundColor Yellow
    Write-Event 'WARN' "sfc /scannow (exit $sfcExit)"
}
}   # end of the -WhatIf guard around DISM + SFC

# Dual-boot checks & tweaks (opt in). Read-only report first, then each change is its own y/n.
Write-Host "`n=== Dual-boot checks & tweaks (opt in) ===" -ForegroundColor Magenta
if (Confirm-Step 'DualBoot' "Check dual-boot settings?") {
    $powerKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power'
    $tzKey    = 'HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation'
    $hiberboot    = (Get-ItemProperty $powerKey -Name HiberbootEnabled -ErrorAction SilentlyContinue).HiberbootEnabled
    $hiberEnabled = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Power' -Name HibernateEnabled -ErrorAction SilentlyContinue).HibernateEnabled
    $rtcUtc       = (Get-ItemProperty $tzKey -Name RealTimeIsUniversal -ErrorAction SilentlyContinue).RealTimeIsUniversal

    # The BCD store read from the registry, because bcdedit translates its labels. Object type
    # 0x10200003 is a Windows OS loader (WinRE is one too, flagged winpe); 0x101fffff is a firmware entry.
    $bcdObjects = @(Get-ChildItem -LiteralPath 'HKLM:\BCD00000000\Objects' -ErrorAction SilentlyContinue | ForEach-Object {
            $elements = Join-Path $_.PSPath 'Elements'
            [pscustomobject]@{
                Type        = (Get-ItemProperty -LiteralPath (Join-Path $_.PSPath 'Description') -Name Type -ErrorAction SilentlyContinue).Type
                Description = [string](Get-ItemProperty -LiteralPath (Join-Path $elements '12000004') -Name Element -ErrorAction SilentlyContinue).Element
                WinPE       = @((Get-ItemProperty -LiteralPath (Join-Path $elements '26000022') -Name Element -ErrorAction SilentlyContinue).Element) -contains 1
            }
        })
    $osLoaders       = @($bcdObjects | Where-Object { $_.Type -eq 0x10200003 })
    $winLoaders      = @($osLoaders | Where-Object { -not $_.WinPE }).Count
    $recoveryLoaders = $osLoaders.Count - $winLoaders
    $fwDescs = @($bcdObjects | Where-Object { $_.Type -eq 0x101fffff -and $_.Description -and $_.Description -notmatch '^Windows Boot Manager$' } |
                 ForEach-Object { $_.Description.Trim() } | Select-Object -Unique)

    # A UTC hardware clock is only right when another OS on the metal (Linux/macOS, not WSL)
    # writes UTC. Two signals: firmware boot entries and partition type GUIDs. Short names
    # use word boundaries so an entry like "EFI Search Device" is not read as Arch Linux.
    $otherOsPattern = '(?i)ubuntu|debian|fedora|linux|grub|shim|refind|opensuse|manjaro|\barch\b|\bmint\b|pop.?os|nixos|zorin|endeavour|garuda|elementary|kali|centos|\brocky\b|\balma\b|gentoo|macos|clover|opencore'
    $otherOsBoot = @($fwDescs | Where-Object { $_ -match $otherOsPattern })
    # Linux filesystem/root/swap/LVM/RAID and Apple HFS+/APFS partition types.
    $otherOsGuids = @(
        '{0fc63daf-8483-4772-8e79-3d69d8477de4}'   # Linux filesystem
        '{4f68bce3-e8cd-4db1-96e7-fbcaf984b709}'   # Linux x86-64 root
        '{0657fd6d-a4ab-43c4-84e5-0933c84b4f4f}'   # Linux swap
        '{e6d6d379-f507-44c2-a23c-238f2a3df928}'   # Linux LVM
        '{a19d880f-05fc-4d3b-a006-743f0f84911e}'   # Linux RAID
        '{933ac7e1-2eb4-4f13-b844-0e14e2aef915}'   # Linux /home
        '{48465300-0000-11aa-aa11-00306543ecac}'   # Apple HFS+
        '{7c3457ef-0000-11aa-aa11-00306543ecac}'   # Apple APFS
    )
    $otherOsParts = @(Get-Partition -ErrorAction SilentlyContinue |
                      Where-Object { $otherOsGuids -contains "$($_.GptType)".ToLower() })
    $otherOsFound = ($otherOsBoot.Count -gt 0) -or ($otherOsParts.Count -gt 0)
    $otherOsWhy = @()
    if ($otherOsBoot.Count -gt 0)  { $otherOsWhy += "boot entry: $($otherOsBoot -join ', ')" }
    if ($otherOsParts.Count -gt 0) { $otherOsWhy += "$($otherOsParts.Count) Linux/macOS partition(s) on disk" }
    $secureBoot = try { if (Confirm-SecureBootUEFI) { 'ON' } else { 'OFF' } } catch { 'n/a (legacy BIOS or unsupported)' }
    $blOn = try { @(Get-BitLockerVolume -ErrorAction Stop | Where-Object { $_.ProtectionStatus -eq 'On' }).Count } catch { 0 }

    Write-Host "  --- current state ---" -ForegroundColor White
    if ($bcdObjects.Count -eq 0) { Write-Host "  Windows installs in boot store : unknown (the BCD store could not be read)" -ForegroundColor Yellow }
    else { Write-Host ("  Windows installs in boot store : {0}{1}" -f $winLoaders, $(if ($recoveryLoaders -gt 0) { " (plus $recoveryLoaders recovery entry/entries, not counted)" })) -ForegroundColor Gray }
    if ($fwDescs) { Write-Host ("  Other firmware boot entries    : {0}" -f ($fwDescs -join ', ')) -ForegroundColor Gray }
    else          { Write-Host  "  Other firmware boot entries    : none (only Windows Boot Manager)" -ForegroundColor Gray }
    Write-Host ("  Other OS on the metal          : {0}" -f $(if ($otherOsFound) { "yes - $($otherOsWhy -join '; ')" } else { 'none found (WSL does not count - it never touches the RTC)' })) -ForegroundColor Gray
    Write-Host ("  Fast Startup                   : {0}" -f $(if ($hiberboot -eq 0) { 'OFF (good)' } elseif ($null -eq $hiberboot) { 'ON (default - the value is not set)' } else { 'ON (locks NTFS while hibernation is on)' })) -ForegroundColor Gray
    Write-Host ("  Hibernation                    : {0}" -f $(if ($hiberEnabled -eq 0) { 'OFF' } elseif ($null -eq $hiberEnabled) { 'ON (default - the value is not set)' } else { 'ON (hiberfil.sys uses ~RAM-sized disk)' })) -ForegroundColor Gray
    Write-Host ("  Hardware clock                 : {0}" -f $(if ($rtcUtc -eq 1) { 'UTC (matches Linux)' } else { 'local time (Windows default)' })) -ForegroundColor Gray
    Write-Host ("  Secure Boot                    : {0}" -f $secureBoot) -ForegroundColor Gray
    if ($blOn -gt 0) {
        Write-Host ("  BitLocker                      : ON ({0} volume(s)) - back up your recovery key before Secure Boot / firmware changes" -f $blOn) -ForegroundColor Yellow
    } else {
        Write-Host  "  BitLocker                      : off / none" -ForegroundColor Gray
    }
    if ($winLoaders -gt 1) {
        Write-Host "  Note: multiple Windows installs detected - Fast Startup must be OFF in EACH so they don't lock each other's NTFS." -ForegroundColor Yellow
    }

    Write-Host "  --- changes (each is optional) ---" -ForegroundColor White
    $offered = $false
    # Disabling hibernation also clears Fast Startup and frees hiberfil.sys (good for dual boot).
    if ($hiberEnabled -ne 0) {
        $offered = $true
        Write-Host "  Turning hibernation off also removes Fast Startup and frees a RAM-sized hiberfil.sys. Keep it only if you use Hibernate/sleep-to-disk." -ForegroundColor DarkGray
        if (Confirm-Step 'Hibernation' "  Disable hibernation entirely? (powercfg /h off)") {
            powercfg.exe /hibernate off
            if ($LASTEXITCODE -eq 0) {
                Write-Host "    hibernation disabled (hiberfil.sys removed; Fast Startup off too)" -ForegroundColor DarkGray
                Write-Event 'OK' 'dual-boot: hibernation disabled (powercfg /h off)'
            } else {
                Write-Host "    powercfg /h off exit $LASTEXITCODE" -ForegroundColor Yellow
                Write-Event 'WARN' "dual-boot: powercfg /h off (exit $LASTEXITCODE)"
            }
        } else { Write-Event 'SKIP' 'dual-boot: hibernation left enabled' }
    }
    # Only offered when Linux/macOS was found; on any other machine UTC only skews the firmware clock.
    if ($rtcUtc -ne 1 -and $otherOsFound) {
        $offered = $true
        Write-Host "  Linux/macOS found on this machine, and it expects the hardware clock in UTC." -ForegroundColor DarkGray
        if (Confirm-Step 'RtcUtc' "  Set hardware clock to UTC?") {
            Set-ItemProperty $tzKey -Name RealTimeIsUniversal -Value 1 -Type DWord
            Write-Host "    RealTimeIsUniversal=1 (Windows now reads the RTC as UTC)" -ForegroundColor DarkGray
            Write-Event 'OK' 'dual-boot: RTC set to UTC'
        } else { Write-Event 'SKIP' 'dual-boot: RTC left as local time' }
    } elseif ($rtcUtc -eq 1 -and -not $otherOsFound) {
        # Set on a machine with nothing to share the clock with - offer to put it back.
        $offered = $true
        Write-Host "  RealTimeIsUniversal=1 is set, but no Linux/macOS install was found. On a Windows-only" -ForegroundColor DarkGray
        Write-Host "  machine that only offsets the firmware clock and anything reading the RTC directly." -ForegroundColor DarkGray
        if (Confirm-Step 'RtcLocal' "  Put the hardware clock back to local time?") {
            Remove-ItemProperty $tzKey -Name RealTimeIsUniversal -ErrorAction SilentlyContinue
            w32tm /resync 2>&1 | Out-Null   # best effort: pull the correct time straight back
            Write-Host "    RealTimeIsUniversal removed (Windows reads the RTC as local time again)" -ForegroundColor DarkGray
            Write-Event 'OK' 'dual-boot: RTC restored to local time (no non-Windows OS present)'
        } else { Write-Event 'SKIP' 'dual-boot: RTC left as UTC' }
    } elseif ($rtcUtc -ne 1) {
        Write-Host "  Hardware clock stays on local time - correct with no Linux/macOS on the machine." -ForegroundColor DarkGray
        Write-Event 'SKIP' 'dual-boot: RTC question not asked (no non-Windows OS detected)'
    }
    if (-not $offered) { Write-Host "  nothing to change - already dual-boot friendly" -ForegroundColor DarkGray }
    Write-Event 'INFO' "dual-boot state: winLoaders=$winLoaders recoveryLoaders=$recoveryLoaders otherOs=$otherOsFound fastStartup=$hiberboot hibernation=$hiberEnabled rtcUtc=$rtcUtc secureBoot=$secureBoot bitlocker=$blOn"
} else {
    Write-Host "    skipped dual-boot checks" -ForegroundColor DarkGray
    Write-Event 'SKIP' 'dual-boot checks skipped by user'
}


# Update installed apps (opt in). winget updates neither MSYS2 nor Bun's own install, so the
# same answer also runs pacman and 'bun upgrade'.
Write-Host "`n=== Update installed apps (opt in) ===" -ForegroundColor Magenta
if (Confirm-Step 'Upgrade' "Update all installed apps now? (winget upgrade --all, pacman for MSYS2, bun upgrade)") {
    winget upgrade --all --silent --accept-source-agreements --accept-package-agreements
    if ($LASTEXITCODE -ne 0) {
        Write-Host "    some upgrades reported issues (exit $LASTEXITCODE). Portable packages in the user profile" -ForegroundColor DarkGray
        Write-Host "    cannot be upgraded from an elevated session (0x8A15007D); for those, run" -ForegroundColor DarkGray
        Write-Host "    'winget upgrade --all' in a terminal without admin rights." -ForegroundColor DarkGray
    }
    Write-Event 'INFO' "winget upgrade --all finished (exit $LASTEXITCODE)"

    # MSYS2 is a rolling release whose winget manifest denies upgrades; pacman updates it.
    if ($msys2Ok) {
        Write-Host "==> MSYS2 (pacman -Syuu)" -ForegroundColor Cyan
        if (Invoke-Msys2Update -Bash $msys2Bash) {
            Write-Host "    up to date" -ForegroundColor DarkGray
            Write-Event 'OK' 'MSYS2 updated with pacman'
        } else {
            Write-Event 'FAIL' 'MSYS2 update (pacman -Syuu did not finish)'
            $Failed.Add('MSYS2 update (pacman -Syuu - see the note above)')
        }
    }

    # Bun from its own installer is not a winget package; it updates itself.
    if (Test-Path -LiteralPath $bunExe) {
        Write-Host "==> Bun (bun upgrade)" -ForegroundColor Cyan
        & $bunExe upgrade
        if ($LASTEXITCODE -eq 0) {
            Write-Event 'OK' 'Bun updated (bun upgrade)'
        } else {
            Write-Host "    bun upgrade reported exit $LASTEXITCODE" -ForegroundColor Yellow
            Write-Event 'FAIL' "bun upgrade (exit $LASTEXITCODE)"
            $Failed.Add('Bun upgrade')
        }
    }
} else {
    Write-Host "    skipped app updates" -ForegroundColor DarkGray
    Write-Event 'SKIP' 'winget upgrade --all skipped by user'
}

# Disk cleanup is opt in: none of it can be undone, and System Restore does not bring it back.
Write-Host "`n=== Disk cleanup (opt in) ===" -ForegroundColor Magenta
Write-Host "Removes superseded update components, the Windows Update download cache, both TEMP" -ForegroundColor DarkGray
Write-Host "folders and the Recycle Bin. None of it can be undone - files in the Recycle Bin are gone." -ForegroundColor DarkGray
if (Confirm-Step 'DiskCleanup' "Run disk cleanup now?") {
    $freeBefore = (Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'").FreeSpace
    # 1) component store: drop superseded update payloads
    Write-Host "==> DISM /StartComponentCleanup" -ForegroundColor Cyan
    dism.exe /online /cleanup-image /startcomponentcleanup /norestart | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Host "    component cleanup exit $LASTEXITCODE (continuing)" -ForegroundColor DarkGray }
    # 2) Windows Update download cache
    Write-Host "==> Windows Update cache" -ForegroundColor Cyan
    # Restart wuauserv only if this step stopped it, never one that was deliberately stopped.
    $wuWasRunning = $false
    $wuStopped = $false
    try {
        $wuSvc = Get-Service wuauserv -ErrorAction Stop
        $wuWasRunning = ([string]$wuSvc.Status -eq 'Running')
        if ($wuWasRunning) {
            Stop-Service wuauserv -Force -ErrorAction Stop
            $wuStopped = $true
        }
        $wuCache = Join-Path $env:SystemRoot 'SoftwareDistribution\Download'
        if (Test-Path $wuCache) { Get-ChildItem $wuCache -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue }
    } catch {
        Write-Host "    update-cache step skipped ($($_.Exception.Message))" -ForegroundColor DarkGray
    } finally {
        if ($wuStopped) {
            try { Start-Service wuauserv -ErrorAction Stop }
            catch { Write-Host "    could not restart wuauserv - start it in services.msc" -ForegroundColor Yellow }
        }
    }
    # 3) temp folders (anything a running process holds open is skipped)
    Write-Host "==> temp folders" -ForegroundColor Cyan
    foreach ($t in @($env:TEMP, (Join-Path $env:SystemRoot 'Temp'))) {
        if ($t -and (Test-Path $t)) { Get-ChildItem $t -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue }
    }
    # 4) Recycle Bin
    Write-Host "==> Recycle Bin" -ForegroundColor Cyan
    Clear-RecycleBin -Force -ErrorAction SilentlyContinue
    $freeAfter = (Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'").FreeSpace
    $freed = [math]::Round((($freeAfter - $freeBefore) / 1GB), 2)
    if ($freed -gt 0) { Write-Host ("    freed about {0} GB on {1}" -f $freed, $env:SystemDrive) -ForegroundColor DarkGray }
    else              { Write-Host  "    cleanup done" -ForegroundColor DarkGray }
    Write-Event 'INFO' ("disk cleanup done (freed ~{0} GB)" -f $freed)
} else {
    Write-Host "    skipped disk cleanup" -ForegroundColor DarkGray
    Write-Event 'SKIP' 'disk cleanup skipped by user'
}

# External tweak tools
Write-Host "`n=== External tweak tools (opt in) ===" -ForegroundColor Magenta
Write-Host "Optional. Each runs in its own new window, so it can't clear or overwrite this one." -ForegroundColor DarkGray
if (Confirm-Step 'TweakTools' "Configure any tweak tools? You choose them one by one.") {
    # Win11Debloat and Winhance serve their latest release and cannot be pinned.
    Invoke-Tool -Step 'Win11Debloat' -Name 'Win11Debloat (Raphire, unpinned)' -Command "& ([scriptblock]::Create((Invoke-RestMethod 'https://debloat.raphi.re/')))"
    Invoke-Tool -Step 'Winhance' -Name 'Winhance (unpinned)' -Command "& ([scriptblock]::Create((Invoke-RestMethod 'https://get.winhance.net')))"
    Invoke-Tool -Step 'PowerShellPerfect' -Name "PowerShellPerfect (your profile, pinned to $($pspCommit.Substring(0, 7)))" -PinnedScript @{
        Uri       = "https://github.com/26zl/PowerShellPerfect/raw/$pspCommit/setup.ps1"
        Sha256    = $pspSetupSha256
        Arguments = @('-Ref', $pspCommit, '-ExpectedSha256', $pspBundleSha256)
    }
} else {
    Write-Host "    skipped all tweak tools" -ForegroundColor DarkGray
    Write-Event 'SKIP' 'all tweak tools skipped'
}

# Restore point after setup.
Write-Host "`n=== System Restore point (after) ===" -ForegroundColor Magenta
New-SetupRestorePoint "After windows-setup ($stamp)"

# Summary
Write-Host "`n=====================================================" -ForegroundColor Green
if ($WhatIfPreference) {
    Write-Host "Preview only (-WhatIf): nothing was installed or changed." -ForegroundColor Green
} elseif ($Failed.Count -eq 0) {
    Write-Host "No tracked failures." -ForegroundColor Green
} else {
    Write-Host "These need a manual look:" -ForegroundColor Yellow
    $Failed | ForEach-Object { Write-Host "  - $_" -ForegroundColor Yellow }
}
Write-Host "Reboot to finish Windows features + WSL2, then RE-RUN this script to complete any steps that were waiting on PATH/WSL." -ForegroundColor Cyan
Write-Host "After the reboot, verify: Windows features, 'wsl -l -v', and that the tweak tools ran." -ForegroundColor Cyan
if ($log) { Write-Host "Transcript: $log" -ForegroundColor DarkGray }
if ($eventLog) { Write-Host "Event log:  $eventLog" -ForegroundColor DarkGray }
Write-Host "=====================================================" -ForegroundColor Green

} finally {
    $mins = [Math]::Round(((Get-Date) - $runStart).TotalMinutes, 1)
    $tail = if ($Failed.Count) { ": $($Failed -join ', ')" } else { '' }
    Write-Event 'INFO' "run ended after $mins min - $($Failed.Count) tracked failure(s)$tail"
    if ($log) { Stop-Transcript | Out-Null }
    $ErrorActionPreference = $previousErrorAction
}

# A failed run ends in an error rather than exit, which would close the window irm | iex ran in.
if ($Failed.Count -gt 0 -and -not $WhatIfPreference) {
    $global:LASTEXITCODE = 1
    throw "windows-setup finished with $($Failed.Count) tracked failure(s): $($Failed -join ', ')"
}
