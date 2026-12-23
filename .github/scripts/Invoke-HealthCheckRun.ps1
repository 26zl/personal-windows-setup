<#
  Runs healthcheck/health-check.ps1 once in this session and fails on what matters:
  an unhandled exception, a missing report or category, a check that crashed, or an
  internal error the script swallowed. Findings about the runner itself never fail it.
#>
[CmdletBinding()]
param(
    [ValidateSet('File', 'ScriptBlock')][string]$Mode = 'File',
    [switch]$Fast
)

$ErrorActionPreference = 'Continue'
$script = Join-Path $PSScriptRoot '..\..\healthcheck\health-check.ps1'
$report = Join-Path ([IO.Path]::GetTempPath()) ("health-{0}.md" -f [guid]::NewGuid())
$arguments = @{ ReportPath = $report }
if ($Fast) { $arguments.Fast = $true }

$crashed = $null
$Error.Clear()
try {
    if ($Mode -eq 'ScriptBlock') {
        & ([scriptblock]::Create((Get-Content -Raw -Encoding UTF8 -LiteralPath $script))) @arguments
    } else {
        & $script @arguments
    }
} catch {
    $crashed = $_
}
$errors = @($Error)

Write-Host ''
Write-Host ('=' * 60)
Write-Host "Errors recorded in `$Error: $($errors.Count) ($($PSVersionTable.PSVersion), $Mode)"
$errors | ForEach-Object {
    $where = if ($_.InvocationInfo) { "$($_.InvocationInfo.ScriptName):$($_.InvocationInfo.ScriptLineNumber)" } else { '' }
    Write-Host ("  [{0}] {1} @ {2}" -f $_.FullyQualifiedErrorId, ($_.Exception.Message -replace '\s+', ' '), $where)
}

# Programming mistakes in the script, as opposed to a machine that lacks a log or a class.
$mistake = 'cannot be found on this object|Cannot convert|Cannot index into a null array|is not recognized as|A parameter cannot be found|Cannot bind|positional parameter|Missing an argument|You cannot call a method on a null-valued expression|Cannot find an overload|Index was out of range|ParameterBinding'
$bad = @($errors | Where-Object { $_.Exception.Message -match $mistake -and $_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound' })

$problems = New-Object System.Collections.Generic.List[string]
if ($crashed) { $problems.Add("Unhandled exception: $($crashed.Exception.Message)") }
$bad | ForEach-Object { $problems.Add("Internal error: $($_.Exception.Message)") }

if (-not (Test-Path -LiteralPath $report)) {
    $problems.Add('The report file was not written.')
} else {
    $text = Get-Content -Raw -Encoding UTF8 -LiteralPath $report
    foreach ($category in 'System', 'Stability', 'Drivers', 'Storage', 'Performance', 'Power', 'Network', 'Security', 'Privacy', 'Updates', 'Logging', 'Software') {
        $c = [regex]::Escape($category)
        if ($text -notmatch "(?m)^\*$c\*$|^\*\*$c\*\*$|^- \[$c\] ") { $problems.Add("The report has nothing for the $category category.") }
    }
    foreach ($m in [regex]::Matches($text, "(?m)^### \[\w+\] The '(\w+)' check failed.*\r?\n\r?\n.*\r?\n\r?\n\*\*Found:\*\* (.*)$")) {
        $problems.Add("The $($m.Groups[1].Value) check crashed: $($m.Groups[2].Value)")
    }
    Remove-Item -LiteralPath $report -Force
}

if ($problems.Count) {
    $problems | ForEach-Object { Write-Host "::error::$_" }
    exit 1
}
Write-Host 'Health check run: no unhandled exception, no crashed check, no internal error.'
