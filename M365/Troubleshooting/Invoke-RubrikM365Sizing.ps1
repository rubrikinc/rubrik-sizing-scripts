#Requires -Version 5.1
<#
.SYNOPSIS
    Runs Rubrik's Get-RubrikM365SizingInfo.ps1 safely, without editing it.

.DESCRIPTION
    Rubrik's sizing script can fail at the Microsoft sign-in step with:

        InteractiveBrowserCredential authentication failed: Method not found:
        '... WithLogging(IIdentityLogger, Boolean)'

    That happens when an old copy of Microsoft's sign-in library is already loaded in the
    PowerShell window (or an out-of-date module is installed). This wrapper avoids it:

      Step 1  Runs Repair-RubrikM365Prereqs.ps1 (checks the modules, fixes them only
              after you type YES).
      Step 2  Starts Rubrik's script, UNCHANGED, in a brand-new clean PowerShell process
              (no profile, nothing pre-loaded) and passes your options through.

    Rubrik's script is never modified, so you can drop in a newer version at any time.

.PARAMETER SizingScriptPath
    Path to Get-RubrikM365SizingInfo.ps1. Default: the folder this wrapper is in, then
    its parent folder, then the current folder.

.PARAMETER SkipPrereqRepair
    Skip step 1 and go straight to Rubrik's script (still in a clean process).

.PARAMETER AutoApprove
    Let the repair step apply fixes without asking you to type YES.

.PARAMETER WrapperLogPath
    Log file for this wrapper and the repair step. Default: a time-stamped file in your
    home folder.

.PARAMETER SizingScriptArguments
    Anything else you type is passed to Rubrik's script unchanged, for example
    -Period 30 -UseAppAccess $true -AnnualGrowth 20 -SkipArchiveMailbox $true

.EXAMPLE
    pwsh -NoProfile -File ./Invoke-RubrikM365Sizing.ps1

.EXAMPLE
    pwsh -NoProfile -File ./Invoke-RubrikM365Sizing.ps1 -Period 30 -AnnualGrowth 20
#>
[CmdletBinding()]
param(
    [string]$SizingScriptPath,
    [switch]$SkipPrereqRepair,
    [switch]$AutoApprove,
    [string]$WrapperLogPath = (Join-Path $HOME ('Rubrik-M365-Wrapper_{0}.log' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))),
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$SizingScriptArguments
)

$ErrorActionPreference = 'Stop'

function Write-Log {
    param([string]$Level, [string]$Message, [string]$Color = 'Gray')
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level.PadRight(5), $Message
    try { Add-Content -LiteralPath $WrapperLogPath -Value $line -Encoding UTF8 } catch { }
    Write-Host $Message -ForegroundColor $Color
}
function Write-Box {
    param([string[]]$Lines, [string]$Color = 'Yellow')
    Write-Host ''
    Write-Log 'INFO' ('=' * 64) $Color
    foreach ($l in $Lines) { Write-Log 'INFO' $l $Color }
    Write-Log 'INFO' ('=' * 64) $Color
}
function Stop-Wrapper {
    param([int]$Code, [string[]]$Lines)
    Write-Box $Lines 'Red'
    Write-Log 'INFO' ('Log file: {0}' -f $WrapperLogPath) 'Cyan'
    exit $Code
}

# Turn the leftover arguments into a command line that PowerShell parses itself.
# Why: Rubrik's options are typed booleans ([bool]). Passed through "pwsh -File" they arrive
# as text and fail ("Cannot convert value $true"). Building the text ourselves keeps
# $true / $false / numbers as real values and quotes everything else safely.
function ConvertTo-CommandText {
    param([string[]]$Tokens)
    $parts = foreach ($t in @($Tokens)) {
        if ($null -eq $t) { continue }
        if     ($t -match '^-[A-Za-z][A-Za-z0-9]*$')    { $t }                                  # -ParameterName
        elseif ($t -match '^\$?(true|false)$')          { '$' + ($t.TrimStart('$')).ToLower() }   # $true / $false
        elseif ($t -match '^-?\d+$')                    { $t }                                  # number
        else                                            { "'" + ($t -replace "'", "''") + "'" } # quoted text
    }
    return ($parts -join ' ')
}

Write-Box @(
    ' Rubrik M365 sizing - safe launcher',
    '',
    ' Step 1 of 2: check / repair the Microsoft modules',
    ' Step 2 of 2: run Rubrik''s script in a clean PowerShell window',
    (' Log file   : ' + $WrapperLogPath)
) 'Cyan'

# ---- Find PowerShell 7 -------------------------------------------------------
$pwsh = $null
$cmd = Get-Command pwsh -ErrorAction SilentlyContinue
if ($cmd) { $pwsh = $cmd.Source }
elseif ($PSVersionTable.PSEdition -eq 'Core') { $pwsh = (Get-Process -Id $PID).Path }
if (-not $pwsh) {
    Stop-Wrapper 1 @(
        ' PowerShell 7 was not found.',
        '',
        ' Rubrik''s script needs PowerShell 7. Install it, then run this again:',
        '   Mac:      brew install --cask powershell',
        '   Windows:  winget install Microsoft.PowerShell'
    )
}
Write-Log 'INFO' ('Using PowerShell: {0}' -f $pwsh) 'DarkGray'

# ---- Find Rubrik's script and our repair script ------------------------------
if (-not $SizingScriptPath) {
    $candidates = @(
        (Join-Path $PSScriptRoot 'Get-RubrikM365SizingInfo.ps1'),
        (Join-Path (Split-Path $PSScriptRoot -Parent) 'Get-RubrikM365SizingInfo.ps1'),
        (Join-Path (Get-Location) 'Get-RubrikM365SizingInfo.ps1')
    )
    $SizingScriptPath = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
}
if (-not $SizingScriptPath -or -not (Test-Path -LiteralPath $SizingScriptPath)) {
    Stop-Wrapper 1 @(
        ' Could not find Get-RubrikM365SizingInfo.ps1.',
        '',
        ' Put it in the same folder as this wrapper, or tell me where it is:',
        '   pwsh -NoProfile -File ./Invoke-RubrikM365Sizing.ps1 -SizingScriptPath /path/to/Get-RubrikM365SizingInfo.ps1'
    )
}
$SizingScriptPath = (Resolve-Path -LiteralPath $SizingScriptPath).Path
Write-Log 'INFO' ('Rubrik script: {0}' -f $SizingScriptPath) 'DarkGray'

$repair = Join-Path $PSScriptRoot 'Repair-RubrikM365Prereqs.ps1'
if (-not $SkipPrereqRepair -and -not (Test-Path -LiteralPath $repair)) {
    Stop-Wrapper 1 @(
        ' Repair-RubrikM365Prereqs.ps1 must sit in the same folder as this wrapper.',
        '',
        ' Copy both files together, or add -SkipPrereqRepair to skip the module check.'
    )
}

# ---- Step 1: prerequisites ---------------------------------------------------
Write-Host ''
Write-Log 'STEP' 'STEP 1 of 2: Checking the Microsoft modules' 'Cyan'
Write-Log 'STEP' ('-' * 64) 'Cyan'
if ($SkipPrereqRepair) {
    Write-Log 'INFO' '       Skipped (-SkipPrereqRepair).' 'Gray'
} else {
    $repairArgs = @('-NoProfile', '-File', $repair, '-Embedded', '-LogPath', $WrapperLogPath)
    if ($AutoApprove) { $repairArgs += '-Yes' }
    & $pwsh @repairArgs
    $repairCode = $LASTEXITCODE
    Write-Log 'INFO' ('Repair step finished with exit code {0}' -f $repairCode) 'DarkGray'
    if ($repairCode -ne 0) {
        $why = switch ($repairCode) {
            1       { 'The repair step reported problems it could not fix (see the messages above).' }
            2       { 'You did not confirm the changes (or the module check found problems and nothing was changed).' }
            default { 'The repair step stopped unexpectedly.' }
        }
        Stop-Wrapper $repairCode @(
            ' Stopping before Rubrik''s script.',
            '',
            (' ' + $why),
            '',
            ' Fix the items above and run this launcher again.',
            ' If you are stuck, send the log file (path below) to support.'
        )
    }
}

# ---- Step 2: Rubrik's script in a clean process ------------------------------
Write-Host ''
Write-Log 'STEP' 'STEP 2 of 2: Running Rubrik''s sizing script in a clean PowerShell window' 'Cyan'
Write-Log 'STEP' ('-' * 64) 'Cyan'
Write-Log 'INFO' '       A browser window will open for you to sign in.' 'Gray'
Write-Log 'INFO' '       Sign in as a user with Reports.Read.All, User.Read.All and Group.Read.All.' 'Gray'
Write-Host ''

$argText    = ConvertTo-CommandText -Tokens $SizingScriptArguments
$quotedPath = "'" + ($SizingScriptPath -replace "'", "''") + "'"
$command    = "& $quotedPath $argText; if (`$?) { exit 0 } else { exit 1 }"
Write-Log 'INFO' ('Command: pwsh -NoProfile -Command {0}' -f $command) 'DarkGray'

# Run from the current folder so Rubrik's report files land where the user expects.
& $pwsh -NoProfile -Command $command
$sizingCode = $LASTEXITCODE
Write-Log 'INFO' ('Rubrik script finished with exit code {0}' -f $sizingCode) 'DarkGray'

if ($sizingCode -eq 0) {
    Write-Box @(
        ' DONE - Rubrik''s script finished.',
        '',
        ' Its report files (.html and .csv) were written to the folder you ran this from:',
        ('   ' + (Get-Location).Path)
    ) 'Green'
} else {
    Write-Box @(
        ' Rubrik''s script stopped with an error (see the messages above).',
        '',
        ' If it still says "Method not found ... WithLogging", send the log file',
        ' (path below) to support. It shows exactly which modules were found.'
    ) 'Red'
}
Write-Log 'INFO' ('Log file: {0}' -f $WrapperLogPath) 'Cyan'
exit $sizingCode
