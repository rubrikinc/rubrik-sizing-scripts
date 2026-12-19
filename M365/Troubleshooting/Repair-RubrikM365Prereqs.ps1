#Requires -Version 5.1
<#
.SYNOPSIS
    Fixes the Microsoft sign-in error that stops Rubrik's Get-RubrikM365SizingInfo.ps1:

        InteractiveBrowserCredential authentication failed: Method not found:
        '... BaseAbstractApplicationBuilder`1.WithLogging(IIdentityLogger, Boolean)'

.DESCRIPTION
    That error means an OLD copy of Microsoft's sign-in library (Microsoft.Identity.Client)
    was already loaded in the PowerShell window before the sizing script ran. PowerShell
    cannot unload it, so the fix is: remove the legacy modules that load it, bring the
    modules the sizing script needs up to date, then use a brand-new PowerShell window.

    This script does that safely, in 7 steps:
      1. Looks at this computer          (read-only)
      2. Looks at this PowerShell window (read-only)
      3. Looks at your PowerShell profile (read-only)
      4. Lists the installed modules and the latest available versions (read-only)
      5. Explains what is wrong and what it would change, then asks you to confirm
      6. Applies the fix (only after you type YES)
      7. Re-checks everything and prints the exact next steps

    Everything is written to a log file you can send to support.
    Nothing is installed or removed in -CheckOnly mode.

.PARAMETER CheckOnly
    Diagnose only. Makes no changes.

.PARAMETER Yes
    Skip the "type YES" confirmation (for unattended use).

.PARAMETER LogPath
    Where to write the log. Default: a time-stamped file in your home folder.

.PARAMETER Embedded
    Used by Invoke-RubrikM365Sizing.ps1. Skips the "close this window" instructions,
    because the wrapper starts the sizing script in a clean window by itself.

.EXAMPLE
    pwsh -NoProfile -File ./Repair-RubrikM365Prereqs.ps1 -CheckOnly

.EXAMPLE
    pwsh -NoProfile -File ./Repair-RubrikM365Prereqs.ps1

.NOTES
    Works in PowerShell 7 on macOS, Linux and Windows (and Windows PowerShell 5.1).
    Modules are installed for the current user only, so no admin rights are needed,
    except to remove legacy modules that were installed for all users.
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$Yes,
    [switch]$Embedded,
    [string]$LogPath =(Join-Path $HOME ('Rubrik-M365-Prereq-Fix_{0}.log' -f (Get-Date -Format 'yyyyMMdd-HHmmss')))
)

$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------
$MinExoVersion = [version]'3.4.0'   # Rubrik's script refuses anything older
$LegacyModules = @('AzureAD', 'AzureADPreview')
$GraphModules  = @('Microsoft.Graph.Authentication', 'Microsoft.Graph.Reports', 'Microsoft.Graph.Groups')
$ExoModule     = 'ExchangeOnlineManagement'
$RequiredOrder = @($LegacyModules + $GraphModules + $ExoModule)
$TotalSteps    = 7
$script:StepNo = 0

# ---------------------------------------------------------------------------
# Logging and screen helpers
# ---------------------------------------------------------------------------
function Write-Log {
    param([string]$Level, [string]$Message, [string]$Color = 'Gray', [switch]$FileOnly)
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level.PadRight(5), $Message
    try { Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8 } catch { }
    if (-not $FileOnly) { Write-Host $Message -ForegroundColor $Color }
}
function Write-Info { param([string]$m) Write-Log 'INFO'  ("       $m") 'Gray' }
function Write-Ok   { param([string]$m) Write-Log 'OK'    ("  [ OK ] $m") 'Green' }
function Write-Warn { param([string]$m) Write-Log 'WARN'  ("  [WARN] $m") 'Yellow' }
function Write-Bad  { param([string]$m) Write-Log 'FAIL'  ("  [FAIL] $m") 'Red' }
function Write-Step {
    param([string]$Title)
    $script:StepNo++
    Write-Host ''
    Write-Log 'STEP' ('STEP {0} of {1}: {2}' -f $script:StepNo, $TotalSteps, $Title) 'Cyan'
    Write-Log 'STEP' ('-' * 64) 'Cyan'
}
function Write-Box {
    param([string[]]$Lines, [string]$Color = 'Yellow')
    Write-Host ''
    Write-Log 'INFO' ('=' * 64) $Color
    foreach ($l in $Lines) { Write-Log 'INFO' $l $Color }
    Write-Log 'INFO' ('=' * 64) $Color
}
function Format-Versions { param($Modules) (@($Modules) | ForEach-Object { $_.Version.ToString() }) -join ', ' }

# ---------------------------------------------------------------------------
# Diagnosis: one function used both before and after the fix
# ---------------------------------------------------------------------------
function Get-ModuleInventory {
    $inv = @{}
    foreach ($n in ($GraphModules + $ExoModule)) {
        $inv[$n] = @(Get-Module -ListAvailable -Name $n | Sort-Object Version -Descending)
    }
    return $inv
}

function Get-Findings {
    param($Inventory, $Gallery)
    $findings = New-Object System.Collections.Generic.List[object]
    $actions  = @{}   # key "Type|Name" -> action, so duplicates collapse

    function Add-Action($type, $name, $reason) { $actions["$type|$name"] = [pscustomobject]@{ Type = $type; Name = $name; Reason = $reason } }

    # Legacy modules that are the usual source of the old library
    foreach ($n in $LegacyModules) {
        $found = @(Get-Module -ListAvailable -Name $n)
        if ($found.Count -gt 0) {
            $findings.Add([pscustomobject]@{ Check = $n; Status = 'FIX'; Detail = ('Old module installed (version {0}). It can load an out-of-date sign-in library.' -f (Format-Versions $found)) })
            Add-Action 'Uninstall' $n 'Legacy module that loads an old sign-in library'
        } else {
            $findings.Add([pscustomobject]@{ Check = $n; Status = 'OK'; Detail = 'Not installed (good).' })
        }
    }

    # The four modules the sizing script needs
    foreach ($n in ($GraphModules + $ExoModule)) {
        $latest = $Inventory[$n] | Select-Object -First 1
        $gal    = $Gallery[$n]
        if (-not $latest) {
            $findings.Add([pscustomobject]@{ Check = $n; Status = 'FIX'; Detail = 'Not installed.' })
            Add-Action 'Install' $n 'Required by the sizing script, not installed'
        } elseif ($n -eq $ExoModule -and $latest.Version -lt $MinExoVersion) {
            $findings.Add([pscustomobject]@{ Check = $n; Status = 'FIX'; Detail = ('Version {0} is older than the {1} the Rubrik script requires.' -f $latest.Version, $MinExoVersion) })
            Add-Action 'Install' $n "Older than required minimum $MinExoVersion"
        } elseif ($gal -and $latest.Version -lt $gal) {
            $findings.Add([pscustomobject]@{ Check = $n; Status = 'FIX'; Detail = ('Version {0} installed; latest is {1}.' -f $latest.Version, $gal) })
            Add-Action 'Install' $n "Update from $($latest.Version) to $gal"
        } else {
            $suffix = if ($gal) { ' (latest)' } else { ' (latest not checked)' }
            $findings.Add([pscustomobject]@{ Check = $n; Status = 'OK'; Detail = ('Version {0}{1}' -f $latest.Version, $suffix) })
        }
    }

    # The three Graph modules must all be the same version
    $graphVersions = @($GraphModules | ForEach-Object { $m = $Inventory[$_] | Select-Object -First 1; if ($m) { $m.Version.ToString() } } | Select-Object -Unique)
    if ($graphVersions.Count -gt 1) {
        $findings.Add([pscustomobject]@{ Check = 'Graph modules match'; Status = 'FIX'; Detail = ('The Microsoft.Graph modules are different versions ({0}). They must match.' -f ($graphVersions -join ', ')) })
        foreach ($n in $GraphModules) { Add-Action 'Install' $n 'Make all Microsoft.Graph modules the same version' }
    } elseif ($graphVersions.Count -eq 1) {
        $findings.Add([pscustomobject]@{ Check = 'Graph modules match'; Status = 'OK'; Detail = ('All on version {0}.' -f $graphVersions[0]) })
    }

    $ordered = @($actions.Values | Sort-Object { [array]::IndexOf($RequiredOrder, $_.Name) })
    return [pscustomobject]@{ Findings = $findings; Actions = $ordered }
}

function Show-Findings {
    param($Findings)
    foreach ($f in $Findings) {
        if ($f.Status -eq 'OK') { Write-Ok ('{0}: {1}' -f $f.Check, $f.Detail) }
        else                    { Write-Bad ('{0}: {1}' -f $f.Check, $f.Detail) }
    }
}

# ===========================================================================
# START
# ===========================================================================
if (-not $Embedded) { try { Clear-Host } catch { } }   # fails harmlessly when output is redirected
Write-Box @(
    ' Rubrik M365 sizing script - sign-in problem repair',
    '',
    ' This fixes: "Method not found ... WithLogging(IIdentityLogger, Boolean)"',
    (' Mode      : ' + $(if ($CheckOnly) { 'CHECK ONLY (nothing will be changed)' } else { 'CHECK, then FIX after you confirm' })),
    (' Log file  : ' + $LogPath)
) 'Cyan'
Write-Log 'INFO' ('Script started by user {0} on host {1}' -f $env:USERNAME, [Environment]::MachineName) -FileOnly

# ---------------------------------------------------------------------------
# STEP 1 - This computer
# ---------------------------------------------------------------------------
Write-Step 'Checking this computer'
$osText = try { [System.Runtime.InteropServices.RuntimeInformation]::OSDescription } catch { [Environment]::OSVersion.VersionString }
Write-Info ('PowerShell : {0} ({1})' -f $PSVersionTable.PSVersion, $PSVersionTable.PSEdition)
Write-Info ('System     : {0}' -f $osText)
Write-Log 'INFO' ('PSModulePath: {0}' -f $env:PSModulePath) -FileOnly
if ($PSVersionTable.PSVersion.Major -lt 7) {
    Write-Warn 'You are on Windows PowerShell 5.1. It can work, but PowerShell 7 is recommended (on a Mac it is required: run "pwsh").'
} else {
    Write-Ok 'PowerShell 7 or later.'
}
if ($PSVersionTable.PSVersion.Major -lt 6) {
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
}

# ---------------------------------------------------------------------------
# STEP 2 - Is the old library already loaded in THIS window?
# ---------------------------------------------------------------------------
Write-Step 'Checking whether the sign-in library is already loaded in this window'
$sessionTainted = $false
$loaded = @([AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.GetName().Name -in @('Microsoft.Identity.Client', 'Azure.Identity') })
if ($loaded.Count -eq 0) {
    Write-Ok 'Nothing loaded yet. This window is clean.'
} else {
    $sessionTainted = $true
    foreach ($a in $loaded) {
        $loc = try { $a.Location } catch { '' }
        Write-Warn ('{0} {1} is already loaded from: {2}' -f $a.GetName().Name, $a.GetName().Version, $(if ($loc) { $loc } else { '(unknown)' }))
    }
    Write-Warn 'This is the cause of the error. PowerShell cannot unload it, so this window is no good for the sizing script.'
    Write-Warn 'The folder shown above tells you which module loaded it. You MUST use a new window after the fix.'
}

# ---------------------------------------------------------------------------
# STEP 3 - Profile scripts that might load modules automatically
# ---------------------------------------------------------------------------
Write-Step 'Checking PowerShell profile scripts (these run automatically at start-up)'
$profileFiles = @()
try {
    $profileFiles = @($PROFILE.AllUsersAllHosts, $PROFILE.AllUsersCurrentHost, $PROFILE.CurrentUserAllHosts, $PROFILE.CurrentUserCurrentHost) |
        Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
} catch { }
if (-not $profileFiles) {
    Write-Ok 'No profile scripts found.'
} else {
    foreach ($p in $profileFiles) {
        $hits = @(Select-String -LiteralPath $p -Pattern 'Import-Module|Connect-|AzureAD|\bAz\b|Az\.|Microsoft\.Graph|ExchangeOnline' -ErrorAction SilentlyContinue)
        if ($hits.Count -gt 0) {
            Write-Warn ('Profile {0} loads or connects to modules ({1} line(s)). It may pre-load the old library.' -f $p, $hits.Count)
            foreach ($h in $hits | Select-Object -First 5) { Write-Info ('line {0}: {1}' -f $h.LineNumber, $h.Line.Trim()) }
            Write-Info 'Using "pwsh -NoProfile" in the final steps skips this file.'
        } else {
            Write-Ok ('Profile {0} does not load modules.' -f $p)
        }
    }
}

# ---------------------------------------------------------------------------
# STEP 4 - Installed modules and latest available versions
# ---------------------------------------------------------------------------
Write-Step 'Listing installed modules and checking the PowerShell Gallery for the latest versions'
$inventory = Get-ModuleInventory
$gallery   = @{}
$galleryOk = $true
foreach ($n in ($GraphModules + $ExoModule)) {
    try {
        $f = Find-Module -Name $n -Repository PSGallery -ErrorAction Stop
        $gallery[$n] = [version](($f.Version.ToString() -split '-')[0])
    } catch {
        $gallery[$n] = $null
        $galleryOk = $false
        Write-Log 'WARN' ('Could not look up {0} on the PowerShell Gallery: {1}' -f $n, $_.Exception.Message) -FileOnly
    }
}
if (-not $galleryOk) {
    Write-Warn 'Could not reach the PowerShell Gallery (internet, proxy or firewall?). Updates cannot be checked or installed until it can.'
}
foreach ($n in ($GraphModules + $ExoModule)) {
    $all = $inventory[$n]
    if ($all.Count -eq 0) { Write-Info ('{0}: not installed' -f $n) }
    else { Write-Info ('{0}: installed {1}; latest available {2}' -f $n, (Format-Versions $all), $(if ($gallery[$n]) { $gallery[$n] } else { 'unknown' })) }
}
# Which copy of the sign-in library does each module carry?
foreach ($n in @('Microsoft.Graph.Authentication', $ExoModule)) {
    $m = $inventory[$n] | Select-Object -First 1
    if ($m) {
        Get-ChildItem -LiteralPath $m.ModuleBase -Recurse -Filter 'Microsoft.Identity.Client.dll' -File -ErrorAction SilentlyContinue | ForEach-Object {
            $v = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($_.FullName).FileVersion
            Write-Log 'INFO' ('       {0} {1} carries Microsoft.Identity.Client {2} ({3})' -f $n, $m.Version, $v, $_.FullName) 'DarkGray'
        }
    }
}

# ---------------------------------------------------------------------------
# STEP 5 - Diagnosis and plan
# ---------------------------------------------------------------------------
Write-Step 'What is wrong, and what this script would change'
$before = Get-Findings -Inventory $inventory -Gallery $gallery
Show-Findings $before.Findings
$actions = @($before.Actions)
$confirmed = $false
$cancelled = $false

if ($actions.Count -eq 0) {
    Write-Host ''
    Write-Ok 'No module problems found. The cause is most likely the window you ran the script in (see step 2 and 3).'
} else {
    Write-Host ''
    Write-Log 'INFO' 'Planned changes:' 'White'
    foreach ($a in $actions) {
        Write-Log 'INFO' ('   - {0,-9} {1}  ({2})' -f $a.Type.ToUpper(), $a.Name, $a.Reason) 'White'
    }
    if ($CheckOnly) {
        Write-Info 'Check-only mode: nothing will be changed.'
    } elseif ($Yes) {
        $confirmed = $true
        Write-Info '-Yes was given: continuing without asking.'
    } else {
        Write-Host ''
        Write-Host 'Modules are installed for your user only. Old copies of Microsoft.Graph / Exchange modules are left in place' -ForegroundColor Gray
        Write-Host 'but PowerShell always uses the newest. The legacy AzureAD modules are removed.' -ForegroundColor Gray
        $answer = ''
        try { $answer = Read-Host 'Type YES and press Enter to apply these changes (anything else cancels)' } catch { $answer = '' }
        Write-Log 'INFO' ('User answered: "{0}"' -f $answer) -FileOnly
        if ($answer -ceq 'YES') { $confirmed = $true } else { $cancelled = $true; Write-Warn 'Cancelled. Nothing was changed.' }
    }
}

# ---------------------------------------------------------------------------
# STEP 6 - Apply the fix
# ---------------------------------------------------------------------------
Write-Step 'Applying the fix'
$failures = New-Object System.Collections.Generic.List[string]
if (-not $confirmed) {
    Write-Info 'Skipped (no changes requested or confirmed).'
} else {
    foreach ($a in $actions) {
        try {
            if ($a.Type -eq 'Uninstall') {
                Write-Info ('Removing {0} (all versions)...' -f $a.Name)
                Uninstall-Module -Name $a.Name -AllVersions -Force -ErrorAction Stop
                Write-Ok ('Removed {0}' -f $a.Name)
            } else {
                Write-Info ('Installing latest {0} for the current user (this can take a minute)...' -f $a.Name)
                Install-Module -Name $a.Name -Scope CurrentUser -Repository PSGallery -Force -AllowClobber -ErrorAction Stop
                Write-Ok ('Installed {0}' -f $a.Name)
            }
        } catch {
            $msg = $_.Exception.Message
            Write-Bad ('{0} {1} failed: {2}' -f $a.Type, $a.Name, $msg)
            Write-Log 'FAIL' ($_ | Out-String) -FileOnly
            $failures.Add(('{0} {1}' -f $a.Type, $a.Name))
            if ($a.Type -eq 'Uninstall' -and $msg -match 'denied|administrator|elevat|permission|Access to the path') {
                $isWin = ($PSVersionTable.PSVersion.Major -lt 6) -or $IsWindows
                if ($isWin) {
                    Write-Info 'This module was installed for all users. Open PowerShell as Administrator and run:'
                    Write-Info ('Uninstall-Module -Name {0} -AllVersions -Force' -f $a.Name)
                } else {
                    Write-Info 'This module was installed for all users. Run this one command (it will ask for your Mac password):'
                    Write-Info ('sudo pwsh -NoProfile -Command "Uninstall-Module -Name {0} -AllVersions -Force"' -f $a.Name)
                }
                Write-Info 'Then run this script again.'
            }
        }
    }
}

# ---------------------------------------------------------------------------
# STEP 7 - Re-check and next steps
# ---------------------------------------------------------------------------
Write-Step 'Re-checking and next steps'
if ($confirmed) {
    $after = Get-Findings -Inventory (Get-ModuleInventory) -Gallery $gallery
    Show-Findings $after.Findings
} else {
    Write-Info 'No changes were made, so there is nothing new to re-check.'
    $after = $before
}
$remaining = @($after.Findings | Where-Object { $_.Status -eq 'FIX' })
$exitCode = 0

$howToRun = @(
    ' NEXT STEPS (do these in order):',
    '',
    ' 1. CLOSE this PowerShell window, and every other PowerShell / Terminal window.',
    '    On a Mac, quit Terminal completely (Cmd+Q). This matters: the old library',
    '    stays in memory until the window is closed.',
    '',
    ' 2. Open a NEW Terminal and start a clean PowerShell:',
    '        pwsh -NoProfile',
    '',
    ' 3. Go to the folder that contains the sizing script, for example:',
    '        cd ~/Downloads',
    '',
    ' 4. Run the sizing script:',
    '        ./Get-RubrikM365SizingInfo.ps1',
    '',
    ' 5. A browser window opens. Sign in as a user with the Reports.Read.All,',
    '    User.Read.All and Group.Read.All permissions.',
    '',
    ' If the same error appears again, send the log file (path below) to support.'
)

if ($cancelled) {
    $exitCode = 2
    Write-Box @(' CANCELLED - nothing was changed.', '', ' Run this script again and type YES when asked, or use -Yes.') 'Yellow'
} elseif ($CheckOnly -and $actions.Count -gt 0) {
    $exitCode = 2
    Write-Box @(' CHECK COMPLETE - problems found, nothing was changed.', '', ' Run this script again WITHOUT -CheckOnly to fix them.') 'Yellow'
} elseif ($failures.Count -gt 0 -or $remaining.Count -gt 0) {
    $exitCode = 1
    $lines = @(' NOT FULLY FIXED.', '')
    foreach ($r in $remaining) { $lines += (' - {0}: {1}' -f $r.Check, $r.Detail) }
    foreach ($f in $failures)  { $lines += (' - Step failed: {0} (see messages above)' -f $f) }
    $lines += ''
    $lines += ' Fix the items above, then run this script again.'
    Write-Box $lines 'Red'
} else {
    $fixedText = if ($confirmed -and $actions.Count -gt 0) { ' FIXED - the modules are now correct.' } else { ' CHECKED - the modules were already correct.' }
    if ($Embedded) { Write-Box @($fixedText) 'Green' }
    else           { Write-Box (@($fixedText, '') + $howToRun) 'Green' }
}

if ($sessionTainted -and $exitCode -eq 0 -and -not $Embedded) {
    Write-Box @(' IMPORTANT: this window had the old library loaded (step 2).', ' Do NOT run the sizing script here. Use a new window as in step 1 above.') 'Yellow'
}

Write-Host ''
Write-Log 'INFO' ('Log file: {0}' -f $LogPath) 'Cyan'
Write-Log 'INFO' ('Finished with exit code {0}' -f $exitCode) -FileOnly
exit $exitCode
