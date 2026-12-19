# Troubleshooting: "Method not found ... WithLogging" sign-in error

A launcher and repair tool for `Get-RubrikM365SizingInfo.ps1` (written against v6.3).
It does not modify the sizing script.

## The problem

Running the Rubrik script fails at the Microsoft Graph sign-in:

```
Connect-MgGraph: Get-RubrikM365SizingInfo.ps1:493
InteractiveBrowserCredential authentication failed: Method not found:
'!0 Microsoft.Identity.Client.BaseAbstractApplicationBuilder`1.WithLogging(
 Microsoft.IdentityModel.Abstractions.IIdentityLogger, Boolean)'.
...
OperationStopped: Get-RubrikM365SizingInfo.ps1:159
Authentication needed. Please call Connect-MgGraph.
```

Seen on macOS with PowerShell 7. The second error ("Authentication needed") is only a
knock-on effect of the first.

## Why it happens

- Microsoft's sign-in library (`Microsoft.Identity.Client`, "MSAL") is loaded into the
  PowerShell process once. PowerShell cannot unload it or swap it for a newer copy.
- If an **older** copy is already loaded when `Connect-MgGraph` runs, the Graph module asks
  it for a method it does not have (`WithLogging(IIdentityLogger, Boolean)`) and fails.
- Usual sources of the old copy: the legacy `AzureAD` / `AzureADPreview` modules, an
  out-of-date `Microsoft.Graph` or `ExchangeOnlineManagement` install, mismatched
  `Microsoft.Graph.*` versions, or a PowerShell profile that loads modules at start-up.
- Re-running in the same window never helps, because the old copy stays loaded.

### Why Rubrik's script does not recover from it

Rubrik's v6.3 script already handles this family of error for the **Exchange Online** step
(`Test-ExoBrokerAssemblyConflict`, `Write-ExoBrokerRemediation`, a device-code retry, and
a minimum `ExchangeOnlineManagement` of 3.4.0). The **Microsoft Graph** step (line 493) has
no equivalent. In addition:

- The script does not set `$ErrorActionPreference = 'Stop'`, so a non-terminating
  `Connect-MgGraph` error is not caught by the surrounding `try/catch`. The script
  carries on and fails later with the confusing "Authentication needed" message.

## The fix

1. Remove the legacy `AzureAD` and `AzureADPreview` modules.
2. Update `Microsoft.Graph.Authentication`, `Microsoft.Graph.Reports`,
   `Microsoft.Graph.Groups` (all the same version) and `ExchangeOnlineManagement`.
3. Run Rubrik's script in a **new, clean** PowerShell process (`pwsh -NoProfile`).

## What is in this folder

| File | What it does |
|---|---|
| `Invoke-RubrikM365Sizing.ps1` | The launcher. Step 1: repair check. Step 2: runs Rubrik's script unchanged in a clean process and passes your options through. |
| `Repair-RubrikM365Prereqs.ps1` | The repair tool. Checks first, asks you to type `YES`, then fixes. Can be run on its own. |
| `README.md` | This file. |

The launcher finds `Get-RubrikM365SizingInfo.ps1` in this folder, in its parent folder (`M365/`), or in the
current folder. Use `-SizingScriptPath` to point at it anywhere else.

## How to use

On the Mac (PowerShell 7). Run from this folder:

```powershell
pwsh -NoProfile -File ./Invoke-RubrikM365Sizing.ps1
```

Pass Rubrik's own options after it, exactly as you would to their script:

```powershell
pwsh -NoProfile -File ./Invoke-RubrikM365Sizing.ps1 -Period 30 -AnnualGrowth 20 -SkipArchiveMailbox $true
```

To only look, without changing anything:

```powershell
pwsh -NoProfile -File ./Repair-RubrikM365Prereqs.ps1 -CheckOnly
```

### Options

| Option | Applies to | Meaning |
|---|---|---|
| `-SizingScriptPath <path>` | launcher | Where Rubrik's script is, if not beside the launcher. |
| `-SkipPrereqRepair` | launcher | Skip the module check; still runs Rubrik's script in a clean process. |
| `-AutoApprove` | launcher | Apply module fixes without asking for `YES`. |
| `-WrapperLogPath <path>` | launcher | Log file. Default: a time-stamped file in your home folder. |
| `-CheckOnly` | repair | Diagnose only; change nothing. |
| `-Yes` | repair | Skip the `YES` prompt. |
| `-LogPath <path>` | repair | Log file. |

Exit codes (repair): `0` fine, `1` problems it could not fix, `2` problems found but nothing
changed (check-only, or you did not confirm).

## What gets changed on the computer

- Removes `AzureAD` / `AzureADPreview` if present (all versions). If they were installed
  for all users this needs admin rights; the script prints the exact command.
- Installs the latest of the four modules **for the current user only**. Older copies are
  left in place; PowerShell uses the newest.
- Nothing is changed until you type `YES` (or pass `-Yes` / `-AutoApprove`).
- Everything it does is written to the log file.
