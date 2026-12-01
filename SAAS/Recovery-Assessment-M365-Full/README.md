# M365 Recovery Criticality Assessment

Identifies which mailboxes, OneDrive accounts, SharePoint sites, and Teams matter most to your business, groups them into recovery-priority tiers (Critical Group 1 recovers first, then 2, then 3), and estimates how long each tier takes to recover and what downtime would cost. A data-driven starting point for a recovery-sequencing conversation — not a replacement for what you already know about your own environment.

> **v2.0.1**: currency selector, recovery window 1-30 days, Compact and Large RTO presets, `-EntraIdGroup` scoping (Exchange/OneDrive; SharePoint/Teams stay whole-tenant), optional MBS comparison, Business Impact tab and "What is at stake" strip on the Executive Summary. Recovery math is unchanged at defaults. See CHANGELOG.

> **v2.0**: one run produces the interactive report **and** a Summary report (aggregates only, safe to forward). New: Groups & Recovery Model tab (criticality and recovery merged), collapsed group and workload breakdowns, sortable tables, one storage unit (GB/TB toggle), Recovery Insights (outlier objects), hours saved and Group 1 downtime cost avoided, dark theme. Recovery-time constants are unchanged from 3.x.

**Script file:** `Invoke-RecoveryAssessment-M365-Full.ps1`

Looking for the redacted trade-show/demo build instead? It's distributed as a separate script/repo — contact your Rubrik team for it.

## Permissions & Prerequisites

| | Always required | Add `-DetailedSizing` |
|---|---|---|
| **PowerShell** | Windows PowerShell 5.1, or PowerShell 7+ | same |
| **PowerShell modules** | `Microsoft.Graph.Reports`, `Microsoft.Graph.Authentication`, `Microsoft.Graph.Users`, `Microsoft.Graph.Sites` — **all four must be the same version as each other** (2.38.0 or later; see [Updating PowerShell Modules](#updating-powershell-modules)) | + `ExchangeOnlineManagement` 3.0.0 or later |
| **Directory role** | Reports Reader | same, plus a read-only Exchange Online role (e.g. View-Only Recipients) |
| **Graph/API scopes** | `Reports.Read.All`, `User.Read.All`, `Sites.Read.All`, `Group.Read.All` | same as base, plus a separate, second interactive sign-in to Exchange Online (not a Graph scope) |
| **Unlocks** | Full tiering, recovery time, and cost modeling for every workload, plus manager/job title/department enrichment, mailbox-type detection, exact Team-site matching, and a "Filter to Entra ID group" bulk-selection tool | Archive Mailbox and Recoverable Items sizing detail on the Sizing tab |

**As of v3.14.0, `Group.Read.All` is requested by default** (was opt-in via `-Groups` through v3.13.0) — pass `-NoGroups` if you need to skip it, e.g. a customer's security team hasn't approved that scope yet. See [Command-Line Switches](#command-line-switches) below.

**Very large tenants (100,000+ mailboxes/OneDrive accounts/SharePoint sites/Teams combined):** run this from **64-bit PowerShell** (Windows PowerShell's default `powershell.exe`, or PowerShell 7's `pwsh.exe` — both are 64-bit; a 32-bit host caps the process at roughly 2-4 GB of memory regardless of the machine's actual RAM) with several GB of free memory available. This script collects all four workloads' full data into memory before scoring begins, so a tenant this large held alongside its user-enrichment index is a real memory ceiling — the script warns at startup and again mid-run if it detects this scale, but a run at the very largest end can still end in a `System.OutOfMemoryException` with no output files written. If that happens, re-run from 64-bit PowerShell on a machine with more available RAM. `-NoGroups` also helps here: group-membership enrichment is a second, separate bulk `Get-MgUser -All` pull on top of the one already made for base enrichment (Graph only allows one property expanded per query), so skipping it removes an entire extra full-tenant enumeration.

**Extremely large tenants (~900,000+ mailbox/OneDrive/SharePoint/Teams objects combined) and the Interactive report:** the Interactive report embeds each workload's row data as its own block inside the HTML file, and every browser (Chrome, Edge, and every other Chromium/V8-based browser) has a hard-coded ~512 MiB limit on how long a single piece of that data can be — a limit no amount of RAM works around. As of v3.16.11, each workload is embedded separately, comfortably covering every tenant seen to date (largest so far: ~327MB for one workload). A tenant with a single workload significantly larger than that (very roughly, 1,000,000+ objects in one workload alone) could still hit this ceiling and show a blank/broken Interactive report; if that happens, reach out — a further chunking fix would be needed. The Summary report never carries this risk (it has no per-object data at all).

**Tenants where a workload isn't used (e.g. no Teams, or a division with no SharePoint sites):** as of v3.16.13, the script handles a workload coming back with zero objects cleanly - it's tiered and reported as an empty workload (0 rows, real numbers everywhere else) rather than erroring out.

Getting an assembly-load error like `Could not load file or assembly 'Microsoft.Graph.Authentication, Version=...'`, or another module-related failure? → [Updating PowerShell Modules](#updating-powershell-modules) has copy-paste commands to fix it.

**Required tenant setting:** in the M365 admin center, go to Settings → Org settings → Reports, and turn on **"Displayed concealed user, group, and site names in all reports."** Without this, usage reports return anonymized identifiers instead of real names, and the assessment won't be usable.

## Quick Start

```powershell
.\Invoke-RecoveryAssessment-M365-Full.ps1
```

Defaults: 180-day usage window (`-Period D180`), 7-day recovery window, Auto-selected RTO preset, downtime cost per hour not set (enter it in the report, or pass `-DowntimeCostPerHour`, to see cost avoided), output to a timestamped folder (`.\M365CriticalityAssessment_yyyyMMdd_HHmmss\`) in the current directory. That single command already covers full tiering, recovery time, cost modeling, enrichment, and Entra ID group data for every workload — everything below is optional.

## Command-Line Switches

**No tenant access?** `-OfflinePath <folder>` runs from usage reports exported from the admin center - see [Running offline](#running-offline-no-tenant-access) at the bottom of this file.

Every switch below can be combined with any other. All of them are optional — the plain `.\Invoke-RecoveryAssessment-M365-Full.ps1` command above already runs the full assessment.

```powershell
.\Invoke-RecoveryAssessment-M365-Full.ps1 -CriticalGroupCount 10
```
Number of criticality groups the interactive report opens with (3-12, default 3). The **low-activity group is always one more**: 10 criticality groups gives 11 groups, and Group 11 is the low-activity group (no ABR priority, recovered by Mass Recovery). Above 3 groups the Recovery Window (RTO) targets default to **Enterprise Plus**, sized to the tenant: Group 1 at Day 1 (24 hr or less on a small tenant), the last group at the tenant's whole-tenant ABR time, and the groups in between spaced so each is a bit larger than the one before. Every target stays editable. You can also change the number live in the report under **Groups & Recovery Model -> Scoring & Recovery inputs -> Recovery modeling inputs -> Criticality groups**. The per-workload CSVs and the Summary report keep the 3-group baseline; the interactive report applies the chosen count (and Export overrides carries group names such as "Critical Group 7").

```powershell
.\Invoke-RecoveryAssessment-M365-Full.ps1 -SiteLookup
```
**Opt-in.** The Graph SharePoint usage report sometimes returns a blank **Site URL** (only the owner group name and Site Id come back). Typical reasons are a Microsoft-side reporting problem or delay, or a tenant with Customer Lockbox or BYOK enabled. By default the script does not try to fix that: exports identify those sites by owner and Site Id (the CSV exports carry a `SiteId` column) and the console tells you how many sites are affected. Add `-SiteLookup` and the script looks up each active site's real URL and title through Microsoft Graph (batched 20 at a time, using the `Sites.Read.All` scope it already requests), so exports show the site URL as the identifier and the site title as the name.

Sites the signed-in account cannot open (typically private Team and Microsoft 365 group sites) come back as `HTTP 403 Access denied` and stay unresolved; the console reports how many. Running with the Enterprise App (certificate, application permissions; see `-ShowEnterpriseAppGuide`) is not limited by site membership and resolves them.

It adds time: an estimate, not a measured figure, is roughly a minute per 1,000-2,000 sites (more if Graph throttles), so a few hundred sites is seconds and tens of thousands can take an hour or more. `-SiteLookupGroup1Only` limits it to Group 1 sites, and `-SiteLookupMaxMinutes` (default 15) stops it at that time budget and keeps whatever resolved. Progress and a time-left estimate print as it runs. Not used in offline mode (the admin center export normally includes the URL).

```powershell
.\Invoke-RecoveryAssessment-M365-Full.ps1 -NoGroups
```
Opts out of Entra ID group data collection. By default (as of v3.14.0), every run resolves each user's group membership — via its own separate bulk directory pull alongside the one the base assessment already does (Microsoft Graph only allows one property expanded per user query, so the two can't be combined) — and surfaces a "Filter to Entra ID group" bulk-selection tool on the Groups & Recovery Model tab, so you can filter to a specific department/team and mass-reassign everyone in it to a tier in one motion. This requests one additional Graph scope, `Group.Read.All`, on every run, plus that extra directory pull. Use `-NoGroups` if that's not acceptable yet (e.g. a customer's security team hasn't approved the scope), or to cut collection time/memory on a very large tenant — it drops the extra scope request, the extra pull, and the group filter/column disappear for that run.

```powershell
.\Invoke-RecoveryAssessment-M365-Full.ps1 -DetailedSizing
```
Adds Archive Mailbox storage/item counts and Recoverable Items folder storage/items to the Sizing tab. This is **not** a Graph permission — it needs the `ExchangeOnlineManagement` PowerShell module and a **second, separate interactive sign-in to Exchange Online** (a second MFA prompt, distinct from the Graph sign-in the base assessment uses). The account you sign in with needs a read-only Exchange Online RBAC role — **View-Only Recipients** is enough; nothing broader is required. It runs last, after every other export has already succeeded, and it loops over every active mailbox one at a time, so it's the slowest part of the run on a large tenant — a failure here never affects the rest of the report. Without this switch, the Sizing tab still shows Exchange/OneDrive/SharePoint totals and Archive Mailbox **count** (free, from data already collected) — just not Archive storage or Recoverable Items detail.

```powershell
.\Invoke-RecoveryAssessment-M365-Full.ps1 -DowntimeCostPerHour 25000
```
Sets the $/hour used for every downtime-cost figure in the report. Defaults to 0 (hours saved only; the report prompts for a rate); override with the customer's real number when known.

```powershell
.\Invoke-RecoveryAssessment-M365-Full.ps1 -OverridesFile .\overrides.json
```
Seeds manual tier overrides from a JSON file exported by a prior run's "Export overrides" button in the report, so corrections persist across re-runs.

```powershell
.\Invoke-RecoveryAssessment-M365-Full.ps1 -CompareTo .\M365CriticalityAssessment_20260615_090000
```
Diffs this run against a prior run's output folder and adds a "Changes Since Last Run" tab to the report.

```powershell
.\Invoke-RecoveryAssessment-M365-Full.ps1 -SkipHtmlReport
```
Writes the CSVs and manifest but skips generating the HTML report.

```powershell
.\Invoke-RecoveryAssessment-M365-Full.ps1 -ShowEnterpriseAppGuide
```
Prints unattended/Enterprise App setup instructions and exits without running the assessment.

```powershell
.\Invoke-RecoveryAssessment-M365-Full.ps1 -TenantId <tenant-id> -ClientId <client-id> -CertificateThumbprint <thumbprint>
```
Connects via an Enterprise App (application permissions, certificate auth) instead of an interactive delegated sign-in, for scheduled/unattended runs. All three parameters are required together — see "Running as an Enterprise App" below.

```powershell
.\Invoke-RecoveryAssessment-M365-Full.ps1 -GraphTimeoutSeconds 1800
```
Raises the Microsoft Graph client timeout beyond the default of 900 seconds (15 minutes). On a very large tenant, the profile-enrichment step (`Get-MgUser -All`) can take long enough that the Graph SDK's own default timeout cancels the request mid-run — this shows up as `WARNING: User profile enrichment failed (...HttpClient.Timeout... elapsing.)` and silently drops JobTitle/Department/Manager/Groups enrichment for every row. 900 seconds comfortably covers every tenant size seen so far; raise it further only if you see that warning.

```powershell
.\Invoke-RecoveryAssessment-M365-Full.ps1 -EntraIdGroup "Finance Staff","Legal"
```
Limits **Exchange and OneDrive** to the members of the named Entra ID group(s) (display names or object IDs; comma-separated or repeated; nested groups resolve to users). Sizing, Group 1-3 and recovery times are then calculated for that population and the report is labelled as scoped on every tab, the Summary, PDFs and CSV. **SharePoint and Teams cannot be split by user**, so they are always whole-tenant; on a scoped run they are left out of the recovery figures by default. Needs `Group.Read.All`; fails with a clear message if a group is missing, ambiguous (use the object ID), has no user members, or if report names are concealed so no member matches. Not available with `-NoGroups` or `-OfflinePath`. Shared, group and room mailboxes are not attributed to a user and fall outside a scoped view.

In the Interactive report a scoped run adds two toggles under the recovery ladder: **View** (scoped group(s) vs entire tenant) and **Include SharePoint and Teams** (off by default on scoped runs). Every user is kept in the file, so the entire-tenant view works offline. The Sizing tab shows scoped and entire-tenant figures side by side. The SharePoint/OneDrive restore-thread tier always follows the whole tenant's object count. CSVs and console output written by the script itself remain whole-tenant.

```powershell
.\Invoke-RecoveryAssessment-M365-Full.ps1 -EntraIdGroup "Finance Staff" -ScopeOnly
```
Drops out-of-scope Exchange and OneDrive rows from the Interactive report (for customers who do not want other users' data in the file). The entire-tenant view is then unavailable.

```powershell
.\Invoke-RecoveryAssessment-M365-Full.ps1 -RecoveryWindowDays 14
```
Recent-data window for the recovery model, **1-30 days** (default 7). 1-7 scales the 7-day activity report; 8-30 interpolates between the 7-day and 30-day reports (pulled automatically; offline runs need the three `*_30d.csv` exports, otherwise the window is limited to 7 with a warning). A longer window treats more data as recent, so Group 1 holds fewer objects for the same budget.

```powershell
.\Invoke-RecoveryAssessment-M365-Full.ps1 -RTOPreset Compact
```
`Auto` (default), `Compact` (1/2/4 h), `Standard` (4/24/72 h), `Enterprise` (24/120/240 h), `Large` (72/240/480 h), or `Enterprise Plus`. Auto follows the whole-tenant Mass Recovery time: up to 3 days Compact, 3-10 days Standard, 10-45 days Enterprise, over 45 days Large. A preset whose Group 1 budget would swallow a whole workload steps down one preset.

```powershell
.\Invoke-RecoveryAssessment-M365-Full.ps1 -Currency EUR
```
Currency code shown on downtime-cost figures (USD default; also selectable in the report header). Label only: no exchange rates are applied, so enter the rate in that currency.

## Other switches

- `-OutputPath <folder>`: where CSVs, the HTML reports and the raw exports are written. Defaults to a timestamped `M365CriticalityAssessment_<date>_<time>` folder in the current directory.
- `-CustomerName "<name>"`: the customer label shown in the report header and titles. Defaults to the signed-in account's domain.
- `-RecoveryLicenseTier Auto|0-1k|1k-5k|5k-15k|15k-50k|50k+`: the SharePoint/OneDrive restore-thread tier. `Auto` (default) picks it from the tenant's object count; changeable live in the report.
- `-Group1TargetHours`, `-Group2TargetHours`, `-Group3TargetHours`: explicit cumulative RTO targets in hours. They always win over `-RTOPreset`.
- `-IncludeGroupConnectedSites`: keep SharePoint sites that belong to Microsoft 365 Groups or Teams as their own rows (by default they are treated as part of the team and not double counted).
- Scoring weights and keywords (`-MailboxWeights`, `-OneDriveWeights`, `-SharePointWeights`, `-TeamsWeights`, `-TitleWeights`, `-TitleWeightContribution`, `-HubSiteKeywords`, `-HubSiteBonus`): see `Get-Help .\Invoke-RecoveryAssessment-M365-Full.ps1 -Parameter *`; the Methodology & Glossary tab lists the current values.

## What You Get

- `Mailboxes.csv`, `OneDrive.csv`, `SharePointSites.csv`, `Teams.csv` — full metric detail and tier assignment per object.
- `_MasterSummary.csv` — every object across all four workloads in one file.
- `Interactive_CriticalityAssessment_Report.html` — the interactive report (see below). `-SkipHtmlReport` to turn both HTML reports off.
- `Summary_CriticalityAssessment_Report.html` — a small, static, aggregate-only companion report (see below).
- `EnterpriseApp-Setup-Guide.md` — setup steps for unattended/scheduled use, written every run.
- `_RunManifest.txt`, `_ReportData.json`, `raw\` — run metadata and untouched source data, useful for auditing or for a later run's `-CompareTo`.


## Licensed users, shared mailboxes, and unlicensed mailboxes

Microsoft's mailbox usage report no longer returns a usable `Recipient Type`, so the assessment classifies mailboxes from **assigned licenses** (`assignedLicenses`, covered by `User.Read.All` - no extra permission):

| Mailbox | Treated as | In the report |
|---|---|---|
| Has at least one license (enabled or disabled) | Licensed user | Counts toward the Rubrik license quote; sized |
| No license and either the account is disabled, or the mailbox has the 50 GB limit Exchange gives shared/resource mailboxes; or no matching user account (group mailbox) | Shared / group / other | Protected and sized, **no Rubrik license needed** |
| No license, account enabled | Unlicensed user | **Excluded** from every figure (Rubrik does not protect these); shown as a single excluded count on the Sizing tab |

The Sizing tab shows **Licensed users** (license basis), **Total protected mailboxes** (count, storage, items for onboarding estimates), and **Licensed users by plan** (E1/E3/E5/E7, F1/F3, A1/A3/A5, Business Basic/Standard/Premium, GCC G1/G3/G5, Exchange-only plans, including the no-Teams and EEA variants, plus the standalone Exchange Online Archiving add-on count). Each user is counted once, under their highest plan. The plan map is built from Microsoft's licensing reference; any SKU not in it is listed under "Other (unrecognized)" with its SKU id so it can be added. Free and add-on SKUs (Power BI/Fabric free, Power Automate free, Copilot, Microsoft 365 Apps) don't count as a mailbox license.

Without Exchange Online, shared mailboxes are an **estimate**: a shared mailbox that is enabled, unlicensed, and has a non-default mailbox limit looks like an unlicensed user and is excluded. Running with `-DetailedSizing` also looks up shared, room, and equipment mailboxes in Exchange Online (`Get-EXOMailbox`) and uses that list as the authority, so those mailboxes are always counted as shared and protected. If license data can't be collected (or almost no mailbox matches a user, e.g. when Microsoft 365 report names are concealed), nothing is excluded, mailboxes are shown as unclassified, and the report says so.

## The Interactive Report

A single, self-contained HTML file — no server or installation needed to view it. Scoring weights, RTO targets, recovery window, and downtime cost all recompute live in your browser, so you can explore "what if" scenarios without re-running the script.

**Tabs:** Executive Summary, Business Impact (top 10 objects per workload, with a Mask names toggle), Report (detailed breakdown), Recovery Playbook, Groups & Recovery Model (live scoring controls, RTO modeling and manual tier overrides), Recovery Insights, Methodology & Glossary, Sizing, and Changes Since Last Run (when `-CompareTo` is used).

The Executive Summary header has a currency selector, and under the recovery ladder an optional **Microsoft 365 Backup (MBS) comparison** (editable restore rate, default 2 TB/hr) that adds a small "ABR vs MBS downtime avoided" callout; the headline stays Rubrik Mass Recovery.

Two PDF export options — **One Page Summary** and **Full Report** — both computed fresh from whatever's on screen at export time.

Manual overrides: every row's tier is a dropdown; changing it always wins over the computed tier. `Export overrides` downloads a JSON file — pass it back in via `-OverridesFile` on a later run so overrides persist.

`Export Criticality Groups (CSV)` downloads one CSV listing every object across all four workloads with its final tier — reading the live, on-screen state at the moment you click it, so any manual overrides or mass-reassignments you've made are included, not just what the script originally computed. Meant as a hand-off file for downstream automation (e.g. a script that calls RSC to create or update criticality groups from this list).

**Large tenants:** the Groups & Recovery Model tab's tables render only the top 500 rows per section by score (highest-priority objects first), not every object — a tenant with tens of thousands of objects per workload would otherwise hang the browser building that many table rows at once. A "Show all N rows" button appears whenever a table is capped, for anyone who needs the full list on screen. Search and filters still run against every object regardless of the cap, so searching for one specific person or site always finds it.

## The Summary Report

A second, much smaller HTML file, generated alongside the interactive report on every run. It embeds no per-object data at all — no names, no identifiers, no row-level table — only pre-computed totals: recovery times and downtime cost avoided per group, object counts per tier per workload, and tenant-wide sizing. Nothing recomputes live in the browser; it's meant to be the file you can email, forward, or open on a phone without a multi-hundred-MB attachment, and to walk through with a customer before diving into the interactive report for row-level detail and live customization. Has its own "Print / Save as PDF" button.

## How Tiering Works

Every object gets a composite score from weighted, normalized metrics, so a mailbox's item count can't be swamped by a OneDrive account's byte count. Mailboxes, OneDrive, and SharePoint are walked into Critical Group 1 (highest priority) until adding the next object would exceed Group 1's recovery-time budget, then into Group 2 against its own remaining budget, then Group 3. Teams has no independent recovery-time model, so it's split into even thirds by score instead.

| Tier | Meaning |
|---|---|
| Critical Group 1 | Recovers first — highest priority within its time budget |
| Critical Group 2 | Recovers next, within its own remaining budget |
| Critical Group 3 | Recovers last among still-active objects |
| Group 4 | Minimal activity in the period; recovered via bulk Mass Recovery, not on the critical path |

**RTO presets:**

| Preset | Group 1 | Group 2 | Group 3 | Auto picks it when whole-tenant Mass Recovery is |
|---|---|---|---|---|
| Compact | 1h | 2h | 4h | up to 3 days |
| Standard | 4h | 24h | 72h | 3-10 days |
| Enterprise | 24h | 5 days | 10 days | 10-45 days |
| Large | 3 days | 10 days | 20 days | over 45 days |
| Auto (default) | Picks one of the above from an early tenant-wide recovery-time estimate | | | |
| Custom | Any values you pass explicitly via `-Group1/2/3TargetHours` — always wins over a preset |

Every scoring weight can be adjusted at the command line or live in the report; the Methodology & Glossary tab shows the full current list. `-TierSplit` reshapes Teams' thirds.

## Running as an Enterprise App (Unattended Use)

For scheduled or recurring runs without an interactive sign-in. Run `-ShowEnterpriseAppGuide` for exact, copy-paste setup steps — this script never creates the app registration or handles a secret/certificate itself; that should go through your own security/identity team's sign-off. Once set up, run with `-TenantId`, `-ClientId`, and `-CertificateThumbprint` instead of interactive sign-in.

## Known Limitations

- SharePoint "broad access across the org" is an activity proxy (page views + active files), not a true unique-accessor count.
- The mailbox-type classifier and hub-site detection use heuristics, not authoritative directory reads.
- Recovery-time modeling assumes flat throughput caps regardless of slice size, matching the underlying recovery-time calculator's own formulas.

## Updating PowerShell Modules

**Minimum versions:** `Microsoft.Graph.Authentication`, `Microsoft.Graph.Users`, `Microsoft.Graph.Reports`, and `Microsoft.Graph.Sites` all ship together as one family and must be **the same version as each other** — 2.38.0 or later. `ExchangeOnlineManagement` (only needed for `-DetailedSizing`) needs 3.0.0 or later; if you're on PowerShell 7, versions 3.10.0+ additionally require PowerShell 7.6 or later (Windows PowerShell 5.1 is unaffected either way).

By far the most common real-world failure isn't a module being too old — it's the four Graph modules being **mismatched versions of each other** (e.g. `Microsoft.Graph.Users` updated but `Microsoft.Graph.Authentication` didn't), which throws an assembly-load error that names a specific version it can't find, like:

```
Could not load file or assembly 'Microsoft.Graph.Authentication, Version=2.39.0.0, Culture=neutral,
PublicKeyToken=31bf3856ad364e35' or one of its dependencies. The system cannot find the file specified.
```

That happens when a partial `Update-Module`, multiple side-by-side installs, or a manually-copied module left the four Graph submodules out of sync. The fix is a clean uninstall of every installed version of every `Microsoft.Graph.*` module, followed by a fresh install of just the four this script needs — **run this in a brand-new PowerShell window**, not the one that hit the error (a session that already loaded a mismatched assembly can't unload it mid-run):

```powershell
# 1. See what's currently installed (useful to save/screenshot if the issue persists after this)
Get-InstalledModule -Name Microsoft.Graph* | Select-Object Name, Version | Sort-Object Name, Version

# 2. Uninstall every installed version of every Microsoft.Graph* module
Get-InstalledModule -Name Microsoft.Graph* | ForEach-Object {
    Write-Host "Removing $($_.Name) $($_.Version)..." -ForegroundColor Yellow
    Uninstall-Module -Name $_.Name -AllVersions -Force -ErrorAction SilentlyContinue
}

# 3. Filesystem sweep - catches leftover module folders PowerShellGet's own uninstall
#    sometimes can't clean up (partial installs, or a module that was manually copied
#    in rather than installed via Install-Module). Reads $env:PSModulePath directly
#    instead of guessing paths, so this works on Windows PowerShell or PowerShell 7,
#    on Windows or macOS, regardless of how PowerShell itself was installed.
($env:PSModulePath -split [IO.Path]::PathSeparator) | ForEach-Object {
    if (Test-Path $_) {
        Get-ChildItem -Path $_ -Directory -Filter 'Microsoft.Graph*' -ErrorAction SilentlyContinue |
            ForEach-Object {
                Write-Host "Deleting leftover folder: $($_.FullName)" -ForegroundColor Yellow
                Remove-Item -Path $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
            }
    }
}

# 4. Reinstall only what this script needs - CurrentUser scope, no admin/sudo required
'Microsoft.Graph.Authentication', 'Microsoft.Graph.Users', 'Microsoft.Graph.Reports', 'Microsoft.Graph.Sites' | ForEach-Object {
    Write-Host "Installing $_..." -ForegroundColor Cyan
    Install-Module -Name $_ -Scope CurrentUser -Force -AllowClobber
}

# 5. Verify - should show exactly these 4 modules, one version each, no duplicates
Get-InstalledModule -Name Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Reports, Microsoft.Graph.Sites |
    Select-Object Name, Version
```

If you're also using `-DetailedSizing`, do the same for `ExchangeOnlineManagement` (a separate module family, not touched by the steps above):

```powershell
Uninstall-Module ExchangeOnlineManagement -AllVersions -Force -ErrorAction SilentlyContinue
Install-Module ExchangeOnlineManagement -Scope CurrentUser -Force -AllowClobber
```

Open a brand-new PowerShell window before running the assessment again.


---

## Running offline (no tenant access)

Use this when your security team will not approve running the script against your tenant. You export usage reports from the Microsoft 365 admin center into a folder, then run the script against that folder. **No sign-in, no Graph or Exchange connection, no app consent.** The script only reads the CSV files you give it.

Offline runs are **reduced confidence** (see [What offline mode cannot show](#what-offline-mode-cannot-show)).

### Step 1 - Export the reports

**Who:** anyone with the **Reports Reader** role (or Global Reader / Global Admin).
**Where:** [admin.microsoft.com](https://admin.microsoft.com) -> **Reports -> Usage**. Pick the report, set the period (top right), click **Export** (top right of the table).

> **Important - concealed names must be turned off first.** Many tenants hide real user, group and site names in usage reports (exports show 32-character hashes such as `B8CD4590FAA61BD1EA95298F11203093` instead of names, and the admin center shows *"Information is concealed for privacy"*). With hashed names the offline assessment cannot match mailboxes to licenses, cannot show real names in the report, and Teams rows lose their IDs. **Turn the setting off before exporting, then turn it back on afterward.**
>
> 1. Sign in to [admin.microsoft.com](https://admin.microsoft.com) as a **Global Administrator** (Reports Reader cannot change this setting).
> 2. Go to **Settings -> Org settings**, open the **Services** tab, and select **Reports**.
> 3. **Clear** the checkbox *"Display concealed user, group, and site names in all reports"* and click **Save**.
> 4. Export all the reports below. Open one file and confirm it shows real names (for example `user@company.com`), not hashes. If it still shows hashes, wait a few minutes and re-export.
> 5. When all exports are done, return to the same page, **re-check** the box and **Save** to restore your privacy setting.
>
> The change is recorded in the audit log and your privacy or security team may need to approve it. If it cannot be turned off, the offline assessment still runs, but mailbox license classification is unavailable, names in the report are hashes, and results are lower confidence still.

Create one empty folder, for example `C:\RubrikAssessment\input\`, and save each export into it **with exactly the file name shown**:

| # | Where to find it (Reports -> Usage ->) | Period | Save as |
|---|---|---|---|
| 1 | **Email activity** | 180 days | `email_activity.csv` |
| 2 | **Email activity** | 7 days | `email_activity_7d.csv` |
| 3 | **Mailbox usage** | 180 days | `mailbox_usage.csv` |
| 4 | **OneDrive** -> *Activity* tab | 180 days | `onedrive_activity.csv` |
| 5 | **OneDrive** -> *Activity* tab | 7 days | `onedrive_activity_7d.csv` |
| 6 | **OneDrive** -> *Usage* tab | 180 days | `onedrive_usage.csv` |
| 7 | **SharePoint** -> *Site usage* tab | 180 days | `sharepoint_usage.csv` |
| 8 | **SharePoint** -> *Site usage* tab | 7 days | `sharepoint_usage_7d.csv` |
| 9 | **Microsoft Teams** -> *Team usage* tab (optional) | 180 days | `teams_team_activity.csv` |

| 10 | **Email activity** | 30 days (optional) | `email_activity_30d.csv` |
| 11 | **OneDrive** -> *Activity* tab | 30 days (optional) | `onedrive_activity_30d.csv` |
| 12 | **SharePoint** -> *Site usage* tab | 30 days (optional) | `sharepoint_usage_30d.csv` |
Notes:

- Every file except the Teams file and the 30-day files is required; the script stops and names anything missing. Without the Teams file, Teams is reported as not modeled.
- Use the same long period for every file except the 7-day and 30-day ones. If you pick a period other than 180 days, pass the matching `-Period` (`D30`, `D90`) when you run the script. The script checks each file's *Report Period* column and warns on a mismatch. It also rejects any file missing its key column (a wrong export).
- The **7-day files drive the recent-data (ABR) recovery estimate** and cannot be skipped or substituted.
- Files 10-12 (30-day) are optional. With them, `-RecoveryWindowDays` can be set anywhere from 1 to 30; without them the window is limited to 7 days and the script warns.
- For Teams, open the **Team usage** tab (not *User activity*) and use the **Export** link at the **bottom-left of the team table** (it shows an item count, e.g. "13 items"). Do not use the Export links above the charts; they export daily totals (for example `TeamsTeamCounts...csv`, columns `PublicTeams, PrivateTeams, ...`), not one row per team. The script rejects a file without a `Team Id` column and runs without Teams.
- Do not open and re-save the CSVs in Excel (it can change encoding and dates). Save them straight from the browser download.

**Sending to Rubrik:** zip the folder. The files contain user principal names and object sizes/activity counts, no content. Use your normal secure transfer.

### Step 2 - Run the script offline

On any Windows machine with PowerShell 5.1 or later. The Microsoft Graph and Exchange modules are **not** needed.

```powershell
.\Invoke-RecoveryAssessment-M365-Full.ps1 -OfflinePath C:\RubrikAssessment\input -Period D180
```

(For the Preview script, use `Invoke-RecoveryAssessment-M365-Preview.ps1` with the same switch.)

What happens:

1. The script lists each expected file as found / missing, with its size.
2. If a required file is missing, it stops and names it. Missing optional files are noted and the run continues.
3. It builds the same HTML reports and CSVs as a live run. Open `Interactive_CriticalityAssessment_Report.html` as usual.

### What offline mode cannot show

The report carries an **"Offline run - reduced confidence"** banner and a row in *Data quality & coverage* listing what was skipped:

- **User profile enrichment** (job title, department, manager, Entra groups): title-weight scoring and group/department filters are empty.
- **License-based mailbox classification:** unlicensed and shared mailboxes cannot be told apart from licensed ones, so mailbox counts may be overstated.
- **Site URLs:** if the admin center export has a blank Site URL (see `-SiteLookup` above for why this happens), offline mode cannot look it up. Sites are then identified by owner and Site Id only.
- **Team-to-site mapping:** Team sites are matched by heuristic only, so Teams/SharePoint overlap is approximate.
- **Archive mailbox and Recoverable Items sizes** (`-DetailedSizing` is ignored offline): Exchange sizing is understated by the Recoverable Items amount.

Do not compare an offline report directly with a live run on the same tenant. When the customer's security team later approves a live run, re-run without `-OfflinePath`.
