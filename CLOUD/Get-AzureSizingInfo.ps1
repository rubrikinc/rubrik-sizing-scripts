#requires -Version 7.0
<#requires -Modules Az.Accounts, Az.Aks, Az.Compute, Az.Storage, Az.Sql, Az.SqlVirtualMachine, Az.ResourceGraph, Az.Monitor, Az.Resources, Az.RecoveryServices, Az.CostManagement, Az.CosmosDB
#>

<#
.SYNOPSIS
Gets all Azure VM Managed Disk and/or Azure SQL information in the specified subscription(s).

.DESCRIPTION
*** DECOMMISSION NOTICE: this PowerShell script will be decommissioned on 1st Feb 2027. ***
*** Use the Python cloud sizing scripts instead: https://github.com/scaledata/sizing_apps/tree/master/sizing_scripts/cloud/python ***

The "Get-AzureSizingInfo.ps1" script collects metadata about resources in Azure that Rubrik supports. This includes
but is not limited to: Azure VMs, Azure VMs with Microsoft SQL, Azure Managed Disks, Azure SQL, Azure Managed Instances,
Azure Database for PostgreSQL Flexible Server, Azure Storage Accounts, Azure Blob storage and Azure Files.

There are options to restrict where and what resources are reported on. See the parameters section for more details.

To prepare to run this script from the Azure Cloud Shell (preferred) system do the following:

  1. If you are unfamiliar with Azure Cloud Shell go to this link to learn about it:
      https://docs.microsoft.com/en-us/azure/cloud-shell/overview

  2.  Verify that the Azure AD account that will be used to run this script has the "Reader" and "Reader and Data Access"
      roles on each subscription to be scanned.

  3. Login to the Azure Portal using the user that was verified above.
  
  4. Open the Azure Cloud Shell

  5. Install the additional modules not pre-installed in Azure Cloud Shell by running the following commands:

      "Install-Module Az.CostManagement"

     Optional modules. If one is missing, the script warns and skips only that collection:

      "Install-Module Az.PostgreSqlFlexibleServer"   (Azure PostgreSQL Flexible Server inventory)
      "Install-Module Az.DataProtection"             (Azure Backup for Blobs and PostgreSQL, stored in Backup Vaults)

  6. Upload the "Get-AzureSizingInfo.ps1" script using Azure Cloud Shell.

To prepare to run this script from a local system do the following:

  1. Install Powershell 7
  
  2. Install the Azure Powershell modules that are required by this script by running the command:

      "Install-Module Az.Accounts,Az.Aks,Az.Compute,Az.Storage,Az.Sql,Az.SqlVirtualMachine,Az.ResourceGraph,Az.Monitor,Az.Resources,Az.RecoveryServices,Az.CostManagement,Az.CosmosDB"

     Optional modules. If one is missing, the script warns and skips only that collection:

      "Install-Module Az.PostgreSqlFlexibleServer"   (Azure PostgreSQL Flexible Server inventory)
      "Install-Module Az.DataProtection"             (Azure Backup for Blobs and PostgreSQL, stored in Backup Vaults)

  3. Verify that the Azure AD account that will be used to run this script has the "Reader" and "Reader and Data Access"
      roles on each subscription to be scanned. 

  4. Login to Azure from Powershell by running the command:

      "Connect-AzAccount"
      

  5. Run this script with the appropriate options. Example:
  
      ".\Get-AzureSizingInfo.ps1"

To run the script in the Azure Cloud Shell or locally do the following:

  1. Run this script with the appropriate options. For example this command will collect data from all
      subscriptions that the user currently has access to:

      ".\Get-AzureSizingInfo.ps1"

A summary of the information found by this script will be sent to console.
One or more CSV files will be saved to the same directory where the script ran with the detailed information.
Please copy/paste the console output and send it along with the CSV files to the person that asked you to run
this script.

.PARAMETER AllSubscriptions
Flag (default) to find all subscriptions that the user has access to and gather data.

.PARAMETER CurrentSubscription
Flag to only gather information from the current subscription.

.PARAMETER GetContainerDetails
Performs a deep introspection of each container in blob storage and calculates various statistics. Using this parameter 
may take a long time when large blob stores are located.


.PARAMETER ManagementGroups
A comma separated list of Azure Management Groups to gather data from.

.PARAMETER GetKeyVaultAmounts
Gets number of key vaults, and amount of certificates, keys, and secrets in each key vault. One must add the
permission 'Key Vault Reader' to each subscription in order to use the flag

.PARAMETER SkipAKS
Do not collect data on Azure Kubernetes Service (AKS) clusters, including cluster configuration, node pools, and resource utilization.

.PARAMETER SkipAzureBackup
Do not collect data on Azure Backup Vaults, Policies, Items, and cost.

.PARAMETER SkipAzureFiles
Do not collect data on Azure Files.

.PARAMETER SkipAzureSQLandMI
Do not collect data on Azure SQL or Azure Managed Instances

.PARAMETER SkipAzureStorageAccounts
Do not collect data on Azure Storage Accounts. This includes not collecting data on Azure Blob storage and Azure Files.

.PARAMETER SkipAzureVMandManagedDisks
Do not collect data on Azure VMs or Managed Disks.

.PARAMETER SkipAzureCosmosDB
Do not collect data on Azure CosmosDB.

.PARAMETER SkipAzurePostgreSQL
Do not collect data on Azure Database for PostgreSQL Flexible Server.

.PARAMETER Subscriptions
A comma separated list of subscriptions to gather data from.

.PARAMETER SubscriptionIds
A comma separated list of ids of the subscriptions to gather data from.

.PARAMETER Anonymize
Anonymize data collected.

.PARAMETER AnonymizeFields
  A comma separated list of fields in resulting CSVs and JSONs to anonymize. The list must be encased in
  quotes, with no spaces between fields.

.PARAMETER NotAnonymizeFields
  A comma separated list of fields in resulting CSVs and JSONs to not anonymize (only required for fields which are by default being
  anonymized). The list must be encased in quotes, with no spaces between fields.
  Note that we currently anonymize the following fields:
  "SubscriptionId", "Subscription", "Tenant", "Name",
  "ResourceGroup", "VirtualMachineId", "PolicyId", "ProtectionPolicyName", "Id",
  "SourceResourceId", "ContainerName", "FriendlyName", "ServerName", "ParentName",
  "ProtectedItemDataSourceId",  "StorageAccount", "Database", "Server", "ElasticPool",
  "ManagedInstance", "DatabaseID", "vmID", "AdministratorLogin", "VaultName", "DatasourceName",
  "DatasourceDatabase", "DatasourceResourceId", "BackupPolicies"
  Additionally, you can specify "Tags" to exclude all tag fields (properties starting with "Tag:") from anonymization.

.NOTES
Written by Steven Tong for community usage
GitHub: stevenctong
Date: 2/19/22
Updated by stevenctong: 7/13/22
Updated by stevenctong: 10/20/22
Updated by DamaniN: 01/25/23 -  Added support for Azure Mange Groups
Updated by DamaniN: 07/18/23 -  Fixed 25 subscription limit for -AllSubscriptions options
Updated by DamaniN: 07/20/23 -  Added support for Microsoft SQL in an Azure VM.
                                Added support for Azure Files.
                                Added Support for Azure SQL Managed Instances
                                Changed default collection to AllSubscriptions.
                                Improved status reporting
Updated by DamaniN: 11/3/23 -   Updated install/deployment documentation - Damani
                                Added support for Azure Blob stores
                                Added parameters to skip the collection of various Azure services
Updated by DamaniN: 1/31/24 -   Added support for Azure Backup Vaults, Policies, and Items
Updated by IanS: 3/19/25    -   Added azure_sizing_summary .csv file to output
Updated by VivekS: 9/17/25  -   Added support for Azure Kubernetes Service (AKS) clusters
                                  Added -SkipAKS parameter to skip AKS data collection
                                  Added AKS cluster metadata, node pool information, and tag collection
                                  Added AKS anonymization support and CSV export functionality
                                  Removed empty -Operator parameter from cost management query
Updated by ArnaldD: 9/16/26  -  Added support for Azure Database for PostgreSQL Flexible Server
                                  Added -SkipAzurePostgreSQL parameter to skip PostgreSQL data collection
                                  Added PostgreSQL server metadata, database counts, storage metrics, and tag collection
                                  Added PostgreSQL anonymization support and CSV export functionality
                                  Uses Az.PostgreSqlFlexibleServer module (Az.PostgreSql retired in Az v16.0.0)
                                  Added Utilized_GiB/TiB/GB/TB columns; Utilized_Bytes now uses the highest non-null datapoint
                                  PostgreSQL: size columns blank (not 0) when Azure gives no size, empty tag values kept, TiB/TB totals formatted
Updated by ArnaldD: 10/7/26  -  Added Azure Backup for Blobs and PostgreSQL (Backup Vaults) via the optional Az.DataProtection module
                                  Collected unless -SkipAzureBackup is set, and skipped with a warning if the module is missing
                                  Added BackupPolicies / InBackupPolicy columns to the storage account and file share outputs,
                                  like the VM output (Blob via Backup Vault, Azure Files via Recovery Services Vault)
                                  Added the same BackupPolicies / InBackupPolicy columns to the PostgreSQL output (via Backup Vault)
                                  Backup Vault: exact Blob datasource type match, skip a vault with no resource group, ignore a $null vault list
                                  Backup Vault and Azure Files backup results are collected in Lists, and unresolved Azure Files items are skipped (no output change)

If you run this script and get an error message similar to this:

./Get-AzureSizingInfo.ps1: The script "Get-AzureSizingInfo.ps1" cannot be run because the following
modules that are specified by the "#requires" statements of the script are missing: Az.ResourceGraph.

Install the missing module by using the Install-Module command in the instructions for local deployment.

If you run  this script and get an error message similar to this:

  Write-Error: Error getting Azure File Storage information from: mystorageaccount storage account.

  Get-AzStorageShare: Get-AzureSizingInfo.ps1:604:20                     
  Line |                                                                                                                  
  604 |  …    $azFSs = Get-AzStorageShare -Context $azSAContext -ErrorAction Sto …                                
      | This request is not authorized to perform this operation. RequestId:12345678-90ab-cdef-1234-567890abcdef 
      | Time:2023-11-13T06:31:07.0875480Z Status: 403 (This request is not authorized to perform this operation.)
      | ErrorCode: AuthorizationFailure  Content: <?xml version="1.0"
      | encoding="utf-8"?><Error><Code>AuthorizationFailure</Code><Message>This request is not authorized to perform
      | this operation. RequestId:12345678-90ab-cdef-1234-567890abcdef Time:2023-11-13T06:31:07.0875480Z</Message></Error> 
      | Headers: Server: Microsoft-HTTPAPI/2.0 x-ms-request-id: 12345678-90ab-cdef-1234-567890abcdef x-ms-client-request-id: 
      | 12345678-90ab-cdef-fedc-ba-0987654321 x-ms-error-code: AuthorizationFailure Date: Mon, 13 Nov 2023 06:31:06 GMT 
      | Content-Length: 246 Content-Type: application/xml

It may mean that where the script is running that it cannot read from the Azure File Share due to the network ACLs. The 
Azure File Share may not have public access or may only be accessible via a private endpoint. If this error only
affects a few shares you may ignore it and report it back to the person who sent the script. If the statistics in the
Azure File share need to be collected, either re-run the script from a system that has network access to the Azure File 
Share, or enable public access to the Azure File Share.

.EXAMPLE
./Get-AzureSizingInfo.ps1
Runs the script against the all subscriptions that the user has access to.

.EXAMPLE
./Get-AzureSizingInfo.ps1 -Subscriptions "sub1,sub2"
Runs the script against subscriptions "sub1" and "sub2".

.EXAMPLE
./Get-AzureSizingInfo.ps1 -CurrentSubscription
Runs the script against the default subscription for the currently logged in user. 

.EXAMPLE
./Get-AzureSizingInfo.ps1 -ManagementGroups "Group1,Group2"
Runs the script against Azure Management Groups "Group1" and "Group2".

.EXAMPLE
./Get-AzureSizingInfo.ps1 -SkipAzureStorageAccounts
Runs the script against all subscriptions in the that the user has access to but skips the collection of Azure Storage Account data.

.EXAMPLE
./Get-AzureSizingInfo.ps1 -SkipAKS
Runs the script against all subscriptions that the user has access to but skips the collection of Azure Kubernetes Service (AKS) cluster data.

.EXAMPLE
./Get-AzureSizingInfo.ps1 -Subscriptions "sub1" -GetContainerDetails
Runs the script against the subscription "sub1" and does a deeper inspection of Azure blob storage

.LINK
https://build.rubrik.com
https://github.com/rubrikinc
https://github.com/stevenctong/rubrik
https://docs.microsoft.com/en-us/azure/cloud-shell/overview
#>

param (
  [CmdletBinding(DefaultParameterSetName = 'AllSubscriptions')]

  [Parameter(Mandatory=$false)]
  [ValidateNotNullOrEmpty()]
  [switch]$GetContainerDetails,
  [Parameter(Mandatory=$false)]
  [ValidateNotNullOrEmpty()]
  [switch]$GetKeyVaultAmounts,
  [Parameter(Mandatory=$false)]
  [ValidateNotNullOrEmpty()]
  [switch]$SkipAKS,
  [Parameter(Mandatory=$false)]
  [ValidateNotNullOrEmpty()]
  [switch]$SkipAzureBackup,
  [Parameter(Mandatory=$false)]
  [ValidateNotNullOrEmpty()]
  [switch]$SkipAzureFiles,
  [Parameter(Mandatory=$false)]
  [ValidateNotNullOrEmpty()]
  [switch]$SkipAzureSQLandMI,
  [Parameter(Mandatory=$false)]
  [ValidateNotNullOrEmpty()]
  [switch]$SkipAzureStorageAccounts,
  [Parameter(Mandatory=$false)]
  [ValidateNotNullOrEmpty()]
  [switch]$SkipAzureVMandManagedDisks,
  [Parameter(Mandatory=$false)]
  [ValidateNotNullOrEmpty()]
  [switch]$SkipAzureCosmosDB,
  [Parameter(Mandatory=$false)]
  [ValidateNotNullOrEmpty()]
  [switch]$SkipAzurePostgreSQL,
  [Parameter(ParameterSetName='CurrentSubscription',
    Mandatory=$true)]
  [ValidateNotNullOrEmpty()]
  [switch]$CurrentSubscription,
  [Parameter(ParameterSetName='Subscriptions',
    Mandatory=$true)]
  [ValidateNotNullOrEmpty()]
  [string]$Subscriptions = '',
  [Parameter(ParameterSetName='SubscriptionIds',
    Mandatory=$true)]
  [ValidateNotNullOrEmpty()]
  [string]$SubscriptionIds = '',
  [Parameter(ParameterSetName='AllSubscriptions',
    Mandatory=$false)]
  [ValidateNotNullOrEmpty()]
  [switch]$AllSubscriptions,
  [Parameter(ParameterSetName='ManagementGroups',
    Mandatory=$true)]
  [ValidateNotNullOrEmpty()]
  [string]$ManagementGroups,
  # Option to anonymize the output files.
  [Parameter(Mandatory=$false)]
  [switch]$Anonymize,
  # Choose to anonymize additional fields
  [Parameter(Mandatory=$false)]
  [ValidateNotNullOrEmpty()]
  [string]$AnonymizeFields,
  # Choose to not anonymize certain fields
  [Parameter(Mandatory=$false)]
  [ValidateNotNullOrEmpty()]
  [string]$NotAnonymizeFields
)

# --- DECOMMISSION NOTICE (shown at start and end of the run) ---
function Show-DecommissionNotice {
  $lines = @(
    '',
    '  !!!  DECOMMISSION NOTICE  !!!',
    '',
    '  This PowerShell script (Get-AzureSizingInfo.ps1) will be DECOMMISSIONED on 1st Feb 2027',
    '  and will no longer be supported after that date.',
    '',
    '  Please use the Python cloud sizing scripts instead:',
    '    Get Started / README : https://github.com/scaledata/sizing_apps/tree/master/sizing_scripts/cloud/python',
    ''
  )
  $width = ($lines | Measure-Object -Property Length -Maximum).Maximum + 2
  Write-Host ''
  Write-Host ('#' * ($width + 2)) -ForegroundColor Yellow -BackgroundColor DarkRed
  foreach ($line in $lines) {
    Write-Host ('#' + $line.PadRight($width) + '#') -ForegroundColor Yellow -BackgroundColor DarkRed
  }
  Write-Host ('#' * ($width + 2)) -ForegroundColor Yellow -BackgroundColor DarkRed
  Write-Host ''
}
Show-DecommissionNotice

# Script version — update this with every PR that modifies this script.
$scriptVersion = "1.0.5"

# Provider-specific anonymization configuration
$script:tagPrefix = "Tag:"
$script:tagPrefixLength = 4
$script:tagKeyAnonField = "TagName"
$script:tagValueAnonField = "TagValue"

# Save the current culture so it can be restored later
$CurrentCulture = [System.Globalization.CultureInfo]::CurrentCulture

# Set the culture to en-US; this is to ensure that output to CSV is formatted properly
[System.Threading.Thread]::CurrentThread.CurrentCulture = 'en-US'
[System.Threading.Thread]::CurrentThread.CurrentUICulture = 'en-US'

$azConfig = Get-AzConfig -DisplayBreakingChangeWarning 
Update-AzConfig -DisplayBreakingChangeWarning $false | Out-Null

$date = Get-Date
$date_string = $($date.ToString("yyyy-MM-dd_HHmmss"))

$output_log = "output_azure_$date_string.log"

if (Test-Path "./$output_log") {
  Remove-Item -Path "./$output_log"
}

if($Anonymize){
  "Anonymized file; customer has original. Request customer to sanitize and provide output log if needed" > $output_log
  $log_for_anon_customers = "output_azure_not_anonymized_$date_string.log"
  Start-Transcript -Path "./$log_for_anon_customers"
} else{
  Start-Transcript -Path "./$output_log"
}

Write-Host "Script version: $scriptVersion" -ForeGroundColor Cyan
Write-Host "Arguments passed to $($MyInvocation.MyCommand.Name):" -ForeGroundColor Green
$PSBoundParameters | Format-Table

$archiveFile = "azure_sizing_results_$($date.ToString('yyyy-MM-dd_HHmm')).zip"

Import-Module Az.Accounts, Az.Aks, Az.Compute, Az.Storage, Az.Sql, Az.SqlVirtualMachine, Az.ResourceGraph, Az.Monitor, Az.Resources, Az.RecoveryServices, Az.CostManagement, Az.CosmosDB

# Az.PostgreSqlFlexibleServer is only needed for PostgreSQL collection. Import it only when PostgreSQL is not
# skipped, and if it is missing treat that as -SkipAzurePostgreSQL so existing runs on machines without the module
# keep working instead of failing outright.
$pgModuleSkipNotice = $null
if ($SkipAzurePostgreSQL -ne $true) {
  try {
    Import-Module Az.PostgreSqlFlexibleServer -ErrorAction Stop
  } catch {
    # Covers a missing module and a module that is installed but fails to load, so report the actual error.
    Write-Host "Az.PostgreSqlFlexibleServer module could not be loaded: $_" -ForegroundColor Yellow
    Write-Host "Azure PostgreSQL Flexible Servers will not be reported. To include them, run: Install-Module Az.PostgreSqlFlexibleServer" -ForegroundColor Yellow
    # Repeated at the end of the run, because this message scrolls away in a long run.
    $pgModuleSkipNotice = "NOTE: Azure PostgreSQL Flexible Servers were NOT collected because the Az.PostgreSqlFlexibleServer module could not be loaded ($_)."
    $SkipAzurePostgreSQL = [switch]$true
  }
}

# Az.DataProtection is optional: it is only needed to report Azure Backup for Blobs and PostgreSQL, which live in
# Backup Vaults. If it is missing, the rest of the script still runs and only that collection is skipped.
$dataProtectionAvailable = $false
if ($SkipAzureBackup -ne $true) {
  try {
    Import-Module Az.DataProtection -ErrorAction Stop
    $dataProtectionAvailable = $true
  } catch {
    Write-Host "Az.DataProtection module not found. Azure Backup for Blobs and PostgreSQL will not be reported." -ForegroundColor Yellow
    Write-Host "To include it, run: Install-Module Az.DataProtection" -ForegroundColor Yellow
  }
}

function ConvertTo-SizeUnits {
    param(
        [double]$Value,
        [string]$Prefix,
        [ValidateSet('Bytes', 'GiB')]
        [string]$InputUnit = 'Bytes',
        [int]$GiBPrecision = 4,
        [int]$TiBPrecision = 4,
        [int]$GBPrecision = 4,
        [int]$TBPrecision = 4
    )
    if ($InputUnit -eq 'Bytes') {
        $gib = $Value / 1073741824
        $tib = $gib / 1024
        $gb  = $Value / 1000000000
        $tb  = $gb / 1000
    } else {
        $gib = $Value
        $tib = $Value / 1024
        $gb  = $Value * 1.073741824
        $tb  = $Value * 0.001073741824
    }
    @{
        "${Prefix}GiB" = [math]::round($gib, $GiBPrecision)
        "${Prefix}TiB" = [math]::round($tib, $TiBPrecision)
        "${Prefix}GB"  = [math]::round($gb, $GBPrecision)
        "${Prefix}TB"  = [math]::round($tb, $TBPrecision)
    }
}

function Compress-SizingArchive {
    param(
        [string[]]$OutputFiles,
        [string]$ArchiveFile
    )
    $existingFiles = $OutputFiles | Where-Object { Test-Path $_ }
    if ($existingFiles) {
        Compress-Archive -Path $existingFiles -DestinationPath $ArchiveFile
    }
    foreach ($file in $OutputFiles) {
        Remove-Item -Path $file -ErrorAction SilentlyContinue
    }
}

function GenerateVMKey {
  param (
      [string]$vmName,
      [string]$subName,
      [string]$tenantName,
      [string]$region
  )
  return "$vmName|$subName|$tenantName|$region"
}

function Get-AzureFileSAs {
  param (
      [Parameter(Mandatory=$true)]
      [PSObject]$StorageAccount
  )

  return ($StorageAccount.Kind -in @('StorageV2', 'Storage') -and
            $StorageAccount.Sku.Name -notin @('Premium_LRS', 'Premium_ZRS')) -or
            ($StorageAccount.Kind -eq 'FileStorage' -and
            $StorageAccount.Sku.Name -in @('Premium_LRS', 'Premium_ZRS'))
}

function getAKSInventory {
  param (
      [Parameter(Mandatory=$true)]
      [PSObject]$sub,
      [Parameter(Mandatory=$true)]
      [PSObject]$tenant,
      [Parameter(Mandatory=$false)]
      [string[]]$UniqueTags = @()
  )

  Write-Host "Getting Azure Kubernetes Service (AKS) information for subscription: $($sub.Name)" -ForegroundColor Green

  # Get a list of all AKS clusters in the subscription
  try {
    $aksClusters = Get-AzAksCluster -ErrorAction Stop
  } catch {
    Write-Error "Unable to collect AKS cluster information for subscription: $($sub.Name) under tenant $($tenant.Name)" -ErrorAction Continue
    Write-Error "Error: $_" -ErrorAction Continue
    return $null
  }

  # Check if any clusters were found
  if ($null -eq $aksClusters -or $aksClusters.Count -eq 0) {
    Write-Host "No AKS clusters found in subscription: $($sub.Name)" -ForegroundColor Yellow
    return ,@()
  }

  Write-Host "Found $($aksClusters.Count) AKS cluster(s) in subscription: $($sub.Name)" -ForegroundColor Green

  $aksResults = @()

  # Loop through each AKS cluster and gather information
  $aksClusterNum = 1
  foreach ($aksCluster in $aksClusters) {
    Write-Progress -Id 11 -Activity "Getting AKS cluster information for: $($aksCluster.Name)" `
                  -PercentComplete $(($aksClusterNum/$aksClusters.Count)*100) -ParentId 1 `
                  -Status "AKS Cluster $($aksClusterNum) of $($aksClusters.Count)"
    $aksClusterNum++

    try {
      # Get detailed cluster information
      $clusterDetails = Get-AzAksCluster -ResourceGroupName $aksCluster.ResourceGroupName -Name $aksCluster.Name -ErrorAction Stop

      # Create ordered hashtable for cluster data
      $aksClusterObj = [ordered] @{}
      $aksClusterObj.Add("Subscription", $sub.Name)
      $aksClusterObj.Add("Tenant", $tenant.Name)
      $aksClusterObj.Add("Name", $clusterDetails.Name)
      $aksClusterObj.Add("ResourceGroup", $clusterDetails.ResourceGroupName)
      $aksClusterObj.Add("Location", $clusterDetails.Location)
      $aksClusterObj.Add("Id", $clusterDetails.Id)
      $aksClusterObj.Add("KubernetesVersion", $clusterDetails.KubernetesVersion ?? "-")
      $aksClusterObj.Add("ProvisioningState", $clusterDetails.ProvisioningState ?? "-")
      $aksClusterObj.Add("PowerState", $clusterDetails.PowerState.Code ?? "-")
      $aksClusterObj.Add("DnsPrefix", $clusterDetails.DnsPrefix ?? "-")
      $aksClusterObj.Add("Fqdn", $clusterDetails.Fqdn ?? "-")
      $aksClusterObj.Add("NodeResourceGroup", $clusterDetails.NodeResourceGroup ?? "-")

      # Collect node pool information
      try {
        $nodePools = Get-AzAksNodePool -ResourceGroupName $clusterDetails.ResourceGroupName -ClusterName $clusterDetails.Name -ErrorAction Stop

        # Calculate node pool statistics
        $nodePoolCount = $nodePools.Count
        $nodePoolNames = ($nodePools | ForEach-Object { $_.Name ?? "-" }) -join "; "
        $nodePoolVMSizes = ($nodePools | ForEach-Object { $_.VmSize ?? "-" }) -join "; "
        $nodePoolNodeCounts = ($nodePools | ForEach-Object { $_.Count ?? 0 }) -join "; "
        $nodePoolMaxCounts = ($nodePools | ForEach-Object { $_.MaxCount ?? "-" }) -join "; "
        $nodePoolOSDiskSizes = ($nodePools | ForEach-Object { $_.OsDiskSizeGB ?? "-" }) -join "; "
        $totalNodes = ($nodePools | Measure-Object -Property Count -Sum).Sum

        # Add node pool information to cluster object
        $aksClusterObj.Add("NodePoolCount", $nodePoolCount ?? 0)
        $aksClusterObj.Add("NodePoolNames", $nodePoolNames ?? "-")
        $aksClusterObj.Add("NodePoolVMSizes", $nodePoolVMSizes ?? "-")
        $aksClusterObj.Add("NodePoolNodeCounts", $nodePoolNodeCounts ?? "-")
        $aksClusterObj.Add("NodePoolMaxCounts", $nodePoolMaxCounts ?? "-")
        $aksClusterObj.Add("NodePoolOSDiskSizes", $nodePoolOSDiskSizes ?? "-")
        $aksClusterObj.Add("TotalNodes", $totalNodes ?? 0)

        # Loop through possible tags adding the property if there is one, adding it with a hyphen as it's value if it doesn't.
        if ($clusterDetails.Tags.Count -ne 0) {
          $UniqueTags | Foreach-Object {
              if ($clusterDetails.Tags[$_]) {
                  $aksClusterObj.Add("Tag: $_",$clusterDetails.Tags[$_])
              }
              else {
                  $aksClusterObj.Add("Tag: $_","-")
              }
          }
        } else {
            $UniqueTags | Foreach-Object { $aksClusterObj.Add("Tag: $_","-") }
        }

      } catch {
        Write-Error "Unable to collect node pool information for AKS cluster: $($clusterDetails.Name) in subscription: $($sub.Name) under tenant $($tenant.Name)" -ErrorAction Continue
        Write-Error "Error: $_" -ErrorAction Continue

        # Add default values for node pool information
        $aksClusterObj.Add("NodePoolCount", 0)
        $aksClusterObj.Add("NodePoolNames", "-")
        $aksClusterObj.Add("NodePoolVMSizes", "-")
        $aksClusterObj.Add("NodePoolNodeCounts", "-")
        $aksClusterObj.Add("NodePoolMaxCounts", "-")
        $aksClusterObj.Add("NodePoolOSDiskSizes", "-")
        $aksClusterObj.Add("TotalNodes", 0)

        # Loop through possible tags adding the property if there is one, adding it with a hyphen as it's value if it doesn't.
        if ($clusterDetails.Tags.Count -ne 0) {
          $UniqueTags | Foreach-Object {
              if ($clusterDetails.Tags[$_]) {
                  $aksClusterObj.Add("Tag: $_",$clusterDetails.Tags[$_])
              }
              else {
                  $aksClusterObj.Add("Tag: $_","-")
              }
          }
        } else {
            $UniqueTags | Foreach-Object { $aksClusterObj.Add("Tag: $_","-") }
        }
      }

      # Add cluster to the collection
      $aksResults += New-Object -TypeName PSObject -Property $aksClusterObj

    } catch {
      Write-Error "Unable to collect detailed information for AKS cluster: $($aksCluster.Name) in subscription: $($sub.Name) under tenant $($tenant.Name)" -ErrorAction Continue
      Write-Error "Error: $_" -ErrorAction Continue
      Continue
    }
  }
  Write-Progress -Id 11 -Activity "Getting AKS cluster information" -Completed
  # Comma prevents PowerShell from unrolling an empty collection to $null in the caller
  return ,$aksResults
}

function Get-AzureAKSInventory {
  param (
      [Parameter(Mandatory=$true)]
      [PSObject]$Subscription,
      [Parameter(Mandatory=$true)]
      [PSObject]$Tenant,
      [Parameter(Mandatory=$false)]
      [string[]]$UniqueTags = @()
  )
  # Comma prevents PowerShell from unrolling an empty collection to $null in the caller
  return ,(getAKSInventory -sub $Subscription -tenant $Tenant -UniqueTags $UniqueTags)
}

function Get-AzureStorageAndFilesInventory {
  param (
      [Parameter(Mandatory=$true)]
      [PSObject]$Subscription,
      [Parameter(Mandatory=$true)]
      [PSObject]$Tenant,
      [Parameter(Mandatory=$false)]
      [string[]]$UniqueTags = @(),
      [switch]$SkipFiles,
      [switch]$GetContainerDetails
  )

  # Get a list of all Azure Storage Accounts.
  try {
    $azSAs = Get-AzStorageAccount -ErrorAction Stop
  } catch {
    Write-Error "Unable to collect Azure Storage Account information for subscription: $($Subscription.Name)" -ErrorAction Continue
    Write-Error "Error: $_" -ErrorAction Continue
    return $null
  }

  $storageAccounts = @()
  $blobContainers = @()
  $fileShares = @()

  # Loop through each Azure Storage Account and gather statistics
  $azSANum=1
  foreach ($azSA in $azSAs) {
    Write-Progress -Id 7 -Activity "Getting Storage Account information for: $($azSA.StorageAccountName)" `
                  -PercentComplete $(($azSANum/$azSAs.Count)*100) -ParentId 1 `
                  -Status "Azure Storage Account $($azSANum) of $($azSAs.Count)"
    $azSANum++
    try{
      $azSAContext = (Get-AzStorageAccount  -Name $azSA.StorageAccountName `
                                            -ResourceGroupName $azSA.ResourceGroupName).Context
    } catch {
      Write-Host "Failed to get Storage Account Context for Storage Account $($azSA.StorageAccountName) in Resource Group $($azSA.ResourceGroupName) in sub $($Subscription.Name) in tenant $($Tenant.Name)" -ForeGroundColor Red
      Write-Host "Error: $_" -ForeGroundColor Red
    }
    try{
      $azSAPSObjects = Get-AzStorageAccount -ResourceGroupName $azSA.ResourceGroupName `
                                            -Name $azSA.StorageAccountName
    } catch {
      Write-Host "Failed to get Storage Account Objects for Storage Account $($azSA.StorageAccountName) in Resource Group $($azSA.ResourceGroupName) in sub $($Subscription.Name) in tenant $($Tenant.Name)" -ForeGroundColor Red
      Write-Host "Error: $_" -ForeGroundColor Red
    }
    $azSAResourceId = "/subscriptions/$($Subscription.Id)/resourceGroups/$($azSA.ResourceGroupName)/providers/Microsoft.Storage/storageAccounts/$($azSA.StorageAccountName)"
    $azSAUsedCapacity = (Get-AzMetric -WarningAction SilentlyContinue `
      -ResourceId $azSAResourceId `
      -MetricName UsedCapacity `
      -AggregationType Maximum `
      -StartTime (Get-Date).AddDays(-1)).Data.Maximum
    $metrics = @("BlobCapacity", "ContainerCount", "BlobCount")
    $azSABlob = (Get-AzMetric -WarningAction SilentlyContinue `
      -ResourceId "$($azSAResourceId)/blobServices/default" `
      -MetricNames $metrics `
      -AggregationType Maximum `
      -StartTime (Get-Date).AddDays(-1))
    $metrics = @("FileCapacity", "FileShareCount", "FileCount")
    $azSAFile = Get-AzMetric -WarningAction SilentlyContinue `
      -ResourceId "$($azSAResourceId)/fileServices/default" `
      -MetricNames $metrics `
      -AggregationType Maximum `
      -StartTime (Get-Date).AddDays(-1)
    $UsedCapacityBytes = ($azSAUsedCapacity | Select-Object -Last 1)
    $UsedBlobCapacityBytes = (($azSABlob | where-object {$_.id -like "*BlobCapacity"}).Data.Maximum | Select-Object -Last 1)
    $UsedFileShareCapacityBytes = (($azSAFile | where-object {$_.id -like "*FileCapacity"}).Data.Maximum | Select-Object -Last 1)

    $azSAObj = [ordered] @{}
    $azSAObj.Add("StorageAccount",$azSA.StorageAccountName)
    $azSAObj.Add("StorageAccountType",$azSA.Kind)
    $azSAObj.Add("HNSEnabled(ADLSGen2)",$azSA.EnableHierarchicalNamespace)
    $azSAObj.Add("StorageAccountSkuName",$azSA.Sku.Name)
    $azSAObj.Add("StorageAccountAccessTier",$azSA.AccessTier)
    $azSAObj.Add("Tenant",$Tenant.Name)
    $azSAObj.Add("Subscription",$Subscription.Name)
    $azSAObj.Add("Region",$azSA.PrimaryLocation)
    $azSAObj.Add("ResourceGroup",$azSA.ResourceGroupName)
    $usedSizes = ConvertTo-SizeUnits -Value $UsedCapacityBytes -Prefix "UsedCapacity" -InputUnit Bytes -GiBPrecision 0 -GBPrecision 3
    $azSAObj.Add("UsedCapacityBytes",$UsedCapacityBytes)
    $azSAObj.Add("UsedCapacityGiB",$usedSizes["UsedCapacityGiB"])
    $azSAObj.Add("UsedCapacityTiB",$usedSizes["UsedCapacityTiB"])
    $azSAObj.Add("UsedCapacityGB", $usedSizes["UsedCapacityGB"])
    $azSAObj.Add("UsedCapacityTB", $usedSizes["UsedCapacityTB"])
    $blobSizes = ConvertTo-SizeUnits -Value $UsedBlobCapacityBytes -Prefix "UsedBlobCapacity" -InputUnit Bytes -GiBPrecision 0 -GBPrecision 3
    $azSAObj.Add("UsedBlobCapacityBytes",$UsedBlobCapacityBytes)
    $azSAObj.Add("UsedBlobCapacityGiB",$blobSizes["UsedBlobCapacityGiB"])
    $azSAObj.Add("UsedBlobCapacityTiB",$blobSizes["UsedBlobCapacityTiB"])
    $azSAObj.Add("UsedBlobCapacityGB", $blobSizes["UsedBlobCapacityGB"])
    $azSAObj.Add("UsedBlobCapacityTB", $blobSizes["UsedBlobCapacityTB"])
    $azSAObj.Add("BlobContainerCount",(($azSABlob | where-object {$_.id -like "*ContainerCount"}).Data.Maximum | Select-Object -Last 1))
    $azSAObj.Add("BlobCount",(($azSABlob | where-object {$_.id -like "*BlobCount"}).Data.Maximum | Select-Object -Last 1))
    $fsSizes = ConvertTo-SizeUnits -Value $UsedFileShareCapacityBytes -Prefix "UsedFileShareCapacity" -InputUnit Bytes -GiBPrecision 0 -GBPrecision 3
    $azSAObj.Add("UsedFileShareCapacityBytes",$UsedFileShareCapacityBytes)
    $azSAObj.Add("UsedFileShareCapacityGiB",$fsSizes["UsedFileShareCapacityGiB"])
    $azSAObj.Add("UsedFileShareCapacityTiB",$fsSizes["UsedFileShareCapacityTiB"])
    $azSAObj.Add("UsedFileShareCapacityGB", $fsSizes["UsedFileShareCapacityGB"])
    $azSAObj.Add("UsedFileShareCapacityTB", $fsSizes["UsedFileShareCapacityTB"])
    $azSAObj.Add("FileShareCount",(($azSAFile | where-object {$_.id -like "*FileShareCount"}).Data.Maximum | Select-Object -Last 1))
    $azSAObj.Add("FileCountInFileShares",(($azSAFile | where-object {$_.id -like "*FileCount"}).Data.Maximum | Select-Object -Last 1))
    # Filled in later, once the backup inventory has run, like the VM columns of the same name.
    $azSAObj.Add("BackupPolicies", "-")
    $azSAObj.Add("InBackupPolicy", $false)
    # Loop through possible tags adding the property if there is one, adding it with a hyphen as it's value if it doesn't.
    if ($azSA.Tags.Count -ne 0) {
      $UniqueTags | Foreach-Object {
          if ($azSA.Tags[$_]) {
              $azSAObj.Add("Tag: $_",$azSA.Tags[$_])
          }
          else {
              $azSAObj.Add("Tag: $_","-")
          }
      }
    } else {
        $UniqueTags | Foreach-Object { $azSAObj.Add("Tag: $_","-") }
    }
    $storageAccounts += New-Object -TypeName PSObject -Property $azSAObj

    if ($GetContainerDetails -eq $true) {
      # Loop through each Azure Container and record capacities
      try {
        $azCons = Get-AzStorageContainer -Context $azSAContext -ErrorAction Stop
      }
      catch {
        Write-Error "Error getting Azure Container information from: $($azSA.StorageAccountName) storage account in subscription $($Subscription.Name) under tenant $($Tenant.Name)." -ErrorAction Continue
        Write-Error "Error: $_" -ErrorAction Continue
        $azCons = @()
      }
      $azConNum = 1
      foreach ($azCon in $azCons) {
        Write-Progress -Id 8 -Activity "Getting Azure Container information for: $($azCon.Name)" `
        -PercentComplete $(($azConNum/$azCons.Count)*100) -ParentId 6 `
        -Status "Azure Container $($azConNum) of $($azCons.Count)"
        $azConNum++
        try{
          $azConBlobs = Get-AzStorageBlob -Container $($azCon.Name) -Context $azSAContext
        } catch {
          Write-Host "Failed to get Azure Container Information for container $($azCon.Name) in Storage Account Storage Account $($azSA.StorageAccountName) in Resource Group $($azSA.ResourceGroupName) in sub $($Subscription.Name) in tenant $($Tenant.Name)" -ForeGroundColor Red
          Write-Host "Error: $_" -ForeGroundColor Red
        }
        $lengthHotTier = 0
        $lengthCoolTier = 0
        $lengthArchiveTier = 0
        $lengthUnknownTier = 0
        $lengthAllTiers = 0
        $azConBlobs | ForEach-Object {if ($_.AccessTier -Eq "Hot" -and $_.SnapshotTime -eq $null) {$lengthHotTier = $lengthHotTier + $_.Length}}
        $azConBlobs | ForEach-Object {if ($_.AccessTier -eq "Cool" -and $_.SnapshotTime -eq $null) {$lengthCoolTier = $lengthCoolTier + $_.Length}}
        $azConBlobs | ForEach-Object {if ($_.AccessTier -eq "Archive" -and $_.SnapshotTime -eq $null) {$lengthArchiveTier = $lengthArchiveTier + $_.Length}}
        $azConBlobs | ForEach-Object {if ($_.AccessTier -ne "Hot" -and `
                                            $_.AccessTier -ne "Cool" -and `
                                            $_.AccessTier -ne "Archive" -and `
                                            $_.SnapshotTime -eq $null)
                                          {$lengthUnknownTier = $lengthUnknownTier + $_.Length}}
        $azConBlobs | ForEach-Object {if ($_.SnapshotTime -eq $null) {$lengthAllTiers = $lengthAllTiers + $_.Length}}
        $azConObj = [ordered] @{}
        $azConObj.Add("Name",$azCon.Name)
        $azConObj.Add("StorageAccount",$azSA.StorageAccountName)
        $azConObj.Add("StorageAccountType",$azSA.Kind)
        $azConObj.Add("HNSEnabled(ADLSGen2)",$azSA.EnableHierarchicalNamespace)
        $azConObj.Add("StorageAccountSkuName",$azSA.Sku.Name)
        $azConObj.Add("StorageAccountAccessTier",$azSA.AccessTier)
        $azConObj.Add("Tenant",$Tenant.Name)
        $azConObj.Add("Subscription",$Subscription.Name)
        $azConObj.Add("Region",$azSA.PrimaryLocation)
        $azConObj.Add("ResourceGroup",$azSA.ResourceGroupName)
        $hotSizes = ConvertTo-SizeUnits -Value $lengthHotTier -Prefix "UsedCapacityHotTier" -InputUnit Bytes -GiBPrecision 0 -GBPrecision 3
        $azConObj.Add("UsedCapacityHotTierBytes",$lengthHotTier)
        $azConObj.Add("UsedCapacityHotTierGiB",$hotSizes["UsedCapacityHotTierGiB"])
        $azConObj.Add("UsedCapacityHotTierTiB",$hotSizes["UsedCapacityHotTierTiB"])
        $azConObj.Add("UsedCapacityHotTierGB", $hotSizes["UsedCapacityHotTierGB"])
        $azConObj.Add("UsedCapacityHotTierTB", $hotSizes["UsedCapacityHotTierTB"])
        $azConObj.Add("HotTierBlobCount",@($azConBlobs | Where-Object {$_.AccessTier -eq "Hot" -and $_.SnapshotTime -eq $null}).Count)
        $coolSizes = ConvertTo-SizeUnits -Value $lengthCoolTier -Prefix "UsedCapacityCoolTier" -InputUnit Bytes -GiBPrecision 0 -GBPrecision 3
        $azConObj.Add("UsedCapacityCoolTierBytes",$lengthCoolTier)
        $azConObj.Add("UsedCapacityCoolTierGiB",$coolSizes["UsedCapacityCoolTierGiB"])
        $azConObj.Add("UsedCapacityCoolTierTiB",$coolSizes["UsedCapacityCoolTierTiB"])
        $azConObj.Add("UsedCapacityCoolTierGB", $coolSizes["UsedCapacityCoolTierGB"])
        $azConObj.Add("UsedCapacityCoolTierTB", $coolSizes["UsedCapacityCoolTierTB"])
        $azConObj.Add("CoolTierBlobCount",@($azConBlobs | Where-Object {$_.AccessTier -eq "Cool" -and $_.SnapshotTime -eq $null}).Count)
        $archSizes = ConvertTo-SizeUnits -Value $lengthArchiveTier -Prefix "UsedCapacityArchiveTier" -InputUnit Bytes -GiBPrecision 0 -GBPrecision 3
        $azConObj.Add("UsedCapacityArchiveTierBytes",$lengthArchiveTier)
        $azConObj.Add("UsedCapacityArchiveTierGiB",$archSizes["UsedCapacityArchiveTierGiB"])
        $azConObj.Add("UsedCapacityArchiveTierTiB",$archSizes["UsedCapacityArchiveTierTiB"])
        $azConObj.Add("UsedCapacityArchiveTierGB", $archSizes["UsedCapacityArchiveTierGB"])
        $azConObj.Add("UsedCapacityArchiveTierTB", $archSizes["UsedCapacityArchiveTierTB"])
        $azConObj.Add("ArchiveTierBlobCount",@($azConBlobs | Where-Object {$_.AccessTier -eq "Archive" -and $_.SnapshotTime -eq $null}).Count)
        $unkSizes = ConvertTo-SizeUnits -Value $lengthUnknownTier -Prefix "UsedCapacityUnknownTier" -InputUnit Bytes -GiBPrecision 0 -GBPrecision 3
        $azConObj.Add("UsedCapacityUnknownTierBytes",$lengthUnknownTier)
        $azConObj.Add("UsedCapacityUnknownTierGiB",$unkSizes["UsedCapacityUnknownTierGiB"])
        $azConObj.Add("UsedCapacityUnknownTierTiB",$unkSizes["UsedCapacityUnknownTierTiB"])
        $azConObj.Add("UsedCapacityUnknownTierGB", $unkSizes["UsedCapacityUnknownTierGB"])
        $azConObj.Add("UsedCapacityUnknownTierTB", $unkSizes["UsedCapacityUnknownTierTB"])
        $azConObj.Add("UnknownTierBlobCount",($azConBlobs| Where-Object {$_.SnapshotTime -eq $null}).Count)
        $allSizes = ConvertTo-SizeUnits -Value $lengthAllTiers -Prefix "UsedCapacityAllTiers" -InputUnit Bytes -GiBPrecision 0 -GBPrecision 3
        $azConObj.Add("UsedCapacityAllTiersBytes",$lengthAllTiers)
        $azConObj.Add("UsedCapacityAllTiersGiB",$allSizes["UsedCapacityAllTiersGiB"])
        $azConObj.Add("UsedCapacityAllTiersTiB",$allSizes["UsedCapacityAllTiersTiB"])
        $azConObj.Add("UsedCapacityAllTiersGB", $allSizes["UsedCapacityAllTiersGB"])
        $azConObj.Add("UsedCapacityAllTiersTB", $allSizes["UsedCapacityAllTiersTB"])
        # Loop through possible tags adding the property if there is one, adding it with a hyphen as it's value if it doesn't.
        if ($azCon.Tags.Count -ne 0) {
          $UniqueTags | Foreach-Object {
              if ($azCon.Tags[$_]) {
                  $azConObj.Add("Tag: $_",$azCon.Tags[$_])
              }
              else {
                  $azConObj.Add("Tag: $_","-")
              }
          }
        } else {
            $UniqueTags | Foreach-Object { $azConObj.Add("Tag: $_","-") }
        }
        $blobContainers += New-Object -TypeName PSObject -Property $azConObj
      } #foreach ($azCon in $azCons)
      Write-Progress -Id 8 -Activity "Getting Azure Container information for: $($azCon.Name)" -Completed
    } #if ($GetContainerDetails -eq $true)

    if ($SkipFiles -ne $true) {
      # Loop through each Azure File Share and record quotas and capacities
      try {
        # Select only those Storage Accounts that support Azure Files to query.
        foreach ($azSAPSObject in $azSAPSObjects) {
          if (Get-AzureFileSAs -StorageAccount $azSAPSObject) {
            $azFSs = Get-AzRmStorageShare -StorageAccount $azSAPSObject
            $azFSDetails = foreach ($azFS in $azFSs) {
              $stgAcctName = $azFS.StorageAccountName
              $rgName = $azFS.ResourceGroupName
              $shareName = $azFS.Name
              Get-AzRmStorageShare -ResourceGroupName $rgName -StorageAccountName $stgAcctName -Name $shareName -GetShareUsage
            }
          }
          else {
            Write-Verbose "Skipping File Share query for $($azSAPSObject.StorageAccountName) because it does not support Azure Files."
          }
        }
      }
      catch {
        Write-Error "Error getting Azure File Storage information from: $($azSA.StorageAccountName) storage account in subscription $($Subscription.Name) under tenant $($Tenant.Name)." -ErrorAction Continue
        Write-Error "Error: $_" -ErrorAction Continue
        $azFSDetails = @()
      }
      $azFSNum = 1
      foreach ($azFSi in $azFSDetails) {
        Write-Progress  -Id 9 -Activity "Getting Azure File Share information for: $($azFSi.Name)" `
                        -PercentComplete $(($azFSNum/$azFSs.Count)*100) -ParentId 6 `
                        -Status "Azure File Share $($azFSNum) of $($azFSs.Count)"
        $azFSNum++
        $azFSObj = [ordered] @{}
        $azFSObj.Add("Name",$azFSi.Name)
        $azFSObj.Add("StorageAccount",$azSA.StorageAccountName)
        $azFSObj.Add("StorageAccountType",$azSA.Kind)
        $azFSObj.Add("StorageAccountSkuName",$azSA.Sku.Name)
        $azFSObj.Add("StorageAccountAccessTier",$azSA.AccessTier)
        $azFSObj.Add("Tenant",$Tenant.Name)
        $azFSObj.Add("Subscription",$Subscription.Name)
        $azFSObj.Add("Region",$azSA.PrimaryLocation)
        $azFSObj.Add("ResourceGroup",$azSA.ResourceGroupName)
        $azFSObj.Add("QuotaGiB",$azFSi.QuotaGiB)
        $azFSObj.Add("QuotaTiB",[math]::round($($azFSi.QuotaGiB / 1024), 3))
        $shareSizes = ConvertTo-SizeUnits -Value $azFSi.ShareUsageBytes -Prefix "UsedCapacity" -InputUnit Bytes -GiBPrecision 0 -GBPrecision 3
        $azFSObj.Add("UsedCapacityBytes",$azFSi.ShareUsageBytes)
        $azFSObj.Add("UsedCapacityGiB",$shareSizes["UsedCapacityGiB"])
        $azFSObj.Add("UsedCapacityTiB",$shareSizes["UsedCapacityTiB"])
        $azFSObj.Add("UsedCapacityGB", $shareSizes["UsedCapacityGB"])
        $azFSObj.Add("UsedCapacityTB", $shareSizes["UsedCapacityTB"])
        # Filled in later, once the backup inventory has run, like the VM columns of the same name.
        $azFSObj.Add("BackupPolicies", "-")
        $azFSObj.Add("InBackupPolicy", $false)

        $fileShares += New-Object -TypeName PSObject -Property $azFSObj
      } #foreach ($azFS in $azFSs)
      Write-Progress -Id 9 -Activity "Getting Azure File Share information for: $($azFSi.Name)" -Completed
    } #if ($SkipFiles -ne $true)
  } # foreach ($azSA in $azSAs)
  Write-Progress -Id 7 -Activity "Getting Storage Account information for: $($azSA.StorageAccountName)" -Completed

  return @{
    StorageAccounts = $storageAccounts
    BlobContainers  = $blobContainers
    FileShares      = $fileShares
  }
}

# Works out which storage account and file share a Recovery Services Vault Azure Files backup item protects. Several
# fields are tried because the item carries the account in more than one place; any that is missing is skipped.
function Get-AzureFilesBackupItemTarget {
  param (
      [Parameter(Mandatory=$true)]
      [PSObject]$Item
  )

  $account = $null
  foreach ($candidate in @($Item.SourceResourceId, $Item.ProtectedItemDataSourceId)) {
    if ($candidate -and $candidate -match '/storageAccounts/([^/]+)') {
      $account = $Matches[1]
      break
    }
  }
  # ContainerName looks like "StorageContainer;Storage;<resource group>;<storage account>"
  if (-not $account -and $Item.ContainerName) { $account = ($Item.ContainerName -split ';')[-1] }

  $share = $Item.FriendlyName
  # Name looks like "AzureFileShare;<share>"
  if (-not $share -and $Item.Name) { $share = ($Item.Name -split ';')[-1] }

  return [pscustomobject]@{ StorageAccount = $account; ShareName = $share }
}

# Marks a storage account or file share row as protected, and records the policy name without repeating it.
function Add-AzureBackupPolicyToRow {
  param (
      [Parameter(Mandatory=$false)]
      [PSObject]$Row,
      [Parameter(Mandatory=$false)]
      [string]$PolicyName
  )

  if (-not $Row) { return }
  $Row.InBackupPolicy = $true
  if ($PolicyName) {
    if ($Row.BackupPolicies -eq "-") {
      $Row.BackupPolicies = $PolicyName
    } elseif (@($Row.BackupPolicies -split ', ') -notcontains $PolicyName) {
      $Row.BackupPolicies += ", $PolicyName"
    }
  }
}

# Sets BackupPolicies / InBackupPolicy on the storage account and file share rows of one subscription, the way the
# VM rows are marked. Blob protection comes from the Backup Vault items; Azure Files protection comes from the
# Recovery Services Vault items. A storage account is flagged if its Blob or any of its file shares is protected.
function Set-AzureStorageBackupProtection {
  param (
      [Parameter(Mandatory=$false)]
      [object[]]$StorageAccounts = @(),
      [Parameter(Mandatory=$false)]
      [object[]]$FileShares = @(),
      [Parameter(Mandatory=$false)]
      [object[]]$BlobItems = @(),
      [Parameter(Mandatory=$false)]
      [object[]]$FilesProtection = @()
  )

  foreach ($blobItem in @($BlobItems | Where-Object { $_.Workload -eq 'AzureBlob' })) {
    $saRow = @($StorageAccounts | Where-Object { $_.StorageAccount -eq $blobItem.DatasourceName }) | Select-Object -First 1
    Add-AzureBackupPolicyToRow -Row $saRow -PolicyName $blobItem.ProtectionPolicyName
  }

  foreach ($protection in @($FilesProtection)) {
    if (-not $protection -or -not $protection.StorageAccount) { continue }
    $saRow = @($StorageAccounts | Where-Object { $_.StorageAccount -eq $protection.StorageAccount }) | Select-Object -First 1
    Add-AzureBackupPolicyToRow -Row $saRow -PolicyName $protection.PolicyName
    if ($protection.ShareName) {
      $fsRow = @($FileShares | Where-Object { $_.StorageAccount -eq $protection.StorageAccount -and $_.Name -eq $protection.ShareName }) | Select-Object -First 1
      Add-AzureBackupPolicyToRow -Row $fsRow -PolicyName $protection.PolicyName
    }
  }
}

# Sets BackupPolicies / InBackupPolicy on the PostgreSQL Flexible Server rows of one subscription from the Backup Vault
# items. The server rows carry no resource Id, so the Id is rebuilt from the subscription, resource group and name.
function Set-AzurePostgreSQLBackupProtection {
  param (
      [Parameter(Mandatory=$false)]
      [object[]]$Servers = @(),
      [Parameter(Mandatory=$false)]
      [object[]]$BackupItems = @(),
      [Parameter(Mandatory=$false)]
      [string]$SubscriptionId
  )

  if (-not $SubscriptionId) { return }
  foreach ($item in @($BackupItems | Where-Object { $_.Workload -eq 'AzurePostgreSQL' })) {
    $row = @($Servers | Where-Object {
      $item.DatasourceResourceId -ieq "/subscriptions/$SubscriptionId/resourceGroups/$($_.ResourceGroup)/providers/Microsoft.DBforPostgreSQL/flexibleServers/$($_.Server)"
    }) | Select-Object -First 1
    Add-AzureBackupPolicyToRow -Row $row -PolicyName $item.ProtectionPolicyName
  }
}

function Get-AzureBackupInventory {
  param (
      [Parameter(Mandatory=$true)]
      [PSObject]$Subscription,
      [Parameter(Mandatory=$true)]
      [PSObject]$Tenant,
      [Parameter(Mandatory=$false)]
      [string[]]$UniqueTags = @(),
      [Parameter(Mandatory=$false)]
      [hashtable]$VMList = @{}
  )

  # Get a list of all Azure Recovery Services Vaults.
  try {
    $azVaults = Get-AzRecoveryServicesVault -ErrorAction Stop
  } catch {
    Write-Error "Unable to collect Azure Backup information for subscription: $($Subscription.Name) under tenant $($Tenant.Name)" -ErrorAction Continue
    Write-Error "Error: $_" -ErrorAction Continue
    return $null
  }

  $vaultList = @()
  $vmPoliciesList = @()
  $vmSQLPoliciesList = @()
  $azureSQLDatabasePoliciesList = @()
  $azureFilesPoliciesList = @()
  $vmItems = @()
  $vmSQLItems = @()
  $azureSQLDatabaseItems = @()
  $azureFilesItems = @()
  # Which storage account / file share each Azure Files backup item protects. Kept internally, not exported, so the
  # Azure Files items output is unchanged; used to flag the matching storage account and file share rows.
  $filesProtection = [System.Collections.Generic.List[object]]::new()
  $costDetails = @()

  #Loop over all vaults in the subscription and get Azure Backup Details
  $azVaultNum=1
  foreach ($azVault in $azVaults) {
    Write-Progress -Id 8 -Activity "Getting Azure Backup Vault information for: $($azVault.Name)" `
                  -PercentComplete $(($azVaultNum/$azVaults.Count)*100) -ParentId 1 `
                  -Status "Azure Vault $($azVaultNum) of $($azVaults.Count)"
    $azVaultNum++
    $azVaultVMPolicies = @()
    $azVaultVMSQLPolicies = @()
    $azVaultAzureSQLDatabasePolicies = @()
    $azVaultAzureFilesPolicies = @()
    $azVaultVMPolicyObj = [ordered] @{}
    $azVaultVMPolicyObj.Add("Name",$azVault.Name)
    $azVaultVMPolicyObj.Add("Type",$azVault.Type)
    $azVaultVMPolicyObj.Add("Tenant",$Tenant.Name)
    $azVaultVMPolicyObj.Add("Subscription",$Subscription.Name)
    $azVaultVMPolicyObj.Add("Region",$azVault.Location)
    $azVaultVMPolicyObj.Add("ResourceGroup",$azVault.ResourceGroupName)
    $azVaultVMPolicyObj.Add("ProvisioningState",$azVault.Properties.ProvisioningState)
    $azVaultVMPolicyObj.Add("CrossSubscriptionRestoreState",$azVault.Properties.RestoreSettings.CrossSubscriptionRestoreSettings.CrossSubscriptionRestoreState)
    $azVaultVMPolicyObj.Add("ImmutabilitySettings",$azVault.Properties.ImmutabilitySettings)
    $vaultList += New-Object -TypeName PSObject -Property $azVaultVMPolicyObj

    Set-AzRecoveryServicesVaultContext  -Vault $azVault | Out-Null
    #Get Azure Backup policies for VMs and SQL in a VM
    try {
      $azVaultVMPolicies += Get-AzRecoveryServicesBackupProtectionPolicy -WorkloadType AzureVM
      $vmPoliciesList += $azVaultVMPolicies | Select-Object -Property `
        @{Name = "Tenant"; Expression = {$Tenant.Name}}, `
        @{Name = "Subscription"; Expression = {$Subscription.Name}}, `
        @{Name = "Region"; Expression = {$azVault.Location}}, `
        @{Name = "ResourceGroup"; Expression = {$azVault.ResourceGroupName}}, `
        *

      $azVaultVMSQLPolicies += Get-AzRecoveryServicesBackupProtectionPolicy -WorkloadType MSSQL
      $vmSQLPoliciesList += $azVaultVMSQLPolicies | Select-Object -Property `
      @{Name = "Tenant"; Expression = {$Tenant.Name}}, `
      @{Name = "Subscription"; Expression = {$Subscription.Name}}, `
      @{Name = "Region"; Expression = {$azVault.Location}}, `
      @{Name = "ResourceGroup"; Expression = {$azVault.ResourceGroupName}}, `
      *

      $azVaultAzureSQLDatabasePolicies += Get-AzRecoveryServicesBackupProtectionPolicy -WorkloadType AzureSQLDatabase
      $azureSQLDatabasePoliciesList += $azVaultAzureSQLDatabasePolicies | Select-Object -Property `
      @{Name = "Tenant"; Expression = {$Tenant.Name}}, `
      @{Name = "Subscription"; Expression = {$Subscription.Name}}, `
      @{Name = "Region"; Expression = {$azVault.Location}}, `
      @{Name = "ResourceGroup"; Expression = {$azVault.ResourceGroupName}}, `
      *

      $azVaultAzureFilesPolicies += Get-AzRecoveryServicesBackupProtectionPolicy -WorkloadType AzureFiles
      $azureFilesPoliciesList += $azVaultAzureFilesPolicies | Select-Object -Property `
      @{Name = "Tenant"; Expression = {$Tenant.Name}}, `
      @{Name = "Subscription"; Expression = {$Subscription.Name}}, `
      @{Name = "Region"; Expression = {$azVault.Location}}, `
      @{Name = "ResourceGroup"; Expression = {$azVault.ResourceGroupName}}, `
      *
    } catch {
      # BUG FIX: replaced leaked $azSA.ResourceGroupName with $azVault.ResourceGroupName
      Write-Host "Failed to get Azure Recovery Services Backup Protection Policies for vault $($azVault.Name) in Resource Group $($azVault.ResourceGroupName) in sub $($Subscription.Name) in tenant $($Tenant.Name) in Region $($azVault.Location)" -ForeGroundColor Red
      Write-Host "Error: $_" -ForeGroundColor Red
    }
    try{
      #For each policy, get the items currently protected by the policy
      foreach ($policy in $azVaultVMPolicies) {
          $azVaultVMItem = Get-AzRecoveryServicesBackupItem -Policy $policy | Select-Object -Property `
          @{Name = "Tenant"; Expression = {$Tenant.Name}}, `
          @{Name = "Subscription"; Expression = {$Subscription.Name}}, `
          @{Name = "Region"; Expression = {$azVault.Location}}, `
          @{Name = "ResourceGroup"; Expression = {$azVault.ResourceGroupName}}, `
          *
          $vmItems += $azVaultVMItem
          foreach($item in $azVaultVMItem){
            $vmName = ($item.VirtualMachineId -split '/')[ -1 ]
            # Use $azVault.Location (NOT the protected VM's own region from a
            # separate lookup) when constructing the VMList key. Azure
            # constrains a Recovery Services Vault to be co-regional with
            # every VM it protects, so the vault's region IS the protected
            # VM's region. Critically, do not use a $vm variable here — the
            # VM-collection foreach has already ended at this point, and any
            # $vm in scope holds the LAST iterated VM's location, which
            # silently mis-keys the lookup and leaves protected VMs unmarked
            # in multi-region subscriptions.
            $vmKey = GenerateVMKey -vmName $vmName -subName $Subscription.Name -tenantName $Tenant.Name -region $azVault.Location
            if ($VMList.ContainsKey($vmKey)) {
              if ($VMList[$vmKey].BackupPolicies -eq "-") {
                $VMList[$vmKey].BackupPolicies = "$($policy.Name)"
                $VMList[$vmKey].InBackupPolicy = $true
              }
              else {
                $VMList[$vmKey].BackupPolicies += ", $($policy.Name)"
              }
            } else {
                Write-Verbose "Found VM $($vmName) in VM backup policy $($policy.Name), however, the VM is not registered in Azure."
            }
          }
      }
      foreach ($policy in $azVaultVMSQLPolicies) {
          $azVaultVMSQLItem = Get-AzRecoveryServicesBackupItem -Policy $policy | Select-Object -Property `
          @{Name = "Tenant"; Expression = {$Tenant.Name}}, `
          @{Name = "Subscription"; Expression = {$Subscription.Name}}, `
          @{Name = "Region"; Expression = {$azVault.Location}}, `
          @{Name = "ResourceGroup"; Expression = {$azVault.ResourceGroupName}}, `
          *
          $vmSQLItems += $azVaultVMSQLItem
          foreach($item in $azVaultVMSQLItem){
            $vmName = $item.ServerName
            # Use $azVault.Location for the same reason as the VM-backup
            # path above: vaults are co-regional with the SQL-in-VM hosts
            # they protect, and any $vm variable in scope here holds the
            # last-iterated VM's region (not this protected host's region),
            # which silently mis-keys the lookup in multi-region subscriptions.
            $vmKey = GenerateVMKey -vmName $vmName -subName $Subscription.Name -tenantName $Tenant.Name -region $azVault.Location
            if ($VMList.ContainsKey($vmKey)) {
              if ($VMList[$vmKey].BackupPolicies -eq "-") {
                $VMList[$vmKey].BackupPolicies = "$($policy.Name)"
                $VMList[$vmKey].InBackupPolicy = $true
              }
              else {
                $VMList[$vmKey].BackupPolicies += ", $($policy.Name)"
              }
            } else {
                Write-Verbose "SQL VM: Found VM $($vmName) in SQL backup policy $($policy.Name), however, the VM is not registered in Azure."
            }
          }
      }
      foreach ($policy in $azVaultAzureSQLDatabasePolicies) {
          $azureSQLDatabaseItems += Get-AzRecoveryServicesBackupItem -Policy $policy | Select-Object -Property `
          @{Name = "Tenant"; Expression = {$Tenant.Name}}, `
          @{Name = "Subscription"; Expression = {$Subscription.Name}}, `
          @{Name = "Region"; Expression = {$azVault.Location}}, `
          @{Name = "ResourceGroup"; Expression = {$azVault.ResourceGroupName}}, `
          *
      }
      foreach ($policy in $azVaultAzureFilesPolicies) {
          # @() so a policy with no items adds nothing, exactly as before
          $filesItems = @(Get-AzRecoveryServicesBackupItem -Policy $policy | Select-Object -Property `
          @{Name = "Tenant"; Expression = {$Tenant.Name}}, `
          @{Name = "Subscription"; Expression = {$Subscription.Name}}, `
          @{Name = "Region"; Expression = {$azVault.Location}}, `
          @{Name = "ResourceGroup"; Expression = {$azVault.ResourceGroupName}}, `
          *)
          $azureFilesItems += $filesItems
          foreach ($filesItem in $filesItems) {
            $filesTarget = Get-AzureFilesBackupItemTarget -Item $filesItem
            if (-not $filesTarget.StorageAccount) {
              # Without this a protected share would silently stay "false" if Azure returns the item in a shape we do not read.
              Write-Host "Could not work out the storage account for Azure Files backup item '$($filesItem.FriendlyName)' in vault $($azVault.Name); its storage account and file share will not be flagged." -ForegroundColor Yellow
              continue
            }
            $filesProtection.Add([pscustomobject]@{
              StorageAccount = $filesTarget.StorageAccount
              ShareName      = $filesTarget.ShareName
              PolicyName     = $policy.Name
            })
          }
      }
    } catch {
      # BUG FIX: replaced leaked $azSA.ResourceGroupName with $azVault.ResourceGroupName
      Write-Host "Failed to get Azure Recovery Services Backup Items for policies in vault $($azVault.Name) in Resource Group $($azVault.ResourceGroupName) in sub $($Subscription.Name) in tenant $($Tenant.Name) in Region $($azVault.Location)" -ForeGroundColor Red
      Write-Host "Error: $_" -ForeGroundColor Red
    }

  } # foreach ($azVault in $azVaults)
  Write-Progress -Id 8 -Activity "Getting Azure Backup Vault information for: $($azVault.Name)" -Completed

  # Limit for this API call is 12 months before current date
  $costManagementQuery = $null
  $startDate = (Get-Date).AddMonths(-11)
  $endDate = (Get-Date)
  $TimePeriodFrom = $startDate
  $TimePeriodTo = $endDate
  try{
    $dimensions = New-AzCostManagementQueryComparisonExpressionObject -Name 'ServiceName' -Value 'Backup'
    $filter = New-AzCostManagementQueryFilterObject -Dimensions $dimensions

    $aggregation = @{
      totalCostUSD = @{
          name = "CostUSD"
          function = "Sum"
      }
      totalPreTaxCostUSD = @{
          name = "PreTaxCostUSD"
          function = "Sum"
    }
    } # max 2 in a query, possible values: 'UsageQuantity','PreTaxCost','Cost','CostUSD','PreTaxCostUSD'
    # 6> Out-Null needed to workaround bug in Invoke-AzCostManagementQuery where two extra blank lines are produced in the output
    $costManagementQueryRaw = Invoke-AzCostManagementQuery -Type Usage `
                                                        -Scope "subscriptions/$($Subscription.SubscriptionId)" `
                                                        -DatasetGranularity 'Monthly' `
                                                        -DatasetFilter $filter `
                                                        -Timeframe Custom `
                                                        -TimePeriodFrom $TimePeriodFrom `
                                                        -TimePeriodTo $TimePeriodTo `
                                                        -DatasetAggregation $aggregation 6> $null

    $costManagementQuery = $costManagementQueryRaw | ConvertTo-JSON -Depth 10 | ConvertFrom-Json

    foreach ($row in $costManagementQuery.Row) {
        $costDetail = [PSCustomObject]@{
            SubscriptionId = $Subscription.SubscriptionId
            Subscription = $Subscription.Name
            Tenant = $Tenant.Name
            BillingMonth  = [datetime]$row[2]
            PreTaxCostUSD =  "$" + "$([math]::round([double]$row[0], 2))"
            CostUSD =  "$" + "$([math]::round([double]$row[1], 2))"
        }

        $costDetails += $costDetail
    }
  } catch {
    Write-Host "Failed to get Azure Backup Costs in sub $($Subscription.Name) in tenant $($Tenant.Name)" -ForeGroundColor Red
    Write-Host "Error: $_" -ForeGroundColor Red
  }

  return @{
    Vaults                    = $vaultList
    VMPolicies                = $vmPoliciesList
    VMSQLPolicies             = $vmSQLPoliciesList
    AzureSQLDatabasePolicies  = $azureSQLDatabasePoliciesList
    AzureFilesPolicies        = $azureFilesPoliciesList
    VMItems                   = $vmItems
    VMSQLItems                = $vmSQLItems
    AzureSQLDatabaseItems     = $azureSQLDatabaseItems
    AzureFilesItems           = $azureFilesItems
    AzureFilesProtection      = @($filesProtection)
    CostDetails               = $costDetails
  }
}

# Maps an Azure Backup (Backup Vault / Microsoft.DataProtection) datasource type to the workload name used in
# the CSV output. Returns $null for datasource types this script does not report on.
function Get-AzureDataProtectionWorkload {
  param (
      [Parameter(Mandatory=$false)]
      [string]$DatasourceType
  )

  switch -Wildcard ($DatasourceType) {
    'Microsoft.Storage/storageAccounts/blobServices' { return 'AzureBlob' }
    'Microsoft.DBforPostgreSQL/*'    { return 'AzurePostgreSQL' }
  }
  return $null
}

# Reads the fields this script needs from a Backup Vault instance. Az.DataProtection prints an instance's Property as
# JSON, and depending on how it is returned that can be a typed object or JSON text with camelCase keys, so read it
# either way. Property names are matched case-insensitively, so "resourceID" and "ResourceId" both work.
function Get-AzureDataProtectionInstanceInfo {
  param (
      [Parameter(Mandatory=$true)]
      [PSObject]$Instance
  )

  $readInfo = {
    param($Prop)
    [pscustomobject]@{
      DatasourceType  = $Prop.DataSourceInfo.DatasourceType
      ResourceId      = $Prop.DataSourceInfo.ResourceId
      ResourceName    = $Prop.DataSourceInfo.ResourceName
      PolicyId        = $Prop.PolicyInfo.PolicyId
      ProtectionState = $Prop.CurrentProtectionState
    }
  }

  $prop = $Instance.Property
  if ($prop -is [string]) {
    try { $prop = $prop | ConvertFrom-Json -ErrorAction Stop } catch { $prop = $null }
  }
  $info = & $readInfo $prop

  # Typed Az.DataProtection models print as JSON because that is what their ToString() returns, even when the nested
  # members are not readable as properties, so parse that text.
  if (-not $info.DatasourceType -and $null -ne $prop -and $prop -isnot [string]) {
    $propText = "$prop"
    if ($propText.TrimStart().StartsWith('{')) {
      try { $info = & $readInfo ($propText | ConvertFrom-Json -ErrorAction Stop) } catch { }
    }
  }
  # Last resort: round-trip the object through JSON.
  if (-not $info.DatasourceType -and $null -ne $prop -and $prop -isnot [string]) {
    try { $info = & $readInfo ($prop | ConvertTo-Json -Depth 10 | ConvertFrom-Json) } catch { }
  }
  # Recorded so an unreadable instance can be diagnosed from the log alone.
  $info | Add-Member -NotePropertyName PropertyTypeName -NotePropertyValue $(if ($null -ne $Instance.Property) { $Instance.Property.GetType().FullName } else { 'null' })
  return $info
}

# Azure Backup for Blobs and for PostgreSQL servers is stored in a Backup Vault (Microsoft.DataProtection),
# not in a Recovery Services Vault, so it is not visible to Get-AzureBackupInventory.
function Get-AzureDataProtectionInventory {
  param (
      [Parameter(Mandatory=$true)]
      [PSObject]$Subscription,
      [Parameter(Mandatory=$true)]
      [PSObject]$Tenant
  )

  $dpVaultList = [System.Collections.Generic.List[object]]::new()
  $dpPolicyList = [System.Collections.Generic.List[object]]::new()
  $dpItemList = [System.Collections.Generic.List[object]]::new()

  Write-Host "Getting Azure Backup (Backup Vault) information for subscription: $($Subscription.Name)" -ForegroundColor Green

  try {
    # Some module versions return $null instead of nothing when there are no vaults, which @() would keep as one element.
    $dpVaults = @(Get-AzDataProtectionBackupVault -SubscriptionId $Subscription.SubscriptionId -ErrorAction Stop | Where-Object { $null -ne $_ })
  } catch {
    Write-Error "Unable to collect Azure Backup Vault information for subscription: $($Subscription.Name) under tenant $($Tenant.Name)" -ErrorAction Continue
    Write-Error "Error: $_" -ErrorAction Continue
    return $null
  }

  foreach ($dpVault in $dpVaults) {
    $vaultRG = if ($dpVault.Id -match '/resourceGroups/([^/]+)/') { $Matches[1] } else { $dpVault.ResourceGroupName }
    if (-not $vaultRG) {
      Write-Host "Could not work out the resource group for Backup Vault $($dpVault.Name) in sub $($Subscription.Name); skipping it, so its policies and backup instances are not collected." -ForegroundColor Red
      continue
    }

    $dpVaultObj = [ordered] @{}
    $dpVaultObj.Add("Name", $dpVault.Name)
    $dpVaultObj.Add("Type", $dpVault.Type)
    $dpVaultObj.Add("Tenant", $Tenant.Name)
    $dpVaultObj.Add("Subscription", $Subscription.Name)
    $dpVaultObj.Add("Region", $dpVault.Location)
    $dpVaultObj.Add("ResourceGroup", $vaultRG)
    $dpVaultList.Add((New-Object -TypeName PSObject -Property $dpVaultObj))

    try {
      $vaultPolicies = @(Get-AzDataProtectionBackupPolicy -SubscriptionId $Subscription.SubscriptionId `
                                                          -ResourceGroupName $vaultRG `
                                                          -VaultName $dpVault.Name -ErrorAction Stop)
      foreach ($policy in $vaultPolicies) {
        $policyWorkloads = @($policy.Property.DatasourceType | ForEach-Object { Get-AzureDataProtectionWorkload -DatasourceType $_ } | Where-Object { $_ })
        if ($policyWorkloads.Count -eq 0) { continue }
        $dpPolicyList.Add(($policy | Select-Object -Property `
          @{Name = "Tenant"; Expression = {$Tenant.Name}}, `
          @{Name = "Subscription"; Expression = {$Subscription.Name}}, `
          @{Name = "Region"; Expression = {$dpVault.Location}}, `
          @{Name = "ResourceGroup"; Expression = {$vaultRG}}, `
          @{Name = "VaultName"; Expression = {$dpVault.Name}}, `
          @{Name = "Workload"; Expression = {$policyWorkloads -join ", "}}, `
          *))
      }
    } catch {
      Write-Host "Failed to get Azure Backup Vault policies for vault $($dpVault.Name) in Resource Group $vaultRG in sub $($Subscription.Name) in tenant $($Tenant.Name) in Region $($dpVault.Location)" -ForeGroundColor Red
      Write-Host "Error: $_" -ForegroundColor Red
      Write-Host "The policy list for vault $($dpVault.Name) is incomplete; its backup instances are still listed, but their policy names may have no matching row in the policies file." -ForegroundColor Yellow
    }

    try {
      $vaultInstances = @(Get-AzDataProtectionBackupInstance -SubscriptionId $Subscription.SubscriptionId `
                                                             -ResourceGroupName $vaultRG `
                                                             -VaultName $dpVault.Name -ErrorAction Stop)
      $keptInstances = 0
      $ignoredTypes = @()
      foreach ($instance in $vaultInstances) {
        $instanceInfo = Get-AzureDataProtectionInstanceInfo -Instance $instance
        $datasourceType = $instanceInfo.DatasourceType
        $workload = Get-AzureDataProtectionWorkload -DatasourceType $datasourceType
        if (-not $workload) {
          $ignoredTypes += $(if ($datasourceType) { $datasourceType } else { "<unreadable, Property is $($instanceInfo.PropertyTypeName)>" })
          continue
        }
        $keptInstances++

        $datasourceId = $instanceInfo.ResourceId
        # Anchor the name lookup to the resource type expected for this workload.
        $datasourceNameRegex = if ($workload -eq 'AzureBlob') { '/storageAccounts/([^/]+)' } else { '/(?:flexibleServers|servers)/([^/]+)' }
        $datasourceName = if ($datasourceId -match $datasourceNameRegex) { $Matches[1] } else { $instanceInfo.ResourceName }
        # Database-level PostgreSQL backups (.../servers/<server>/databases/<db>) are reported as one row per
        # database, all sharing the server's DatasourceName. DatasourceDatabase tells those rows apart.
        $datasourceDatabase = if ($datasourceId -match '/databases/([^/]+)') { $Matches[1] } else { $null }
        $policyId = $instanceInfo.PolicyId

        $dpItemObj = [ordered] @{}
        $dpItemObj.Add("Tenant", $Tenant.Name)
        $dpItemObj.Add("Subscription", $Subscription.Name)
        $dpItemObj.Add("Region", $dpVault.Location)
        $dpItemObj.Add("ResourceGroup", $vaultRG)
        $dpItemObj.Add("VaultName", $dpVault.Name)
        $dpItemObj.Add("InstanceName", $instance.Name)
        $dpItemObj.Add("Workload", $workload)
        $dpItemObj.Add("DatasourceType", $datasourceType)
        $dpItemObj.Add("DatasourceName", $datasourceName)
        $dpItemObj.Add("DatasourceDatabase", $datasourceDatabase)
        $dpItemObj.Add("DatasourceResourceId", $datasourceId)
        $dpItemObj.Add("ProtectionPolicyName", $(if ($policyId) { ($policyId -split '/')[-1] } else { $null }))
        $dpItemObj.Add("PolicyId", $policyId)
        $dpItemObj.Add("ProtectionState", $instanceInfo.ProtectionState)
        $dpItemList.Add((New-Object -TypeName PSObject -Property $dpItemObj))
      }
      # Say how many instances were found so a zero is explainable rather than silent.
      Write-Host "Backup Vault $($dpVault.Name): $($vaultInstances.Count) backup instance(s) found, $keptInstances Blob/PostgreSQL" -ForegroundColor Green
      if ($ignoredTypes.Count -gt 0) {
        $ignoredSummary = ($ignoredTypes | Group-Object | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ", "
        Write-Host "  Not reported (other datasource types): $ignoredSummary" -ForegroundColor Yellow
      }
    } catch {
      Write-Host "Failed to get Azure Backup Vault backup instances for vault $($dpVault.Name) in Resource Group $vaultRG in sub $($Subscription.Name) in tenant $($Tenant.Name) in Region $($dpVault.Location)" -ForeGroundColor Red
      Write-Host "Error: $_" -ForeGroundColor Red
    }
  } # foreach ($dpVault in $dpVaults)

  return @{
    Vaults   = @($dpVaultList)
    Policies = @($dpPolicyList)
    Items    = @($dpItemList)
  }
}

function Get-AzureKeyVaultInventory {
  param (
      [Parameter(Mandatory=$true)]
      [PSObject]$Subscription,
      [Parameter(Mandatory=$true)]
      [PSObject]$Tenant,
      [Parameter(Mandatory=$false)]
      [string[]]$UniqueTags = @()
  )

  Write-Host "Getting Key Vault information in $($Subscription.Name)" -ForeGroundColor Green
  $keyVaults = $null
  try{
    $keyVaults = Get-AzKeyVault -ErrorAction Stop
  } catch {
    Write-Error "Unable to collect Azure Key Vault information for subscription: $($Subscription.Name) under tenant $($Tenant.Name)" -ErrorAction Continue
    Write-Error "Error: $_" -ErrorAction Continue
    return $null
  }

  $keyVaultResults = @()
  foreach($keyVault in $keyVaults){
    $vaultDetails = [PSCustomObject]@{
      VaultName = $keyVault.VaultName
      Location = $keyVault.Location
      Tenant = $Tenant.Name
      Subscription  = $Subscription.Name
      NumCertificates =  $null
      NumSecrets =  $null
      NumKeys = $null
    }
    $certificates = $null
    try{
      $certificates = Get-AzKeyVaultCertificate -VaultName $keyVault.VaultName -ErrorAction Stop
      $vaultDetails.NumCertificates = $certificates.count
    } catch {
      # Could not collect certificate info. Will not throw errors as often the same error will repeat
      # One can see in CSV file whether it is 0 or null to see whether we were unable to grab number of
      # certificates
    }
    $secrets = $null
    try{
      $secrets = Get-AzKeyVaultSecret -VaultName $keyVault.VaultName -ErrorAction Stop
      $vaultDetails.NumSecrets = $secrets.count
    } catch {
      # Could not collect secrets info. Will not throw errors as often the same error will repeat
      # One can see in CSV file whether it is 0 or null to see whether we were unable to grab number of
      # secrets
    }
    $keys = $null
    try{
      $keys = Get-AzKeyVaultKey -VaultName $keyVault.VaultName -ErrorAction Stop
      $vaultDetails.NumKeys = $keys.count
    } catch {
      # Could not collect key info. Will not throw errors as often the same error will repeat
      # One can see in CSV file whether it is 0 or null to see whether we were unable to grab number of
      # key
    }
    $keyVaultResults += $vaultDetails
  }
  # Comma prevents PowerShell from unrolling an empty collection to $null in the caller
  return ,$keyVaultResults
}

function Get-AzureVMAndDiskInventory {
  param (
      [Parameter(Mandatory=$true)]
      [PSObject]$Subscription,
      [Parameter(Mandatory=$true)]
      [PSObject]$Tenant,
      [Parameter(Mandatory=$false)]
      [string[]]$UniqueTags = @(),
      [Parameter(Mandatory=$true)]
      [hashtable]$VMList
  )

  # Get a list of all VMs in the current subscription
  try {
    $vms = Get-AzVM -ErrorAction Stop
  } catch {
    Write-Error "Unable to get VMs for Subscription: $($Subscription.Name)" -ErrorAction Continue
    Write-Error "Error: $_" -ErrorAction Continue
    return $null
  }

  # Loop through each VM to get all disk info
  $vmNum=1
  foreach ($vm in $vms) {
    Write-Progress  -Id 2 -Activity "Getting VM information for: $($vm.Name)" `
                    -PercentComplete $(($vmNum/$vms.Count)*100) -ParentId 1  `
                    -Status "VM $($vmNum) of $($vms.Count)"
    $vmNum++
    # Count of and size of all disks attached to the VM
    $diskNum = 0
    $diskSizeGiB = 0
    # Loop through each OS disk on the VM and add to the disk info
    foreach ($osDisk in $vm.StorageProfile.osdisk) {
      $diskNum += 1
      $diskSizeGiB += [int]$osDisk.DiskSizeGB
    }
    # Loop through each data disk on the VM and add to the disk info
    foreach ($dataDisk in $vm.StorageProfile.dataDisks) {
      $diskNum += 1
      $diskSizeGiB += [int]$dataDisk.DiskSizeGB
    }

    $vmObj = [ordered] @{}
    $vmObj.Add("Name",$vm.Name)
    $vmObj.Add("Disks",$diskNum)
    $vmDiskSizes = ConvertTo-SizeUnits -Value $diskSizeGiB -Prefix "Size" -InputUnit GiB -GBPrecision 3
    $vmObj.Add("SizeGiB",$vmDiskSizes["SizeGiB"])
    $vmObj.Add("SizeTiB",$vmDiskSizes["SizeTiB"])
    $vmObj.Add("SizeGB", $vmDiskSizes["SizeGB"])
    $vmObj.Add("SizeTB", $vmDiskSizes["SizeTB"])
    $vmObj.Add("Subscription",$Subscription.Name)
    $vmObj.Add("Tenant",$Tenant.Name)
    $vmObj.Add("Region",$vm.Location)
    $vmObj.Add("ResourceGroup",$vm.ResourceGroupName)
    $vmObj.Add("vmID",$vm.vmID)
    $vmObj.Add("InstanceType",$vm.HardwareProfile.vmSize)
    $vmObj.Add("Status",$vm.StatusCode)
    $vmObj.Add("HasMSSQL","No")
    $vmObj.Add("BackupPolicies", "-")
    $vmObj.Add("InBackupPolicy", $false)

    # Loop through possible tags adding the property if there is one, adding it with a hyphen as it's value if it doesn't.
    if ($vm.Tags.Count -ne 0) {
      $UniqueTags | Foreach-Object {
          if ($vm.Tags[$_]) {
              $vmObj.Add("Tag: $_",$vm.Tags[$_])
          }
          else {
              $vmObj.Add("Tag: $_","-")
          }
      }
    } else {
        $UniqueTags | Foreach-Object { $vmObj.Add("Tag: $_","-") }
    }
    $vmKey = GenerateVMKey -vmName $vm.Name -subName $Subscription.Name -tenantName $Tenant.Name -region $vm.Location
    $VMList[$vmKey] = $vmObj
  }
  Write-Progress -Id 2 -Activity "Getting VM information for: $($vm.Name)" -Completed

  # Get a list of all VMs that have MSSQL in them.
  try {
    $sqlVms = Get-AzSQLVM
  } catch {
    Write-Error "Unable to collect SQL VM information for subscription: $($Subscription.Name) under tenant $($Tenant.Name)" -ErrorAction Continue
    Write-Error "Error: $_" -ErrorAction Continue
    return $null
  }

  # Loop through each SQL VM to and update VM status
  $sqlVmNum=1
  foreach ($sqlVm in $sqlVms) {
    Write-Progress  -Id 3 -Activity "Getting SQL VM information for: $($sqlVm.Name)" `
                    -PercentComplete $(($sqlVmNum/$sqlVms.Count)*100) -ParentId 1 `
                    -Status "SQL VM $($sqlVmNum) of $($sqlVms.Count)"
    $sqlVmNum++
    $vmKey = GenerateVMKey -vmName $sqlVm.Name -subName $Subscription.Name -tenantName $Tenant.Name -region $sqlVm.Location
    if($VMList.containsKey($vmKey)){
      $VMList[$vmKey].HasMSSQL = "Yes"
    } else{
      Write-Host "Not reporting sizing for SQL VM: $vmKey"
    }
  }
  Write-Progress -Id 3 -Activity "Getting VM information for: $($vm.Name)" -Completed
  return $true
}

function Get-AzureSQLInventory {
  param (
      [Parameter(Mandatory=$true)]
      [PSObject]$Subscription,
      [Parameter(Mandatory=$true)]
      [PSObject]$Tenant,
      [Parameter(Mandatory=$false)]
      [string[]]$UniqueTags = @(),
      [Parameter(Mandatory=$true)]
      $SQLList,
      [Parameter(Mandatory=$true)]
      $MIList,
      [Parameter(Mandatory=$true)]
      [hashtable]$MIPolicies
  )

  # $Tenant.Name / $Subscription.Name can be null when Azure has no display name
  # configured; fall back to TenantId/Id so hashtable keys and CSV columns are
  # always populated with a stable, non-null value.
  $tenantKey = if ($Tenant.Name) { $Tenant.Name } else { $Tenant.TenantId }
  $subKey    = if ($Subscription.Name) { $Subscription.Name } else { $Subscription.Id }

  # Get all Azure SQL servers
  try {
    $sqlServers = Get-AzSqlServer -ErrorAction Stop
  } catch {
    Write-Error "Unable to collect Azure SQL Server information for subscription: $($Subscription.Name) under tenant $($Tenant.Name)" -ErrorAction Continue
    Write-Error "Error: $_" -ErrorAction Continue
    return $null
  }

  # Loop through each SQL server to get size info
  $sqlServerNum=1
  foreach ($sqlServer in $sqlServers) {
    Write-Progress  -Id 4 -Activity "Getting Azure SQL information for SQL Server: $($sqlServer.ServerName)" `
                    -PercentComplete $(($sqlServerNum/$sqlServers.Count)*100) -ParentId 1 `
                    -Status "Azure SQL Server $($sqlServerNum) of $($sqlServers.Count)"
    $sqlServerNum++
    # Get all SQL DBs on the current SQL server
    try {
      $sqlDBs = Get-AzSqlDatabase -serverName $sqlServer.ServerName `
                                  -ResourceGroupName $sqlServer.ResourceGroupName -ErrorAction Stop
    }
    catch {
      Write-Error "Unable to collect Azure SQL Server database information for Azure SQL Database server: $($sqlServer.ServerName) in subscription $($Subscription.Name) under tenant $($Tenant.Name)" -ErrorAction Continue
      Write-Error "Error: $_" -ErrorAction Continue
      Continue
    }
    # Loop through each SQL DB on the current SQL server to gather size info
    foreach ($sqlDB in $sqlDBs) {
      # Only count SQL DBs that are not SYSTEM DBs
      if ($sqlDB.SkuName -ne 'System') {
        # If SQL DB is in an Elastic Pool, count the max capacity of Elastic Pool and not the DB
        if ($sqlDB.SkuName -eq 'ElasticPool') {
          # Get Elastic Pool information for the current DB
          try {
            $pools = Get-AzSqlElasticPool -ServerName $sqlDB.ServerName `
                                          -ResourceGroupName $sqlDB.ResourceGroupName -ErrorAction Stop
          }
          catch {
            Write-Error "Unable to collect Azure SQL Server Elastic Pool information for Azure SQL Database server: $($sqlServer.ServerName) in subscription $($Subscription.Name) under tenant $($Tenant.Name)" -ErrorAction Continue
            Write-Error "Error: $_" -ErrorAction Continue
            Continue
          }
          # Loop through the pools on the current database.
          foreach ($pool in $pools) {
            # Check if the current Elastic Pool already exists in the SQL list
            $poolName = $SQLList | Where-Object -Property 'ElasticPool' -eq $pool.ElasticPoolName
            # If Elastic Pool does not exist then add it
            if ($null -eq $poolName) {
              $sqlObj = [ordered] @{}
              $sqlObj.Add("Database","")
              $sqlObj.Add("Server","")
              $sqlObj.Add("ElasticPool",$pool.ElasticPoolName)
              $sqlObj.Add("ManagedInstance","")
              $poolSizes = ConvertTo-SizeUnits -Value $pool.MaxSizeBytes -Prefix "MaxSize" -InputUnit Bytes -GiBPrecision 0 -GBPrecision 3
              $sqlObj.Add("MaxSizeGiB",$poolSizes["MaxSizeGiB"])
              $sqlObj.Add("MaxSizeTiB",$poolSizes["MaxSizeTiB"])
              $sqlObj.Add("MaxSizeGB", $poolSizes["MaxSizeGB"])
              $sqlObj.Add("MaxSizeTB", $poolSizes["MaxSizeTB"])
              $sqlObj.Add("Subscription",$subKey)
              $sqlObj.Add("Tenant",$tenantKey)
              $sqlObj.Add("Region",$pool.Location)
              $sqlObj.Add("ResourceGroup",$pool.ResourceGroupName)
              $sqlObj.Add("DatabaseID","")
              $sqlObj.Add("InstanceType",$pool.SkuName)
              $sqlObj.Add("Status",$pool.Status)

              # Loop through possible tags adding the property if there is one, adding it with a hyphen as it's value if it doesn't.
              if ($pool.Tags.Count -ne 0) {
                $UniqueTags | Foreach-Object {
                    if ($pool.Tags[$_]) {
                        $sqlObj.Add("Tag: $_",$pool.Tags[$_])
                    }
                    else {
                        $sqlObj.Add("Tag: $_","-")
                    }
                }
              } else {
                  $UniqueTags | Foreach-Object { $sqlObj.Add("Tag: $_","-") }
              }
              $SQLList.Add((New-Object -TypeName PSObject -Property $sqlObj)) | Out-Null
            }
          } #foreach ($pool in $pools)
        } else {
          $sqlObj = [ordered] @{}
          $sqlObj.Add("Database",$sqlDB.DatabaseName)
          $sqlObj.Add("Server",$sqlDB.ServerName)
          $sqlObj.Add("ElasticPool","")
          $sqlObj.Add("ManagedInstance","")
          $dbSizes = ConvertTo-SizeUnits -Value $sqlDB.MaxSizeBytes -Prefix "MaxSize" -InputUnit Bytes -GiBPrecision 0 -GBPrecision 3
          $sqlObj.Add("MaxSizeGiB",$dbSizes["MaxSizeGiB"])
          $sqlObj.Add("MaxSizeTiB",$dbSizes["MaxSizeTiB"])
          $sqlObj.Add("MaxSizeGB", $dbSizes["MaxSizeGB"])
          $sqlObj.Add("MaxSizeTB", $dbSizes["MaxSizeTB"])
          $sqlObj.Add("Subscription",$subKey)
          $sqlObj.Add("Tenant",$tenantKey)
          $sqlObj.Add("Region",$sqlDB.Location)
          $sqlObj.Add("ResourceGroup",$sqlDB.ResourceGroupName)
          $sqlObj.Add("DatabaseID",$sqlDB.DatabaseId)
          $sqlObj.Add("InstanceType",$sqlDB.SkuName)
          $sqlObj.Add("Status",$sqlDB.Status)

          $sqlAllocatedBytes = (
            (Get-AzMetric -WarningAction SilentlyContinue `
            -ResourceId $sqlDB.ResourceId `
            -MetricName "allocated_data_storage" `
            -AggregationType Maximum `
            -StartTime (Get-Date).AddDays(-1))
          )
          $sqlUsedBytes = (
              (Get-AzMetric  -WarningAction SilentlyContinue `
              -ResourceId $sqlDB.ResourceId `
              -MetricName "storage" `
              -AggregationType Maximum `
              -StartTime (Get-Date).AddDays(-1))
          )
          $sqlAllocatedAvg = ($sqlAllocatedBytes.Data.Maximum | Select-Object -Last 1)
          $sqlUsedAvg = ($sqlUsedBytes.Data.Maximum | Select-Object -Last 1)

          $sqlObj.Add("Allocated_Bytes", $sqlAllocatedAvg)
          $sqlObj.Add("Utilized_Bytes", $sqlUsedAvg)

          $ltrPolicy = @{}
          try {
            if ($sqlDB.DatabaseName -eq "master"){
              $ltrPolicy = Get-AzSqlDatabaseBackupLongTermRetentionPolicy -ServerName $sqlDB.ServerName `
                                                                          -DatabaseName $sqlDB.DatabaseName `
                                                                          -ResourceGroupName $sqlDB.ResourceGroupName `
                                                                          -ErrorAction SilentlyContinue
            } elseif($sqlObj.InstanceType -eq "DataWarehouse"){
              $ltrPolicy = Get-AzSqlDatabaseBackupLongTermRetentionPolicy -ServerName $sqlDB.ServerName `
                                                                          -DatabaseName $sqlDB.DatabaseName `
                                                                          -ResourceGroupName $sqlDB.ResourceGroupName `
                                                                          -ErrorAction SilentlyContinue
            } else{
              $ltrPolicy = Get-AzSqlDatabaseBackupLongTermRetentionPolicy -ServerName $sqlDB.ServerName `
                                                                          -DatabaseName $sqlDB.DatabaseName `
                                                                          -ResourceGroupName $sqlDB.ResourceGroupName `
                                                                          -ErrorAction Stop
            }
          } catch {
            if ($sqlDB.DatabaseName -ne "master") {
              Write-Host "Failed to get Long Term Retention Policy for DB $($sqlDB.DatabaseName), Server $($sqlDB.ServerName) in sub $($Subscription.Name) in tenant $($Tenant.Name) in $($sqlDB.Location)" -ForeGroundColor Red
              Write-Host "Error: $_" -ForeGroundColor Red
            }
          }

          $strPolicy = @{}
          try {
            if ($sqlDB.DatabaseName -eq "master"){
              $strPolicy = Get-AzSqlDatabaseBackupShortTermRetentionPolicy  -ServerName $sqlDB.ServerName `
                                                                            -DatabaseName $sqlDB.DatabaseName `
                                                                            -ResourceGroupName $sqlDB.ResourceGroupName `
                                                                            -ErrorAction SilentlyContinue
            } elseif($sqlObj.InstanceType -eq "DataWarehouse"){
              $strPolicy = Get-AzSqlDatabaseBackupShortTermRetentionPolicy  -ServerName $sqlDB.ServerName `
                                                                            -DatabaseName $sqlDB.DatabaseName `
                                                                            -ResourceGroupName $sqlDB.ResourceGroupName `
                                                                            -ErrorAction SilentlyContinue
            } else{
              $strPolicy = Get-AzSqlDatabaseBackupShortTermRetentionPolicy  -ServerName $sqlDB.ServerName `
                                                                            -DatabaseName $sqlDB.DatabaseName `
                                                                            -ResourceGroupName $sqlDB.ResourceGroupName `
                                                                            -ErrorAction Stop
            }
          } catch {
            if ($sqlDB.DatabaseName -ne "master") {
              Write-Host "Failed to get Short Term Retention Policy for DB $($sqlDB.DatabaseName), Server $($sqlDB.ServerName) in sub $($Subscription.Name) in tenant $($Tenant.Name) in $($sqlDB.Location)" -ForeGroundColor Red
              Write-Host "Error: $_" -ForeGroundColor Red
            }
          }

          $sqlObj.Add("LTRWeeklyRetention",$ltrPolicy.WeeklyRetention)
          $sqlObj.Add("LTRMonthlyRetention",$ltrPolicy.MonthlyRetention)
          $sqlObj.Add("LTRYearlyRetention",$ltrPolicy.YearlyRetention)
          $sqlObj.Add("LTRWeekOfYear",$ltrPolicy.WeekOfYear)
          $sqlObj.Add("PITR (Days)",$strPolicy.RetentionDays)
          $sqlObj.Add("DiffBackupFrequency (Hours)",$strPolicy.DiffBackupIntervalInHours)

          # Loop through possible tags adding the property if there is one, adding it with a hyphen as it's value if it doesn't.
          if ($sqlDB.Tags.Count -ne 0) {
            $UniqueTags | Foreach-Object {
                if ($sqlDB.Tags[$_]) {
                    $sqlObj.Add("Tag: $_",$sqlDB.Tags[$_])
                }
                else {
                    $sqlObj.Add("Tag: $_","-")
                }
            }
          } else {
              $UniqueTags | Foreach-Object { $sqlObj.Add("Tag: $_","-") }
          }
          $SQLList.Add((New-Object -TypeName PSObject -Property $sqlObj)) | Out-Null
        }  # else not an Elastic Pool but normal SQL DB
      }  # if ($sqlDB.SkuName -ne 'System')
    }  # foreach ($sqlDB in $sqlDBs)
  }  # foreach ($sqlServer in $sqlServers)
  Write-Progress -Id 4 -Activity "Getting Azure SQL information for SQL Server: $($sqlServer.ServerName)" -Completed

  # Get all Azure Managed Instances
  try {
    $sqlManagedInstances = Get-AzSqlInstance -ErrorAction Stop
  } catch {
    Write-Error "Unable to collect Azure Manged Instance information for subscription: $($Subscription.Name) in subscription $($Subscription.Name) under tenant $($Tenant.Name)" -ErrorAction Continue
    Write-Error "Error: $_" -ErrorAction Continue
    return $null
  }

  # Loop through each SQL Managed Instances to get size info
  $managedInstanceNum=1

  # Setting up nested JSON accordingly if needed for this tenant/sub
  # JSON output is tenant -> sub -> MI -> Databases in MI
  if(-not $MIPolicies.ContainsKey($tenantKey)){
    $MIPolicies[$tenantKey] = @{}
  }
  if(-not $MIPolicies[$tenantKey].ContainsKey($subKey)){
    $MIPolicies[$tenantKey][$subKey] = @{}
  }

  foreach ($MI in $sqlManagedInstances) {
    Write-Progress  -Id 5 -Activity "Getting Azure Managed Instance information for: $($MI.ManagedInstanceName)" `
                    -PercentComplete $(($managedInstanceNum/$sqlManagedInstances.Count)*100) -ParentId 1 `
                    -Status "SQL Managed Instance $($managedInstanceNum) of $($sqlManagedInstances.Count)"

    $databasesCounter = 0
    $databases = @()
    try{
      $databases = Get-AzSqlInstanceDatabase  -InstanceName $($MI.ManagedInstanceName) `
                                              -ResourceGroupName $($MI.ResourceGroupName) -ErrorAction Stop `
                                              | ConvertTo-JSON -Depth 10 | ConvertFrom-JSON
    } catch {
      Write-Host "Issue getting SqlInstance Databases from $($MI.ManagedInstanceName) in $($MI.ResourceGroupName) in subscription $($Subscription.Name) under tenant $($Tenant.Name)"
    }
    foreach($database in $databases){
      $databasesCounter++
      try{
      $str = Get-AzSqlInstanceDatabaseBackupShortTermRetentionPolicy  -ResourceGroupName $($MI.ResourceGroupName) `
                                                                      -InstanceName $($MI.ManagedInstanceName) `
                                                                      -DatabaseName $($database.Name) -ErrorAction Stop
      if($str){
        $database | Add-Member -MemberType NoteProperty -Name "STR" -Value $($str | ConvertTo-JSON -Depth 10 | ConvertFrom-JSON)
      }
      $ltr = Get-AzSqlInstanceDatabaseBackupLongTermRetentionPolicy -ResourceGroupName $($MI.ResourceGroupName) `
                                                                    -InstanceName $($MI.ManagedInstanceName) `
                                                                    -DatabaseName $($database.Name) -ErrorAction Stop
      if($ltr){
        $database | Add-Member -MemberType NoteProperty -Name "LTR" -Value $($ltr | ConvertTo-JSON -Depth 10 | ConvertFrom-JSON)
      }
      } catch {
        Write-Host "failed to get LTR/STR for  $($database.Name) in $($MI.ManagedInstanceName) in subscription $($Subscription.Name) under tenant $($Tenant.Name)"
        Write-Host "Error: $_" -ForeGroundColor Red
      }
    }
    $MIPolicies[$tenantKey][$subKey][$($MI.ManagedInstanceName)] = $databases

    $managedInstanceNum++
    $sqlObj = [ordered] @{}
    $sqlObj.Add("Database","")
    $sqlObj.Add("Server","")
    $sqlObj.Add("ElasticPool","")
    $sqlObj.Add("ManagedInstance",$MI.ManagedInstanceName)
    $miSizes = ConvertTo-SizeUnits -Value $MI.StorageSizeInGB -Prefix "MaxSize" -InputUnit GiB -GBPrecision 3
    $sqlObj.Add("MaxSizeGiB",$miSizes["MaxSizeGiB"])
    $sqlObj.Add("MaxSizeTiB",$miSizes["MaxSizeTiB"])
    $sqlObj.Add("MaxSizeGB", $miSizes["MaxSizeGB"])
    $sqlObj.Add("MaxSizeTB", $miSizes["MaxSizeTB"])
    $sqlObj.Add("Subscription",$subKey)
    $sqlObj.Add("Tenant",$tenantKey)
    $sqlObj.Add("Region",$MI.Location)
    $sqlObj.Add("ResourceGroup",$MI.ResourceGroupName)
    $sqlObj.Add("DatabaseID","")
    $sqlObj.Add("InstanceType",$MI.Sku.Name)
    $sqlObj.Add("Status",$MI.Status)
    $sqlObj.Add("Databases", $databasesCounter)

    $sqlUsedBytes = (
        (Get-AzMetric  -WarningAction SilentlyContinue `
        -ResourceId $MI.Id `
        -MetricName "storage_space_used_mb" `
        -AggregationType Maximum `
        -StartTime (Get-Date).AddDays(-1))
    )
    $sqlUsedAvg = ($sqlUsedBytes.Data.Maximum | Select-Object -Last 1)
    $sqlObj.Add("storage_space_used_mb", $sqlUsedAvg)

    # Loop through possible tags adding the property if there is one, adding it with a hyphen as it's value if it doesn't.
    if ($MI.Tags.Count -ne 0) {
      $UniqueTags | Foreach-Object {
          if ($_ -and $MI.Tags.ContainsKey($_)) {
              $sqlObj.Add("Tag: $_",$MI.Tags[$_])
          }
          else {
              $sqlObj.Add("Tag: $_","-")
          }
      }
    } else {
        $UniqueTags | Foreach-Object {
            if ($_) { $sqlObj.Add("Tag: $_","-") }
        }
    }
    $MIList.Add((New-Object -TypeName PSObject -Property $sqlObj)) | Out-Null
  } # foreach ($MI in $sqlManagedInstances)
  Write-Progress -Id 5 -Activity "Getting Azure Managed Instance information for: $($MI.ManagedInstanceName)" -Completed
  return $true
}

function Get-AzurePostgreSQLInventory {
  param (
      [Parameter(Mandatory=$true)]
      [PSObject]$Subscription,
      [Parameter(Mandatory=$true)]
      [PSObject]$Tenant,
      [Parameter(Mandatory=$false)]
      [string[]]$UniqueTags = @()
  )

  $flexibleServerList = [System.Collections.ArrayList]@()

  Write-Host "Getting Azure PostgreSQL Flexible Server information for subscription: $($Subscription.Name)" -ForegroundColor Green

  try {
    $pgFlexServers = Get-AzPostgreSqlFlexibleServer -ErrorAction Stop
  } catch {
    Write-Error "Unable to collect Azure PostgreSQL Flexible Server information for subscription: $($Subscription.Name) under tenant $($Tenant.Name)" -ErrorAction Continue
    Write-Error "Error: $_" -ErrorAction Continue
    return $null
  }

  $pgFlexNum = 1
  foreach ($server in $pgFlexServers) {
    Write-Progress -Id 10 -Activity "Getting Azure PostgreSQL Flexible Server information for: $($server.Name)" `
                  -PercentComplete $(($pgFlexNum / [Math]::Max($pgFlexServers.Count, 1)) * 100) -ParentId 1 `
                  -Status "PostgreSQL Flexible Server $($pgFlexNum) of $($pgFlexServers.Count)"
    $pgFlexNum++

    # Count user databases only. A Flexible Server always has the system databases azure_maintenance, azure_sys and
    # postgres, so a server with no user databases reports 0 and one with a single user database reports 1.
    # Left as $null (blank in the CSV) when the lookup fails, so it is not mistaken for a server with no user databases.
    $dbCount = $null
    try {
      $dbs = Get-AzPostgreSqlFlexibleServerDatabase -ResourceGroupName $server.ResourceGroupName -ServerName $server.Name -ErrorAction Stop
      $dbCount = @($dbs | Where-Object { $_.Name -notin @('azure_maintenance', 'postgres', 'azure_sys') }).Count
    } catch {
      Write-Host "Unable to get database count for PostgreSQL Flexible Server: $($server.Name). DatabaseCount will be blank." -ForegroundColor Yellow
    }

    # StorageSizeGb is already in GiB. ConvertTo-SizeUnits casts to [double], which would turn $null into 0, so the size
    # columns stay blank when Azure gives no size.
    $pgSizes = @{ MaxSizeGiB = $null; MaxSizeTiB = $null; MaxSizeGB = $null; MaxSizeTB = $null }
    if ($null -ne $server.StorageSizeGb) {
      $pgSizes = ConvertTo-SizeUnits -Value $server.StorageSizeGb -Prefix "MaxSize" -InputUnit GiB -GiBPrecision 0 -GBPrecision 3
    }
    # Which of the two sizer size ranges the server falls in, from its provisioned size: exactly 1 TiB (1024 GiB) is in
    # the larger range, matching the formula service. Blank when Azure gives no size, rather than defaulting to "under".
    $pgSizeBucket = if ($null -eq $server.StorageSizeGb) { $null }
                    elseif ([double]$server.StorageSizeGb -ge 1024) { "1 TiB and over" }
                    else { "Under 1 TiB" }

    $pgObj = [ordered] @{}
    $pgObj.Add("Server", $server.Name)
    $pgObj.Add("ResourceGroup", $server.ResourceGroupName)
    $pgObj.Add("Subscription", $Subscription.Name)
    $pgObj.Add("Tenant", $Tenant.Name)
    $pgObj.Add("Region", $server.Location)
    $pgObj.Add("Version", $server.Version)
    $pgObj.Add("SkuName", $server.SkuName)
    $pgObj.Add("SkuTier", $server.SkuTier)
    $skuVCores = if ($server.SkuName -match '_[A-Z]+(\d+)') { [int]$Matches[1] } else { $null }
    $pgObj.Add("SkuCapacity", $skuVCores)
    $pgObj.Add("MaxSizeGiB", $pgSizes["MaxSizeGiB"])
    $pgObj.Add("MaxSizeTiB", $pgSizes["MaxSizeTiB"])
    $pgObj.Add("MaxSizeGB",  $pgSizes["MaxSizeGB"])
    $pgObj.Add("MaxSizeTB",  $pgSizes["MaxSizeTB"])
    $pgObj.Add("SizeBucket", $pgSizeBucket)
    $pgObj.Add("Status", $server.State)
    $pgObj.Add("AdministratorLogin", $server.AdministratorLogin)
    $pgObj.Add("BackupRetentionDays", $server.BackupRetentionDay)
    $pgObj.Add("GeoRedundantBackup", $server.BackupGeoRedundantBackup)
    $pgObj.Add("HighAvailabilityMode", $server.HighAvailabilityMode)
    $pgObj.Add("DatabaseCount", $dbCount)

    # storage_used is aggregated as Maximum over the last 24 hours, so this is the peak, not the latest value.
    # Take the highest non-null datapoint so a trailing empty sample (stopped server,
    # metric lag) is reported as blank instead of being mistaken for 0 bytes used.
    # If the metric call fails (for example missing Monitoring Reader permission), warn and leave the columns blank.
    $pgUsedPoints = @()
    try {
      $pgUsedPoints = @((Get-AzMetric -WarningAction SilentlyContinue `
        -ResourceId $server.Id `
        -MetricName "storage_used" `
        -AggregationType Maximum `
        -StartTime (Get-Date).AddDays(-1) `
        -ErrorAction Stop).Data.Maximum | Where-Object { $null -ne $_ })
    } catch {
      Write-Host "Unable to get the storage_used metric for PostgreSQL Flexible Server: $($server.Name). Utilized columns will be blank." -ForegroundColor Yellow
      Write-Host "Error: $_" -ForegroundColor Yellow
    }
    $pgUsedBytes = if ($pgUsedPoints.Count -gt 0) { ($pgUsedPoints | Measure-Object -Maximum).Maximum } else { $null }
    $pgObj.Add("Utilized_Bytes", $pgUsedBytes)
    # ConvertTo-SizeUnits casts to [double], which would turn $null into 0, so only convert real values.
    if ($null -ne $pgUsedBytes) {
      $pgUsedSizes = ConvertTo-SizeUnits -Value $pgUsedBytes -Prefix "Utilized" -InputUnit Bytes
      $pgObj.Add("Utilized_GiB", $pgUsedSizes["UtilizedGiB"])
      $pgObj.Add("Utilized_TiB", $pgUsedSizes["UtilizedTiB"])
      $pgObj.Add("Utilized_GB",  $pgUsedSizes["UtilizedGB"])
      $pgObj.Add("Utilized_TB",  $pgUsedSizes["UtilizedTB"])
    } else {
      $pgObj.Add("Utilized_GiB", $null)
      $pgObj.Add("Utilized_TiB", $null)
      $pgObj.Add("Utilized_GB",  $null)
      $pgObj.Add("Utilized_TB",  $null)
    }

    $pgObj.Add("BackupPolicies", "-")
    $pgObj.Add("InBackupPolicy", $false)

    if ($server.Tag -and $server.Tag.Count -ne 0) {
      $UniqueTags | ForEach-Object {
        # Compare with $null, not truthiness, so a tag that exists with an empty value is not reported as missing
        if ($null -ne $server.Tag[$_]) { $pgObj.Add("Tag: $_", $server.Tag[$_]) }
        else                           { $pgObj.Add("Tag: $_", "-") }
      }
    } else {
      $UniqueTags | ForEach-Object { $pgObj.Add("Tag: $_", "-") }
    }

    $flexibleServerList.Add((New-Object -TypeName PSObject -Property $pgObj)) | Out-Null
  }
  Write-Progress -Id 10 -Activity "Getting Azure PostgreSQL Flexible Server information" -Completed

  return ,$flexibleServerList
}

function Get-AzureCosmosDBInventory {
  param (
      [Parameter(Mandatory=$true)]
      [PSObject]$Subscription,
      [Parameter(Mandatory=$true)]
      [PSObject]$Tenant,
      [Parameter(Mandatory=$false)]
      [string[]]$UniqueTags = @()
  )

  try {
    $resourceGroups = Get-AzResourceGroup
  } catch {
    Write-Error "Unable to collect Resource Group information for CosmosDBs in subscription: $($Subscription.Name) in subscription $($Subscription.Name) under tenant $($Tenant.Name)" -ErrorAction Continue
    Write-Error "Error: $_" -ErrorAction Continue
    return $null
  }

  $cosmosDBResults = [System.Collections.ArrayList]@()
  $rgCounter = 0
  foreach ($rg in $resourceGroups) {
    $rgCounter++
    Write-Progress -Id 6 -Activity "Getting Azure CosmosDB information for: $($rg.ResourceGroupName)" `
                  -PercentComplete $(($rgCounter/$resourceGroups.Count)*100) -ParentId 1 `
                  -Status "Resource Group $($rgCounter) of $($resourceGroups.Count)"
    try {
      $cosmosDBAccounts = Get-AzCosmosDBAccount -ResourceGroupName $rg.ResourceGroupName -ErrorAction SilentlyContinue
    } catch {
      Write-Error "Unable to collect CosmosDB information for Resource Group $($rg.ResourceGroupName) in subscription: $($Subscription.Name) in subscription $($Subscription.Name) under tenant $($Tenant.Name)" -ErrorAction Continue
      Write-Error "Error: $_" -ErrorAction Continue
      Continue
    }

    foreach ($account in $cosmosDBAccounts) {

      $dbAccountObj = [ordered] @{}
      $dbAccountObj.Add("Subscription",$Subscription.Name)
      $dbAccountObj.Add("Tenant",$Tenant.Name)
      $dbAccountObj.Add("Name",$account.Name)
      $dbAccountObj.Add("Location",$account.Location)
      $dbAccountObj.Add("Id",$account.Id)
      $dbAccountObj.Add("Kind",$account.Kind)
      $dbAccountObj.Add("InstanceId",$account.InstanceId)
      $dbAccountObj.Add("BackupPolicyBackupIntervalInMinutes",$account.BackupPolicy.BackupIntervalInMinutes)
      $dbAccountObj.Add("BackupPolicyBackupRetentionIntervalInHours",$account.BackupPolicy.BackupRetentionIntervalInHours)
      $dbAccountObj.Add("BackupPolicyBackupType",$account.BackupPolicy.BackupType)
      $dbAccountObj.Add("BackupPolicyBackupStorageRedundancy",$account.BackupPolicy.BackupStorageRedundancy)
      $dbAccountObj.Add("BackupPolicyTier",$account.BackupPolicy.Tier)
      $dbAccountObj.Add("MinimalTlsVersion",$account.MinimalTlsVersion)
      $dbAccountObj.Add("NameDatabaseAccountOfferType",$account.NameDatabaseAccountOfferType)


      $id = $account.Id
      $azSAUsedCapacity = (Get-AzMetric -WarningAction SilentlyContinue `
      -ResourceId $id `
      -MetricName DocumentCount `
      -AggregationType Maximum `
      -StartTime (Get-Date).AddDays(-1)).Data.Maximum | Select-Object -Last 1
      $dbAccountObj.Add("DocumentCount",$azSAUsedCapacity)
      $azSAUsedCapacity = (Get-AzMetric -WarningAction SilentlyContinue `
      -ResourceId $id `
      -MetricName DataUsage `
      -AggregationType Maximum `
      -StartTime (Get-Date).AddDays(-1)).Data.Maximum | Select-Object -Last 1
      $dbAccountObj.Add("DataUsage",$azSAUsedCapacity)
      $azSAUsedCapacity = (Get-AzMetric -WarningAction SilentlyContinue `
      -ResourceId $id `
      -MetricName PhysicalPartitionSizeInfo `
      -AggregationType Maximum `
      -StartTime (Get-Date).AddDays(-1)).Data.Maximum | Select-Object -Last 1
      $dbAccountObj.Add("PhysicalPartitionSizeInfo",$azSAUsedCapacity)
      $azSAUsedCapacity = (Get-AzMetric -WarningAction SilentlyContinue `
      -ResourceId $id `
      -MetricName PhysicalPartitionCount `
      -AggregationType Maximum `
      -StartTime (Get-Date).AddDays(-1)).Data.Maximum | Select-Object -Last 1
      $dbAccountObj.Add("PhysicalPartitionCount",$azSAUsedCapacity)
      $azSAUsedCapacity = (Get-AzMetric -WarningAction SilentlyContinue `
      -ResourceId $id `
      -MetricName IndexUsage `
      -AggregationType Maximum `
      -StartTime (Get-Date).AddDays(-1)).Data.Maximum | Select-Object -Last 1
      $dbAccountObj.Add("IndexUsage",$azSAUsedCapacity)

    # Loop through possible tags adding the property if there is one, adding it with a hyphen as it's value if it doesn't.
    if ($account.Tags.Count -ne 0) {
      $UniqueTags | Foreach-Object {
          if ($account.Tags[$_]) {
              $dbAccountObj.Add("Tag: $_",$account.Tags[$_])
          }
          else {
              $dbAccountObj.Add("Tag: $_","-")
          }
      }
    } else {
        $UniqueTags | Foreach-Object { $dbAccountObj.Add("Tag: $_","-") }
    }
      $cosmosDBResults.Add((New-Object -TypeName PSObject -Property $dbAccountObj)) | Out-Null
    }
  }
  Write-Progress -Id 6 -Activity "Getting Azure CosmosDB information for: $($rg.ResourceGroupName)" -Completed
  # Comma prevents PowerShell from unrolling an empty collection to $null in the caller
  return ,$cosmosDBResults
}

try{

# Filenames of the CSVs to output
$fileDate = $date.ToString("yyyy-MM-dd_HHmm")
$outputAKS = "azure_aks_info-$($fileDate).csv"
$outputVmDisk = "azure_vmdisk_info-$($fileDate).csv"
$outputSQL = "azure_sql_info-$($fileDate).csv"
$outputMI = "azure_mi_sql_info-$($fileDate).csv"
$outputMiDbLtrStrJSON = "azure_mi_db_items-$($fileDate).json"
$outputAzSA = "azure_storage_account_info-$($fileDate).csv"
$outputAzCon = "azure_storage_account_container_info-$($fileDate).csv"
$outputAzFS = "azure_file_share_info-$($fileDate).csv"
$outputAzVaults = "azure_backup_vault_info-$($fileDate).csv"
#$outputAzVaultVMPolicies = "azure_backup_vault_VM_policies-$($fileDate).csv"
$outputAzVaultVMPoliciesJSON = "azure_backup_vault_VM_policies-$($fileDate).json"
#$outputAzVaultVMSQLPolicies = "azure_backup_vault_VM_SQL_policies-$($fileDate).csv"
$outputAzVaultVMSQLPoliciesJSON = "azure_backup_vault_VM_SQL_policies-$($fileDate).json"
#$outputAzVaultAzureSQLDatabasePolicies = "azure_backup_vault_Azure_SQL_Database_Policies-$($fileDate).csv"
$outputAzVaultAzureSQLDatabasePoliciesJSON = "azure_backup_vault_Azure_SQL_Database_Policies-$($fileDate).json"
#$outputAzVaultAzureFilesPolicies = "azure_backup_vault_Azure_Files_Policies-$($fileDate).csv"
$outputAzVaultAzureFilesPoliciesJSON = "azure_backup_vault_Azure_Files_Policies-$($fileDate).json"
$outputAzVaultVMItems = "azure_backup_vault_VM_items-$($fileDate).csv"
$outputAzVaultVMSQLItem = "azure_backup_vault_VM_SQL_items-$($fileDate).csv"
$outputAzVaultAzureSQLDatabaseItems = "azure_backup_vault_Azure_SQL_Database_items-$($fileDate).csv"
$outputAzVaultAzureFilesItems = "azure_backup_vault_Azure_Files_items-$($fileDate).csv"
$outputAzVaultBackupCostsItems = "azure_backup_costs-$($fileDate).csv"
$outputAzDpVaults = "azure_backup_data_protection_vaults-$($fileDate).csv"
$outputAzDpPoliciesJSON = "azure_backup_data_protection_policies-$($fileDate).json"
$outputAzDpItems = "azure_backup_data_protection_items-$($fileDate).csv"
$outputAzCosmosDB = "azure_cosmos_db-$($fileDate).csv"
$outputAzKeyVault = "azure_key_vault-$($fileDate).csv"
$outputAzPostgreSQLFlexible = "azure_postgres_info-$($fileDate).csv"
$outputFiles = @()

Write-Host "Current identity:" -ForeGroundColor Green
$context = Get-AzContext
$context | Select-Object -Property Account,Environment,Tenant |  format-table

# Arrays for collecting data.
$aksList = @()
$azTags = @()
$vmList = @{}
$sqlList = [System.Collections.ArrayList]@()
$miList = [System.Collections.ArrayList]@()
$miPolicies = @{}
$azSAList = @()
$azConList = @()
$azFSList = @()
$azVaultList = @()
$azVaultVMPoliciesList = @()
$azVaultVMSQLPoliciesList = @()
$azVaultAzureSQLDatabasePoliciesList = @()
$azVaultAzureFilesPoliciesList = @()
$azVaultVMItems = @()
$azVaultVMSQLItems = @()
$azVaultAzureSQLDatabaseItems = @()
$azVaultAzureFilesItems = @()
$azDpVaultList = @()
$azDpPolicyList = @()
$azDpItemList = @()
$backupCostDetails = @()
$cosmosDBs = @()
$keyVaultList = @()
$pgFlexList     = [System.Collections.ArrayList]@()

switch ($PSCmdlet.ParameterSetName) {
  'Subscriptions' {
    Write-Host "Finding specified subscription(s)..." -ForegroundColor Green
    $subs = @()
    foreach ($subscription in ($Subscriptions -split ',' | ForEach-Object { $_.Trim() })) {
      Write-Host "Getting subscription information for: $($subscription)..."
      try {
        $subs = $subs + $(Get-AzSubscription -SubscriptionName "$subscription" -TenantId $context.Tenant.Id -ErrorAction Stop)
      } catch {
        Write-Error "Unable to get subscription information for subscription: $($subscription)"
        Write-Error "Error: $_"
        Continue
      }
    }
  }
  'SubscriptionIds' {
    Write-Host "Finding specified subscription(s)..." -ForegroundColor Green
    $subs = @()
    foreach ($subscription in ($SubscriptionIds -split ',' | ForEach-Object { $_.Trim() })) {
      Write-Host "Getting subscription information for: $($subscription)..."
      try {
        $subs = $subs + $(Get-AzSubscription -SubscriptionId "$subscription" -TenantId $context.Tenant.Id -ErrorAction Stop)
      } catch {
        Write-Error "Unable to get subscription information for subscription: $($subscription)"
        Write-Error "Error: $_"
        Continue
      }
    }
  }
  'AllSubscriptions' {
    Write-Host "Finding all subscription(s)..." -ForegroundColor Green
    try {
      $subs =  Get-AzSubscription -TenantId $context.Tenant.Id -ErrorAction Stop
    } catch {
      Write-Error "Unable to get subscription information."
      Write-Error "Error: $_"
      Write-Host "Exiting..." -ForegroundColor Green
      exit      
    }
  } 
  'CurrentSubscription' {
    # If no subscription is specified, only use the current subscription
    Write-Host "Gathering subscription information for $($context.Subscription.Name) ..." -ForegroundColor Green
    try {
      $subs = Get-AzSubscription -TenantId $context.Tenant.Id -SubscriptionName $context.Subscription.Name -ErrorAction Stop
    } catch {
      Write-Error "Unable to get subscription information from current subscription: $($context.Subscription.Name)"
      Write-Error "Error: $_"
      Write-Host "Exiting..." -ForegroundColor Green
      exit
    }
  }
  'ManagementGroups' {
    # If Azure Management Groups are used, look for all subscriptions in the Azure Management Group
    Write-Host "Gathering subscription information from Management Groups..." -ForegroundColor Green
    $subs = @()
    foreach ($managementGroup in ($ManagementGroups -split ',' | ForEach-Object { $_.Trim() })) {
      try {
        $subscriptionNames = $(Search-AzGraph `
          -Query "ResourceContainers | where type =~ 'microsoft.resources/subscriptions'" `
          -ManagementGroup $managementGroup -ErrorAction Stop).name
        foreach ($subName in $subscriptionNames) {
          $sub = Get-AzSubscription -TenantId $context.Tenant.Id -SubscriptionName $subName -ErrorAction Stop
          $subs += $sub
        }
      } catch {
        Write-Error "Unable to gather subscriptions from Management Group: $($managementGroup)"
        Write-Error "Error: $_"
        Continue
      }
    }
  }
}

# Get tag keys from all specified subscriptions

$subNum=1
$processedSubs=0
Write-Host "Getting tag information from $($subs.Count) subscription(s)..." -ForeGroundColor Green
foreach ($sub in $subs) {
  Write-Progress  -Id 1 -Activity "Getting tag information from subscription: $($sub.Name)" `
                  -PercentComplete $(($subNum/$subs.Count)*100)  `
                  -Status "Subscription $($subNum) of $($subs.Count)"
  $subNum++

  try {
    Set-AzContext -SubscriptionName $sub.Name -TenantId $context.Tenant.Id -ErrorAction Stop | Out-Null
  } catch {
    Write-Error "Error switching to subscription: $($sub.Name)"
    Write-Error "Error: $_"
    Continue
  }

  try {
    $tags = $(Get-AzTag -ErrorAction Stop).Name
    if ($tags) {
      $azTags += $tags
    }
  } catch {
    Write-Warning "Unable to collect tag information from subscription: $($sub.Name). Error: $_"
  }
} # foreach ($sub in $subs)
Write-Progress -Id 1 -Activity "Getting tag information from subscription: $($sub.Name)" -Completed

$uniqueAzTags = $azTags | Where-Object { $_ -ne $null -and $_ -ne "" } | Sort-Object -Unique
if (-not $uniqueAzTags) {
  $uniqueAzTags = @()  # Ensure it's an empty array, not null
}

# Get Azure information for all specified subscriptions
$subNum=1
$processedSubs=0
Write-Host "Processing $($subs.Count) subscription(s)..." -ForeGroundColor Green
foreach ($sub in $subs) {
  Write-Progress  -Id 1 -Activity "Getting information from subscription: $($sub.Name)" `
                  -PercentComplete $(($subNum/$subs.Count)*100) `
                  -Status "Subscription $($subNum) of $($subs.Count)"
  $subNum++

  try {
    Set-AzContext -SubscriptionName $sub.Name -TenantId $context.Tenant.Id -ErrorAction Stop | Out-Null
  } catch {
    Write-Error "Error switching to subscription: $($sub.Name)"
    Write-Error "Error: $_"
    Continue
  }

  #Get tenant name for subscription
  try {
    $tenant = Get-AzTenant -TenantId $($sub.TenantId) -ErrorAction Stop
  } catch {
    Write-Error "Error getting tenant information for: $($sub.TenantId))"
    Write-Error "Error: $_"
    Continue
  }
  $processedSubs++

  if ($SkipAzureVMandManagedDisks -ne $true) {
    $vmResult = Get-AzureVMAndDiskInventory -Subscription $sub -Tenant $tenant -UniqueTags $uniqueAzTags -VMList $vmList
    if ($null -eq $vmResult) {
      Continue
    }
  } #if ($SkipAzureVMandManagedDisks -ne $true)

  if ($SkipAzureSQLandMI -ne $true) {
    $sqlResult = Get-AzureSQLInventory -Subscription $sub -Tenant $tenant -UniqueTags $uniqueAzTags `
        -SQLList $sqlList -MIList $miList -MIPolicies $miPolicies
    if ($null -eq $sqlResult) {
      Continue
    }
  } #if ($SkipAzureSQLandMI -ne $true)

  if($SkipAzureCosmosDB -ne $true) {
    $cosmosResult = Get-AzureCosmosDBInventory -Subscription $sub -Tenant $tenant -UniqueTags $uniqueAzTags
    if ($null -eq $cosmosResult) {
      Continue
    }
    $cosmosDBs += $cosmosResult
  } # if($SkipAzureCosmosDB -ne $true)

  if ($SkipAzurePostgreSQL -ne $true) {
    $pgResult = Get-AzurePostgreSQLInventory -Subscription $sub -Tenant $tenant -UniqueTags $uniqueAzTags
    if ($null -ne $pgResult) {
      $pgFlexList.AddRange($pgResult) | Out-Null
    }
  } # if ($SkipAzurePostgreSQL -ne $true)

  if ($SkipAKS -ne $true) {
    # AKS failure in master only skipped AKS itself, not the subscription's
    # remaining workloads — preserve that semantic by appending only when non-null.
    $aksResult = Get-AzureAKSInventory -Subscription $sub -Tenant $tenant -UniqueTags $uniqueAzTags
    if ($null -ne $aksResult) {
      $aksList += $aksResult
    }
  } # if ($SkipAKS -ne $true)

  if ($SkipAzureStorageAccounts -ne $true) {
    $storageResult = Get-AzureStorageAndFilesInventory -Subscription $sub -Tenant $tenant `
        -UniqueTags $uniqueAzTags -SkipFiles:$SkipAzureFiles -GetContainerDetails:$GetContainerDetails
    if ($null -eq $storageResult) {
      Continue
    }
    $azSAList += $storageResult.StorageAccounts
    $azConList += $storageResult.BlobContainers
    $azFSList += $storageResult.FileShares
  } # if ($SkipAzureStorageAccounts -ne $true)

  if ($SkipAzureBackup -ne $true) {
    $dpResult = $null
    # Collected before the Recovery Services Vault inventory so a failure there (which skips the rest of this
    # subscription) does not also drop the Backup Vault data.
    if ($dataProtectionAvailable) {
      $dpResult = Get-AzureDataProtectionInventory -Subscription $sub -Tenant $tenant
      if ($null -ne $dpResult) {
        $azDpVaultList += $dpResult.Vaults
        $azDpPolicyList += $dpResult.Policies
        $azDpItemList += $dpResult.Items
        # Flag Blob-protected storage accounts here too, for the same reason.
        if ($storageResult) {
          Set-AzureStorageBackupProtection -StorageAccounts $storageResult.StorageAccounts `
              -FileShares $storageResult.FileShares -BlobItems $dpResult.Items
        }
        if ($pgResult) {
          Set-AzurePostgreSQLBackupProtection -Servers $pgResult -BackupItems $dpResult.Items `
              -SubscriptionId $sub.SubscriptionId
        }
      }
    }

    $backupResult = Get-AzureBackupInventory -Subscription $sub -Tenant $tenant `
        -UniqueTags $uniqueAzTags -VMList $vmList
    if ($null -eq $backupResult) {
      Continue
    }
    $azVaultList += $backupResult.Vaults
    $azVaultVMPoliciesList += $backupResult.VMPolicies
    $azVaultVMSQLPoliciesList += $backupResult.VMSQLPolicies
    $azVaultAzureSQLDatabasePoliciesList += $backupResult.AzureSQLDatabasePolicies
    $azVaultAzureFilesPoliciesList += $backupResult.AzureFilesPolicies
    $azVaultVMItems += $backupResult.VMItems
    $azVaultVMSQLItems += $backupResult.VMSQLItems
    $azVaultAzureSQLDatabaseItems += $backupResult.AzureSQLDatabaseItems
    $azVaultAzureFilesItems += $backupResult.AzureFilesItems
    $backupCostDetails += $backupResult.CostDetails
    # Flag the storage accounts and file shares protected by Azure Files backup.
    if ($storageResult) {
      Set-AzureStorageBackupProtection -StorageAccounts $storageResult.StorageAccounts `
          -FileShares $storageResult.FileShares -FilesProtection $backupResult.AzureFilesProtection
    }
  } # if ($SkipAzureBackup -ne $true)

  # Intentionally skipping this by default; one must pass in the flag to collect this information
  # Can be changed to be collected by default later
  # Note the difference between null values and 0 values for num items as documented below
  if($GetKeyVaultAmounts -eq $true){
    $kvResult = Get-AzureKeyVaultInventory -Subscription $sub -Tenant $tenant -UniqueTags $uniqueAzTags
    if ($null -eq $kvResult) {
      Continue
    }
    $keyVaultList += $kvResult
  } # if($GetKeyVaultAmounts -eq $true){
} # foreach ($sub in $subs)
Write-Progress -Id 1 -Activity "Getting information from subscription: $($sub.Name)" -Completed

Write-Host "Calculating results and saving data..." -ForegroundColor Green

if ($Anonymize) {
  $global:anonymizeProperties = @("SubscriptionId", "Subscription", "Tenant", "Name", "AzureBackupRGName",
                                  "ResourceGroupName", "DatabaseName", "ManagedInstanceName", "InstanceName",
                                  "ResourceGroup", "VirtualMachineId", "PolicyId", "ProtectionPolicyName", "Id",
                                  "SourceResourceId", "ContainerName", "FriendlyName", "ServerName", "ParentName",
                                  "ProtectedItemDataSourceId",  "StorageAccount", "Database", "Server", "ElasticPool",
                                  "ManagedInstance", "DatabaseID", "vmID", "NodeResourceGroup", "DnsPrefix", "Fqdn",
                                  "AdministratorLogin", "VaultName", "DatasourceName", "DatasourceDatabase", "DatasourceResourceId",
                                  "BackupPolicies"
                                  )

  if($AnonymizeFields){
    [string[]]$anonFieldsList = $AnonymizeFields.split(',')
    foreach($field in $anonFieldsList){
      if (-not $global:anonymizeProperties.Contains($field)) {
        $global:anonymizeProperties += $field
      }
    }
  }
  $global:anonymizeTags = $true
  if($NotAnonymizeFields){
    [string[]]$notAnonFieldsList = $NotAnonymizeFields.split(',')
    $global:anonymizeProperties = $global:anonymizeProperties | Where-Object { $_ -notin $notAnonFieldsList }
    if ($notAnonFieldsList -contains "Tags") {
      $global:anonymizeTags = $false
    }
  }

  $global:anonymizeDict = @{}
  $global:anonymizeCounter = @{}

  function Get-NextAnonymizedValue ($anonField) {
      $charSet = "0123456789"
      $base = $charSet.Length
      $newValue = ""
      if (-not $global:anonymizeCounter.ContainsKey($anonField)) {
        $global:anonymizeCounter[$anonField] = 0
      }
      $global:anonymizeCounter[$anonField]++

      $counter = $global:anonymizeCounter[$anonField]
      while ($counter -gt 0) {
          $counter--
          $newValue = $charSet[$counter % $base] + $newValue
          $counter = [math]::Floor($counter / $base)
      }

      $paddedValue = $newValue.PadLeft(5, '0')

      return "$($anonField)-$($paddedValue)"
  }

  function Invoke-Anonymization {
      param (
          [PSObject]$DataObject
      )

      foreach ($property in $DataObject.PSObject.Properties) {
          $propertyName = $property.Name
          $shouldAnonymize = $global:anonymizeProperties -contains $propertyName

          if ($shouldAnonymize) {
              $originalValue = $DataObject.$propertyName
              if ($null -ne $originalValue) {
                if(($originalValue -is [System.Collections.IEnumerable] -and -not ($originalValue -is [string])) ){
                  # This is to handle the anonymization of list objects
                  $anonymizedCollection = @()
                  foreach ($item in $originalValue) {
                      if (-not $global:anonymizeDict.ContainsKey("$item")) {
                          $global:anonymizeDict["$item"] = Get-NextAnonymizedValue($propertyName)
                      }
                      $anonymizedCollection += $global:anonymizeDict["$item"]
                  }
                  $DataObject.$propertyName = $anonymizedCollection
                } else{
                  if (-not $global:anonymizeDict.ContainsKey("$($originalValue)")) {
                      $global:anonymizeDict[$originalValue] = Get-NextAnonymizedValue($propertyName)
                  }
                  $DataObject.$propertyName = $global:anonymizeDict[$originalValue]
                }
              }
          }
          elseif ($propertyName -like "$($script:tagPrefix)*" -and $global:anonymizeTags) {
            # Must anonymize both the tag name and value

            $tagValue = $DataObject.$propertyName
            $anonymizedTagKey = ""

            $tagName = $propertyName.Substring($script:tagPrefixLength)

            if (-not $global:anonymizeDict.ContainsKey("$tagName")) {
                $global:anonymizeDict["$tagName"] = Get-NextAnonymizedValue($script:tagKeyAnonField)
            }
            $anonymizedTagKey = $script:tagPrefix + $global:anonymizeDict["$tagName"]

            $anonymizedTagValue = $null
            if ($null -ne $tagValue) {
                if (-not $global:anonymizeDict.ContainsKey("$($tagValue)")) {
                  $global:anonymizeDict[$tagValue] = Get-NextAnonymizedValue($script:tagValueAnonField)
                }
                $anonymizedTagValue = $global:anonymizeDict[$tagValue]
            }
            $DataObject.PSObject.Properties.Remove($propertyName)
            $DataObject | Add-Member -MemberType NoteProperty -Name $anonymizedTagKey -Value $anonymizedTagValue -Force
        }
          elseif ($property.Value -is [PSObject]) {
              $DataObject.$propertyName = Invoke-Anonymization -DataObject $property.Value
          }
          elseif ($property.Value -is [System.Collections.IEnumerable] -and -not ($property.Value -is [string])) {
              $anonymizedCollection = @()
              foreach ($item in $property.Value) {
                  if ($item -is [PSObject]) {
                      $anonymizedItem = Invoke-Anonymization -DataObject $item
                      $anonymizedCollection += $anonymizedItem
                  } else {
                      $anonymizedCollection += $item
                  }
              }
              $DataObject.$propertyName = $anonymizedCollection
          }
      }

      return $DataObject
  }

  function Invoke-CollectionAnonymization {
      param (
          [System.Collections.IEnumerable]$Collection
      )

      $anonymizedCollection = @()
      foreach ($item in $Collection) {
          if ($item -is [PSObject]) {
              $anonymizedItem = Invoke-Anonymization -DataObject $item
              $anonymizedCollection += $anonymizedItem
          } else {
              $anonymizedCollection += $item
          }
      }

      return $anonymizedCollection
  }
}
if ($SkipAzureVMandManagedDisks -ne $true) {
  $VMtotalGiB = ($vmList.values.SizeGiB | Measure-Object -Sum).sum
  $VMtotalTiB = ($vmList.values.SizeTiB | Measure-Object -Sum).sum 
  $VMtotalGB = ($vmList.values.SizeGB | Measure-Object -Sum).sum
  $VMtotalTB = ($vmList.values.SizeTB | Measure-Object -Sum).sum 

  Write-Host
  Write-Host "Successfully collected data from $($processedSubs) out of $($subs.count) found subscriptions" -ForegroundColor Green
  Write-Host
  Write-Host "Total # of Azure VMs: $('{0:N0}' -f $vmList.values.count)" -ForegroundColor Green
  Write-Host "Total # of Managed Disks: $('{0:N0}' -f ($vmList.values.Disks | Measure-Object -Sum).sum)" -ForegroundColor Green
  Write-Host "Total capacity of all disks: $('{0:N0}' -f $VMtotalGiB) GiB or $('{0:N0}' -f $VMtotalGB) GB or $VMtotalTiB TiB or $VMtotalTB TB" -ForegroundColor Green

  # Ensure array of PSObjects
  $vmListToCsv = @($vmList.values | ForEach-Object { [PSCustomObject]$_ })
  Write-Host "Pre-Anonymize VM Count: $($vmListToCsv.Count)" -ForegroundColor Cyan
  #Write-Host "Pre-Anonymize VM Sample: $($vmListToCsv[0] | ConvertTo-Json)" -ForegroundColor Cyan
  if ($Anonymize) {
      Write-Host "Anonymizing VMs..." -ForegroundColor Cyan
      $vmListToCsv = Invoke-CollectionAnonymization -Collection $vmListToCsv
      #Write-Host "Post-Anonymize VM Count: $($vmListToCsv.Count)" -ForegroundColor Cyan
      #Write-Host "Post-Anonymize VM Sample: $($vmListToCsv[0] | ConvertTo-Json)" -ForegroundColor Cyan
  }
  $outputFiles += New-Object -TypeName PSCustomObject -Property @{Files="$outputVmDisk - Azure VM and Managed Disk CSV file."}
  $vmListToCsv | ForEach-Object { $_ } | Export-CSV -Path $outputVmDisk -NoTypeInformation
}

if ($SkipAzureSQLandMI -ne $true) {
  $DBtotalGiB = (($sqlList | Where-Object -Property 'Database' -ne '').MaxSizeGiB | Measure-Object -Sum).sum
  $DBtotalTiB = (($sqlList | Where-Object -Property 'Database' -ne '').MaxSizeTiB | Measure-Object -Sum).sum
  $DBtotalGB = (($sqlList | Where-Object -Property 'Database' -ne '').MaxSizeGB | Measure-Object -Sum).sum
  $DBtotalTB = (($sqlList | Where-Object -Property 'Database' -ne '').MaxSizeTB | Measure-Object -Sum).sum
  $elasticTotalGiB = (($sqlList | Where-Object -Property 'ElasticPool' -ne '').MaxSizeGiB | Measure-Object -Sum).sum
  $elasticTotalTiB = (($sqlList | Where-Object -Property 'ElasticPool' -ne '').MaxSizeTiB | Measure-Object -Sum).sum
  $elasticTotalGB = (($sqlList | Where-Object -Property 'ElasticPool' -ne '').MaxSizeGB | Measure-Object -Sum).sum
  $elasticTotalTB = (($sqlList | Where-Object -Property 'ElasticPool' -ne '').MaxSizeTB | Measure-Object -Sum).sum

  $MITotalGiB = (($miList | Where-Object -Property 'ManagedInstance' -ne '').MaxSizeGiB | Measure-Object -Sum).sum
  $MITotalTiB = (($miList | Where-Object -Property 'ManagedInstance' -ne '').MaxSizeTiB | Measure-Object -Sum).sum 
  $MITotalGB = (($miList | Where-Object -Property 'ManagedInstance' -ne '').MaxSizeGB | Measure-Object -Sum).sum
  $MITotalTB = (($miList | Where-Object -Property 'ManagedInstance' -ne '').MaxSizeTB | Measure-Object -Sum).sum

  $sqlTotalGiB = $MITotalGiB + ($sqlList.MaxSizeGiB | Measure-Object -Sum).sum
  $sqlTotalTiB = $MITotalTiB + ($sqlList.MaxSizeTiB | Measure-Object -Sum).sum
  $sqlTotalGB = $MITotalGB + ($sqlList.MaxSizeGB | Measure-Object -Sum).sum
  $sqlTotalTB = $MITotalTB + ($sqlList.MaxSizeTB | Measure-Object -Sum).sum

  Write-Host
  Write-Host "Total # of SQL DBs (independent): $('{0:N0}' -f ($sqlList | Where-Object -Property 'Database' -ne '').Count)" -ForeGroundColor Green
  Write-Host "Total # of SQL Elastic Pools: $('{0:N0}' -f ($sqlList | Where-Object -Property 'ElasticPool' -ne '').Count)" -ForeGroundColor Green
  Write-Host "Total # of SQL Managed Instances: $('{0:N0}' -f ($miList | Where-Object -Property 'ManagedInstance' -ne '').Count)" -ForeGroundColor Green
  Write-Host "Total capacity of all SQL DBs (independent): $('{0:N0}' -f $DBtotalGiB) GiB or $('{0:N0}' -f $DBtotalGB) GB or $DBtotalTiB TiB or $DBtotalTB TB" -ForeGroundColor Green
  Write-Host "Total capacity of all SQL Elastic Pools: $('{0:N0}' -f $elasticTotalGiB) GiB or $('{0:N0}' -f $elasticTotalGB) GB or $elasticTotalTiB TiB or $elasticTotalTB TB" -ForeGroundColor Green
  Write-Host "Total capacity of all SQL Managed Instances: $('{0:N0}' -f $MITotalGiB) GiB or $('{0:N0}' -f $MITotalGB) GB or $MITotalTiB TiB or $MITotalTB TB" -ForeGroundColor Green
  Write-Host
  Write-Host "Total # of SQL DBs, Elastic Pools & Managed Instances: $('{0:N0}' -f ($sqlList.count + $miList.count))" -ForeGroundColor Green
  Write-Host "Total capacity of all SQL: $('{0:N0}' -f $sqlTotalGiB) GiB or $('{0:N0}' -f $sqlTotalGB) GB or $sqlTotalTiB TiB or $sqlTotalTB TB" -ForeGroundColor Green

  if ($Anonymize) {
    $sqlList = Invoke-CollectionAnonymization -Collection $sqlList
    $miList = Invoke-CollectionAnonymization -Collection $miList
    $miPolicies = Invoke-CollectionAnonymization -Collection $miPolicies
  }
  
  $outputFiles += New-Object -TypeName pscustomobject -Property @{Files="$outputSQL - Azure SQL CSV file."}
  $outputFiles += New-Object -TypeName pscustomobject -Property @{Files="$outputMI - Azure MI SQL CSV file."}
  $outputFiles += New-Object -TypeName pscustomobject -Property @{Files="$outputMiDbLtrStrJSON - Azure MI SQL DBs and their LTRs and STR JSON file."}

  $sqlList | Export-CSV -path $outputSQL
  $miList | Export-CSV -path $outputMI
  $miPolicies | ConvertTo-Json -Depth 10 > $outputMiDbLtrStrJSON
} #if ($SkipAzureSQLandMI -ne $true)

if ($SkipAzureStorageAccounts -ne $true) {
  $azSATotalGiB = ($azSAList.UsedCapacityGiB | Measure-Object -Sum).sum
  $azSATotalTiB = ($azSAList.UsedCapacityTiB | Measure-Object -Sum).sum
  $azSATotalGB = ($azSAList.UsedCapacityGB | Measure-Object -Sum).sum
  $azSATotalTB = ($azSAList.UsedCapacityTB | Measure-Object -Sum).sum
  $azSATotalBlobGiB = ($azSAList.UsedBlobCapacityGiB | Measure-Object -Sum).sum
  $azSATotalBlobTiB = ($azSAList.UsedBlobCapacityTiB | Measure-Object -Sum).sum
  $azSATotalBlobGB = ($azSAList.UsedBlobCapacityGB | Measure-Object -Sum).sum
  $azSATotalBlobTB = ($azSAList.UsedBlobCapacityTB | Measure-Object -Sum).sum
  $azSATotalBlobObjects = ($azSAList.BlobCount | Measure-Object -Sum).sum
  $azSATotalBlobContainers = ($azSAList.BlobContainerCount | Measure-Object -Sum).sum
  $azSATotalFileGiB = ($azSAList.UsedFileShareCapacityGiB | Measure-Object -Sum).sum
  $azSATotalFileTiB = ($azSAList.UsedFileShareCapacityTiB | Measure-Object -Sum).sum
  $azSATotalFileGB = ($azSAList.UsedFileShareCapacityGB | Measure-Object -Sum).sum
  $azSATotalFileTB = ($azSAList.UsedFileShareCapacityTB | Measure-Object -Sum).sum
  $azSATotalFileObjects = ($azSAList.FileCountInFileShares | Measure-Object -Sum).sum
  $azSATotalFileShares = ($azSAList.FileShareCount | Measure-Object -Sum).sum
  Write-Host
  Write-Host "Totals based on querying storage account metrics:"
  Write-Host "Total # of Azure Storage Accounts: $('{0:N0}' -f $azSAList.count)" -ForeGroundColor Green
  Write-Host "Total capacity of all Azure Storage Accounts: $('{0:N0}' -f $azSATotalGiB) GiB or $('{0:N0}' -f $azSATotalGB) GB or $azSATotalTiB TiB or $azSATotalTB TB" -ForeGroundColor Green
  Write-Host "Total capacity of all Azure Blob storage in Azure Storage Accounts: $('{0:N0}' -f $azSATotalBlobGiB) GiB or $('{0:N0}' -f $azSATotalBlobGB) GB or $azSATotalBlobTiB TiB or $azSATotalBlobTB TB" -ForeGroundColor Green
  Write-Host "Total number blobs is $('{0:N0}' -f $azSATotalBlobObjects) in $('{0:N0}' -f $azSATotalBlobContainers) containers." -ForeGroundColor Green
  Write-Host "Total capacity of all Azure File storage in Azure Storage Accounts: $('{0:N0}' -f $azSATotalFileGiB) GiB or $('{0:N0}' -f $azSATotalFileGB) GB or $azSATotalFileTiB or $azSATotalFileTB TB" -ForeGroundColor Green
  Write-Host "Total number files is $('{0:N0}' -f $azSATotalFileObjects) in $('{0:N0}' -f $azSATotalFileShares) Azure File Shares." -ForeGroundColor Green


  if ($Anonymize) {
    $azSAList = Invoke-CollectionAnonymization -Collection $azSAList
  }

  $outputFiles += New-Object -TypeName PSCustomObject -Property @{Files="$outputAzSA - Azure Storage Account CSV file."}
  $azSAList | Export-CSV -path $outputAzSA

  if ($GetContainerDetails -eq $true) {
    $azConTotalGiB = ($azConList.UsedCapacityAllTiersGiB | Measure-Object -Sum).sum
    $azConTotalTiB = ($azConList.UsedCapacityAllTiersTiB | Measure-Object -Sum).sum
    $azConTotalGB = ($azConList.UsedCapacityAllTiersGB | Measure-Object -Sum).sum
    $azConTotalTB = ($azConList.UsedCapacityAllTiersTB | Measure-Object -Sum).sum
    $azConTotalGiB = ($azConList.UsedCapacityGiB | Measure-Object -Sum).sum
    $azConTotalTiB = ($azConList.UsedCapacityTiB | Measure-Object -Sum).sum
    $azConTotalGB = ($azConList.UsedCapacityGB | Measure-Object -Sum).sum
    $azConTotalTB = ($azConList.UsedCapacityTB | Measure-Object -Sum).sum
    Write-Host
    Write-Host "Totals based on traversing each blob store container and calculating statistics:" -ForeGroundColor Green
    Write-Host "NOTE: The totals may be different than those gathered from Storage Account metrics if" -ForeGroundColor Green
    Write-Host "some containers could not be accessed. There are also differences in the way these two metrics" -ForeGroundColor Green
    Write-Host "are calculated by Azure." -ForeGroundColor Green
    Write-Host "Total # of Azure Containers: $('{0:N0}' -f $azConList.count)" -ForeGroundColor Green
    Write-Host "Total capacity of all Azure Containers: $('{0:N0}' -f $azConTotalGiB) GiB or $('{0:N0}' -f $azConTotalGB) GB or $azConTotalTiB TiB or $azConTotalTB TB" -ForeGroundColor Green

    if ($Anonymize) {
      $azConList = Invoke-CollectionAnonymization -Collection $azConList
    }
    
    $outputFiles += New-Object -TypeName PSCustomObject -Property @{Files="$outputAzCon - Azure Container CSV file."}
    $azConList | Export-CSV -path $outputAzCon
  }

  if ($SkipAzureFiles -ne $true) {
    $azFSTotalGiB = ($azFSList.UsedCapacityGiB | Measure-Object -Sum).sum
    $azFSTotalTiB = ($azFSList.UsedCapacityTiB | Measure-Object -Sum).sum
    $azFSTotalGB = ($azFSList.UsedCapacityGB | Measure-Object -Sum).sum
    $azFSTotalTB = ($azFSList.UsedCapacityTB | Measure-Object -Sum).sum
    Write-Host
    Write-Host "Totals based on traversing each Azure File Share and calculating statistics:"
    Write-Host "Note: The totals may be different than those gathered from Storage Account metrics if"
    Write-Host "the Azure File Share could not be accessed. There are also differences in the way these two metrics"
    Write-Host "are calculated by Azure."
    Write-Host "Total # of Azure File Shares: $('{0:N0}' -f $azFSList.count)" -ForeGroundColor Green
    Write-Host "Total capacity of all Azure File Shares: $('{0:N0}' -f $azFSTotalGiB) GiB or $('{0:N0}' -f $azFSTotalGB) GB or $azFSTotalTiB TiB or $azFSTotalTB TB" -ForeGroundColor Green

    if ($Anonymize) {
      $azFSList = Invoke-CollectionAnonymization -Collection $azFSList
    }
    
    $outputFiles += New-Object -TypeName PSCustomObject -Property @{Files="$outputAzFS - Azure File Share CSV file."}
    $azFSList | Export-CSV -path $outputAzFS
  }
} #if ($SkipAzureStorageAccounts -ne $true)

if ($SkipAzureBackup -ne $true) {
  if ($Anonymize) {
    $azVaultList = Invoke-CollectionAnonymization -Collection $azVaultList
    $azVaultVMPoliciesList = Invoke-CollectionAnonymization -Collection $azVaultVMPoliciesList
    $azVaultVMSQLPoliciesList = Invoke-CollectionAnonymization -Collection $azVaultVMSQLPoliciesList
    $azVaultAzureSQLDatabasePoliciesList = Invoke-CollectionAnonymization -Collection $azVaultAzureSQLDatabasePoliciesList
    $azVaultAzureFilesPoliciesList = Invoke-CollectionAnonymization -Collection $azVaultAzureFilesPoliciesList
    $azVaultVMItems = Invoke-CollectionAnonymization -Collection $azVaultVMItems
    $azVaultVMSQLItems = Invoke-CollectionAnonymization -Collection $azVaultVMSQLItems
    $azVaultAzureSQLDatabaseItems = Invoke-CollectionAnonymization -Collection $azVaultAzureSQLDatabaseItems
    $azVaultAzureFilesItems = Invoke-CollectionAnonymization -Collection $azVaultAzureFilesItems
    $backupCostDetails = Invoke-CollectionAnonymization -Collection $backupCostDetails
  }
  
  $outputFiles += New-Object -TypeName PSCustomObject -Property @{Files="$outputAzVaults - Azure Backup Vault CSV file."}
  # $outputFiles += New-Object -TypeName PSCustomObject -Property @{Files="$outputAzVaultVMPolicies - Azure Backup Vault VM policies CSV file."}
  $outputFiles += New-Object -TypeName PSCustomObject -Property @{Files="$outputAzVaultVMPoliciesJSON - Azure Backup Vault VM policies JSON file."}
  # $outputFiles += New-Object -TypeName PSCustomObject -Property @{Files="$outputAzVaultVMSQLPolicies - Azure Backup Vault VM SQL policies CSV file."}
  $outputFiles += New-Object -TypeName PSCustomObject -Property @{Files="$outputAzVaultVMSQLPoliciesJSON - Azure Backup Vault VM SQL policies JSON file."}
  # $outputFiles += New-Object -TypeName PSCustomObject -Property @{Files="$outputAzVaultAzureSQLDatabasePolicies - Azure Backup Vault Azure SQL Database policies CSV file."}
  $outputFiles += New-Object -TypeName PSCustomObject -Property @{Files="$outputAzVaultAzureSQLDatabasePoliciesJSON - Azure Backup Vault Azure SQL Database policies JSON file."}
  # $outputFiles += New-Object -TypeName PSCustomObject -Property @{Files="$outputAzVaultAzureFilesPolicies - Azure Backup Vault Azure Files CSV file."}
  $outputFiles += New-Object -TypeName PSCustomObject -Property @{Files="$outputAzVaultAzureFilesPoliciesJSON - Azure Backup Vault Azure Files JSON file."}
  $outputFiles += New-Object -TypeName PSCustomObject -Property @{Files="$outputAzVaultVMItems - Azure Backup Vault VM items CSV file."}
  $outputFiles += New-Object -TypeName PSCustomObject -Property @{Files="$outputAzVaultVMItems - Azure Backup Vault VM SQL items CSV file."}
  $outputFiles += New-Object -TypeName PSCustomObject -Property @{Files="$outputAzVaultAzureSQLDatabaseItems - Azure Backup Vault Azure SQL Database items CSV file."}
  $outputFiles += New-Object -TypeName PSCustomObject -Property @{Files="$outputAzVaultAzureFilesItems - Azure Backup Vault Azure Files items CSV file."}
  $outputFiles += New-Object -TypeName PSCustomObject -Property @{Files="$outputAzVaultVMSQLItem - Azure Vault VMSQL items CSV file."}
  $outputFiles += New-Object -TypeName PSCustomObject -Property @{Files="$outputAzVaultBackupCostsItems - Azure Backup Costs CSV file."}

  Write-Host "Total # of Azure Backup Vaults: $('{0:N0}' -f $azVaultList.count)" -ForeGroundColor Green
  Write-Host "Total # of Azure Backup Vault policies for Virtual Machines: $('{0:N0}' -f $azVaultVMPoliciesList.Count)" -ForeGroundColor Green
  Write-Host "Total # of Azure Backup Vault policies for Virtual Machines with SQL databases: $('{0:N0}' -f $azVaultVMSQLPoliciesList.Count)" -ForeGroundColor Green
  Write-Host "Total # of Azure Backup Vault policies for Azure SQL databases: $('{0:N0}' -f $azVaultAzureSQLDatabasePoliciesList.Count)" -ForeGroundColor Green
  Write-Host "Total # of Azure Backup Vault policies for Azure Files: $('{0:N0}' -f $azVaultAzureFilesPoliciesList.Count)" -ForeGroundColor Green
  Write-Host "Total # of Azure VMs protected by Azure Backup : $('{0:N0}' -f $azVaultVMItems.Count)" -ForeGroundColor Green
  Write-Host "Total # of Azure VMs with MS SQL protected by Azure Backup : $('{0:N0}' -f $azVaultVMSQLItems.Count)" -ForeGroundColor Green
  Write-Host "Total # of Azure SQL databases protected by Azure Backup : $('{0:N0}' -f $azVaultAzureSQLDatabaseItems.Count)" -ForeGroundColor Green
  Write-Host "Total # of Azure Files shares protected by Azure Backup : $('{0:N0}' -f $azVaultAzureFilesItems.Count)" -ForeGroundColor Green

  $azVaultList | Export-Csv -Path $outputAzVaults
  #$azVaultVMPoliciesList | Export-Csv -Path $outputAzVaultVMPolicies
  $azVaultVMPoliciesList  | ConvertTo-Json -Depth 10 > $outputAzVaultVMPoliciesJSON
  #$azVaultVMSQLPoliciesList | Export-Csv -Path $outputAzVaultVMSQLPolicies
  $azVaultVMSQLPoliciesList | ConvertTo-Json -Depth 10 > $outputAzVaultVMSQLPoliciesJSON
  #$azVaultAzureSQLDatabasePoliciesList | Export-Csv -Path $outputAzVaultAzureSQLDatabasePolicies
  $azVaultAzureSQLDatabasePoliciesList | ConvertTo-Json -Depth 10 > $outputAzVaultAzureSQLDatabasePoliciesJSON
  #$azVaultAzureFilesPoliciesList | Export-Csv -Path $outputAzVaultAzureFilesPolicies
  $azVaultAzureFilesPoliciesList | ConvertTo-Json -Depth 10 > $outputAzVaultAzureFilesPoliciesJSON
  $azVaultVMItems | Export-Csv -Path $outputAzVaultVMItems
  $azVaultVMSQLItems | Export-Csv -Path $outputAzVaultVMSQLItem
  $azVaultAzureSQLDatabaseItems | Export-Csv -Path $outputAzVaultAzureSQLDatabaseItems
  $azVaultAzureFilesItems | Export-Csv -Path $outputAzVaultAzureFilesItems
  $backupCostDetails | Export-Csv -Path $outputAzVaultBackupCostsItems

  # Azure Backup for Blobs and PostgreSQL (Backup Vaults)
  if ($dataProtectionAvailable) {
    $azDpBlobCount = @($azDpItemList | Where-Object { $_.Workload -eq 'AzureBlob' }).Count
    $azDpPgCount = @($azDpItemList | Where-Object { $_.Workload -eq 'AzurePostgreSQL' }).Count

    Write-Host "Total # of Azure Backup Vaults (Backup Vault type): $('{0:N0}' -f $azDpVaultList.Count)" -ForeGroundColor Green
    Write-Host "Total # of Azure Storage Accounts with Blob protected by Azure Backup : $('{0:N0}' -f $azDpBlobCount)" -ForeGroundColor Green
    Write-Host "Total # of Azure PostgreSQL servers protected by Azure Backup : $('{0:N0}' -f $azDpPgCount)" -ForeGroundColor Green

    if ($Anonymize) {
      $azDpVaultList = Invoke-CollectionAnonymization -Collection $azDpVaultList
      $azDpPolicyList = Invoke-CollectionAnonymization -Collection $azDpPolicyList
      $azDpItemList = Invoke-CollectionAnonymization -Collection $azDpItemList
    }

    if ($azDpVaultList.Count -gt 0) {
      $outputFiles += New-Object -TypeName PSCustomObject -Property @{Files="$outputAzDpVaults - Azure Backup Vault (Backup Vault type) CSV file."}
      $azDpVaultList | Export-Csv -Path $outputAzDpVaults -NoTypeInformation
    }
    if ($azDpPolicyList.Count -gt 0) {
      $outputFiles += New-Object -TypeName PSCustomObject -Property @{Files="$outputAzDpPoliciesJSON - Azure Backup Vault Blob and PostgreSQL policies JSON file."}
      # -InputObject with @() keeps a single policy as a one-item array instead of a bare object
      ConvertTo-Json -InputObject @($azDpPolicyList) -Depth 10 > $outputAzDpPoliciesJSON
    }
    if ($azDpItemList.Count -gt 0) {
      $outputFiles += New-Object -TypeName PSCustomObject -Property @{Files="$outputAzDpItems - Azure Backup Vault Blob and PostgreSQL protected items CSV file."}
      $azDpItemList | Export-Csv -Path $outputAzDpItems -NoTypeInformation
    }
  }

} # if ($SkipAzureBackup -ne $true)

if ($SkipAzureCosmosDB -ne $true) {
  Write-Host "Total # of Azure Cosmos DB Accounts: $('{0:N0}' -f $cosmosDBs.values.count)" -ForeGroundColor Green

  $cosmosDBsToCsv = $cosmosDBs

  if ($Anonymize) {
    $cosmosDBsToCsv = Invoke-CollectionAnonymization -Collection $cosmosDBs
  }

  $outputFiles += New-Object -TypeName pscustomobject -Property @{Files="$outputAzCosmosDB - Azure Cosmos DB CSV file."}
  $cosmosDBsToCsv | Export-CSV -path $outputAzCosmosDB -NoTypeInformation

} #if ($SkipAzureCosmosDB -ne $true)

if ($SkipAzurePostgreSQL -ne $true) {
  $pgFlexTotalGiB = ($pgFlexList.MaxSizeGiB | Measure-Object -Sum).Sum
  $pgFlexTotalTiB = ($pgFlexList.MaxSizeTiB | Measure-Object -Sum).Sum
  $pgFlexTotalGB  = ($pgFlexList.MaxSizeGB  | Measure-Object -Sum).Sum
  $pgFlexTotalTB  = ($pgFlexList.MaxSizeTB  | Measure-Object -Sum).Sum

  Write-Host
  Write-Host "Total # of Azure PostgreSQL Flexible Servers: $('{0:N0}' -f $pgFlexList.count)" -ForeGroundColor Green
  Write-Host "Total capacity of all PostgreSQL Flexible Servers: $('{0:N0}' -f $pgFlexTotalGiB) GiB or $('{0:N0}' -f $pgFlexTotalGB) GB or $('{0:N4}' -f $pgFlexTotalTiB) TiB or $('{0:N4}' -f $pgFlexTotalTB) TB" -ForeGroundColor Green

  if ($Anonymize) {
    $pgFlexList = Invoke-CollectionAnonymization -Collection $pgFlexList
  }

  if ($pgFlexList.Count -gt 0) {
    $outputFiles += New-Object -TypeName pscustomobject -Property @{Files="$outputAzPostgreSQLFlexible - Azure PostgreSQL Flexible Server CSV file."}
    $pgFlexList | Export-CSV -path $outputAzPostgreSQLFlexible -NoTypeInformation
  }
} # if ($SkipAzurePostgreSQL -ne $true)

if ($SkipAKS -ne $true) {
  $aksTotalNodes = ($aksList.TotalNodes | Measure-Object -Sum).Sum

  Write-Host "Total # of Azure Kubernetes Service (AKS) clusters: $('{0:N0}' -f $aksList.count)" -ForeGroundColor Green
  Write-Host "Total # of nodes across all AKS clusters: $('{0:N0}' -f $aksTotalNodes)" -ForeGroundColor Green

  $aksListToCsv = $aksList

  if ($Anonymize) {
    $aksListToCsv = Invoke-CollectionAnonymization -Collection $aksList
  }

  $outputFiles += New-Object -TypeName pscustomobject -Property @{Files="$outputAKS - Azure Kubernetes Service (AKS) CSV file."}
  $aksListToCsv | Export-CSV -path $outputAKS -NoTypeInformation

} #if ($SkipAKS -ne $true)

if($GetKeyVaultAmounts -eq $true){
  Write-Host "Total # of Azure Key Vaults: $('{0:N0}' -f $keyVaultList.values.count)" -ForeGroundColor Green

  $keyVaultListToCsv = $keyVaultList

  if ($Anonymize) {
    $keyVaultListToCsv = Invoke-CollectionAnonymization -Collection $keyVaultList
  }

  $outputFiles += New-Object -TypeName pscustomobject -Property @{Files="$outputAzKeyVault - Azure Key Vault CSV file."}
  $keyVaultListToCsv | Export-CSV -path $outputAzKeyVault -NoTypeInformation
}


Write-Host
Write-Host "Output files are:" -ForeGroundColor Green
$outputFiles.Files
if ($SkipAzureBackup -ne $true) {
  Write-Host
  Write-Host "This backup cost gives the cost for 95% of the cost of the vault, capacity," -ForegroundColor Green
  Write-Host "instance cost, etc, but does not include cost snapshots and the storage of" -ForegroundColor Green
  Write-Host "those snapshots, restore point collections" -ForegroundColor Green
}

Write-Host
Write-Host "Results will be compressed into $archiveFile and original files will be removed." -ForegroundColor Green

if($Anonymize){
  # Exporting as rows as new value - old value
  $transformedDict = $global:anonymizeDict.GetEnumerator() | ForEach-Object {
    [PSCustomObject]@{
      AnonymizedValue = $_.Value
      ActualValue   = $_.Key
    } 
  } | Sort-Object -Property AnonymizedValue

  $anonKeyValuesFileName = "azure_anonymized_keys_to_actual_values-$date_string.csv"

  $transformedDict | Export-CSV -Path $anonKeyValuesFileName
  Write-Host
  Write-Host "Provided anonymized keys to actual values in the CSV: $anonKeyValuesFileName" -ForeGroundColor Cyan
  Write-Host "Provided log file here: $log_for_anon_customers" -ForegroundColor Cyan
  Write-Host "These files are not part of the zip file generated" -ForegroundColor Cyan
  Write-Host
}

# Create a summary table from all collected data
Write-Host "Creating summary pivot table..." -ForegroundColor Green

# Define the output file for the summary - use the same path format as other files
$outputSummary = "./azure_sizing_summary_$($fileDate).csv"

# Create summary objects for each resource type
$summaryData = @()

<# Debug output to check variable names and data
Write-Host "Checking data availability for summary:" -ForegroundColor Green
Write-Host "VM List available: $(if ($vmList) { 'Yes' } else { 'No' }), Count: $(if ($vmList.values) { $vmList.values.Count } else { 0 })" -ForegroundColor Yellow
Write-Host "Storage Account List available: $(if ($azSAList) { 'Yes' } else { 'No' }), Count: $(if ($azSAList) { $azSAList.Count } else { 0 })" -ForegroundColor Yellow
Write-Host "File Share List available: $(if ($azFSList) { 'Yes' } else { 'No' }), Count: $(if ($azFSList) { $azFSList.Count } else { 0 })" -ForegroundColor Yellow
Write-Host "SQL List available: $(if ($sqlList) { 'Yes' } else { 'No' }), Count: $(if ($sqlList) { $sqlList.Count } else { 0 })" -ForegroundColor Yellow
Write-Host "MI List available: $(if ($miList) { 'Yes' } else { 'No' }), Count: $(if ($miList) { $miList.Count } else { 0 })" -ForegroundColor Yellow
Write-Host "AKS List available: $(if ($aksList) { 'Yes' } else { 'No' }), Count: $(if ($aksList) { $aksList.Count } else { 0 })" -ForegroundColor Yellow
#>

# VM and Managed Disks Summary
if ($vmList -and $vmList.values -and $vmList.values.Count -gt 0) {
    $vmArray = @($vmList.GetEnumerator() | ForEach-Object { $_.Value })
    
    # Process each HasMSSQL value (Yes and No) separately
    @("Yes", "No") | ForEach-Object {
        $hasMSSQL = $_
        $groupVMs = $vmArray | Where-Object { $_.HasMSSQL -eq $hasMSSQL }
        
        if ($groupVMs) {
            # Section header
            $summaryData += [PSCustomObject]@{
                ResourceType = "[ Azure VMs and Managed Disks ]"
                Region = ""
                TotalSizeTiB = $null
                TotalSizeTB = $null
                Count = $null
            }

            # HasMSSQL status line
            $summaryData += [PSCustomObject]@{
                ResourceType = "HasMSSQL = $hasMSSQL"
                Region = ""
                TotalSizeTiB = $null
                TotalSizeTB = $null
                Count = $null
            }

            # Calculate and add all regions total
            $allRegionsSummary = [PSCustomObject]@{
                ResourceType = ""
                Region = "All Regions"
                TotalSizeTiB = ($groupVMs.SizeTiB | Measure-Object -Sum).Sum
                TotalSizeTB = ($groupVMs.SizeTB | Measure-Object -Sum).Sum
                Count = $groupVMs.Count
            }
            $summaryData += $allRegionsSummary

            # Add per-region breakdown
            $groupVMs | Group-Object -Property Region | Sort-Object Name | ForEach-Object {
                $regionSummary = [PSCustomObject]@{
                    ResourceType = ""
                    Region = $_.Name
                    TotalSizeTiB = ($_.Group.SizeTiB | Measure-Object -Sum).Sum
                    TotalSizeTB = ($_.Group.SizeTB | Measure-Object -Sum).Sum
                    Count = $_.Count
                }
                $summaryData += $regionSummary
            }
        }
    }
}

# Storage Accounts Summary
if ($azSAList -and $azSAList.Count -gt 0) {
    # Section header
    $summaryData += [PSCustomObject]@{
        ResourceType = "[ Azure Storage Accounts ]"
        Region = ""
        TotalSizeTiB = $null
        TotalSizeTB = $null
        Count = $null
    }

    # Overall summary
    $totalBlobCount = ($azSAList | Measure-Object -Property BlobCount -Sum).Sum
    $storageSummary = [PSCustomObject]@{
        ResourceType = ""
        Region = "All Regions (Total Blob Count: $totalBlobCount)"
        TotalSizeTiB = ($azSAList | Measure-Object -Property UsedBlobCapacityTiB -Sum).Sum
        TotalSizeTB = ($azSAList | Measure-Object -Property UsedBlobCapacityTB -Sum).Sum
        Count = $azSAList.Count
    }
    $summaryData += $storageSummary

    # Per-region summary
    $azSAList | Group-Object Region | Sort-Object Name | ForEach-Object {
        $regionBlobCount = ($_.Group | Measure-Object -Property BlobCount -Sum).Sum
        $storageRegionSummary = [PSCustomObject]@{
            ResourceType = ""
            Region = "$($_.Name) (Blob Count: $regionBlobCount)"
            TotalSizeTiB = ($_.Group | Measure-Object -Property UsedBlobCapacityTiB -Sum).Sum
            TotalSizeTB = ($_.Group | Measure-Object -Property UsedBlobCapacityTB -Sum).Sum
            Count = $_.Count
        }
        $summaryData += $storageRegionSummary
    }
}

# File Shares Summary
if ($azFSList -and $azFSList.Count -gt 0) {
    # Section header
    $summaryData += [PSCustomObject]@{
        ResourceType = "[ Azure File Shares ]"
        Region = ""
        TotalSizeTiB = $null
        TotalSizeTB = $null
        Count = $null
    }

    # Overall summary
    $fileShareSummary = [PSCustomObject]@{
        ResourceType = ""
        Region = "All Regions"
        TotalSizeTiB = ($azFSList | Measure-Object -Property UsedCapacityTiB -Sum).Sum
        TotalSizeTB = ($azFSList | Measure-Object -Property UsedCapacityTB -Sum).Sum
        Count = $azFSList.Count
    }
    $summaryData += $fileShareSummary

    # Per-region summary
    $azFSList | Group-Object Region | ForEach-Object {
        $fileShareRegionSummary = [PSCustomObject]@{
            ResourceType = ""
            Region = $_.Name
            TotalSizeTiB = ($_.Group | Measure-Object -Property UsedCapacityTiB -Sum).Sum
            TotalSizeTB = ($_.Group | Measure-Object -Property UsedCapacityTB -Sum).Sum
            Count = $_.Count
        }
        $summaryData += $fileShareRegionSummary
    }
}

# SQL Databases Summary
if ($sqlList -and $sqlList.Count -gt 0) {
    # Filter out DataWarehouse instances
    $filteredSqlList = $sqlList | Where-Object { $_.InstanceType -ne "DataWarehouse" }
    
    # Only proceed if we have non-DataWarehouse instances
    if ($filteredSqlList.Count -gt 0) {
        # Section header
        $summaryData += [PSCustomObject]@{
            ResourceType = "[ Azure SQL Databases ]"
            Region = ""
            TotalSizeTiB = $null
            TotalSizeTB = $null
            Count = $null
        }

        # Overall summary
        $sqlSummary = [PSCustomObject]@{
            ResourceType = ""
            Region = "All Regions"
            TotalSizeTiB = ($filteredSqlList | Measure-Object -Property MaxSizeTiB -Sum).Sum
            TotalSizeTB = ($filteredSqlList | Measure-Object -Property MaxSizeTB -Sum).Sum
            Count = $filteredSqlList.Count
        }
        $summaryData += $sqlSummary

        # Per-region summary
        $filteredSqlList | Group-Object Region | ForEach-Object {
            $sqlRegionSummary = [PSCustomObject]@{
                ResourceType = ""
                Region = $_.Name
                TotalSizeTiB = ($_.Group | Measure-Object -Property MaxSizeTiB -Sum).Sum
                TotalSizeTB = ($_.Group | Measure-Object -Property MaxSizeTB -Sum).Sum
                Count = $_.Count
            }
            $summaryData += $sqlRegionSummary
        }
    }
}

# SQL Managed Instances Summary
if ($miList -and $miList.Count -gt 0) {
    # Section header
    $summaryData += [PSCustomObject]@{
        ResourceType = "[ Azure SQL Managed Instances ]"
        Region = ""
        TotalSizeTiB = $null
        TotalSizeTB = $null
        Count = $null
    }

    # Overall summary
    $miSqlSummary = [PSCustomObject]@{
        ResourceType = ""
        Region = "All Regions"
        TotalSizeTiB = ($miList | Measure-Object -Property MaxSizeTiB -Sum).Sum
        TotalSizeTB = ($miList | Measure-Object -Property MaxSizeTB -Sum).Sum
        Count = $miList.Count
    }
    $summaryData += $miSqlSummary

    # Per-region summary
    $miList | Group-Object Region | ForEach-Object {
        $miSqlRegionSummary = [PSCustomObject]@{
            ResourceType = ""
            Region = $_.Name
            TotalSizeTiB = ($_.Group | Measure-Object -Property MaxSizeTiB -Sum).Sum
            TotalSizeTB = ($_.Group | Measure-Object -Property MaxSizeTB -Sum).Sum
            Count = $_.Count
        }
        $summaryData += $miSqlRegionSummary
    }
}

# AKS Clusters Summary
if ($aksList -and $aksList.Count -gt 0) {
    # Section header
    $summaryData += [PSCustomObject]@{
        ResourceType = "[ Azure Kubernetes Service (AKS) Clusters ]"
        Region = ""
        TotalSizeTiB = $null
        TotalSizeTB = $null
        Count = $null
    }

    # Calculate total nodes across all clusters
    $totalNodes = ($aksList | Measure-Object -Property TotalNodes -Sum).Sum

    # Overall summary
    $aksSummary = [PSCustomObject]@{
        ResourceType = ""
        Region = "All Regions (Total Nodes: $totalNodes)"
        TotalSizeTiB = $null  # AKS doesn't have storage size metrics like other services
        TotalSizeTB = $null   # AKS doesn't have storage size metrics like other services
        Count = $aksList.Count
    }
    $summaryData += $aksSummary

    # Per-region summary
    $aksList | Group-Object Location | Sort-Object Name | ForEach-Object {
        $regionNodes = ($_.Group | Measure-Object -Property TotalNodes -Sum).Sum
        $aksRegionSummary = [PSCustomObject]@{
            ResourceType = ""
            Region = "$($_.Name) (Nodes: $regionNodes)"
            TotalSizeTiB = $null
            TotalSizeTB = $null
            Count = $_.Count
        }
        $summaryData += $aksRegionSummary
    }
}

# PostgreSQL Flexible Server Summary
if ($SkipAzurePostgreSQL -ne $true -and $pgFlexList -and $pgFlexList.Count -gt 0) {
    $summaryData += [PSCustomObject]@{
        ResourceType = "[ Azure PostgreSQL Flexible Servers ]"
        Region       = ""
        TotalSizeTiB = $null
        TotalSizeTB  = $null
        Count        = $null
    }
    $summaryData += [PSCustomObject]@{
        ResourceType = ""
        Region       = "All Regions"
        TotalSizeTiB = ($pgFlexList | Measure-Object -Property MaxSizeTiB -Sum).Sum
        TotalSizeTB  = ($pgFlexList | Measure-Object -Property MaxSizeTB  -Sum).Sum
        Count        = $pgFlexList.Count
    }
    $pgFlexList | Group-Object Region | Sort-Object Name | ForEach-Object {
        $summaryData += [PSCustomObject]@{
            ResourceType = ""
            Region       = $_.Name
            TotalSizeTiB = ($_.Group | Measure-Object -Property MaxSizeTiB -Sum).Sum
            TotalSizeTB  = ($_.Group | Measure-Object -Property MaxSizeTB  -Sum).Sum
            Count        = $_.Count
        }
    }
}

# Export the summary data to CSV
Write-Host "Exporting summary data to $outputSummary..." -ForegroundColor Green
Write-Host "Summary data contains $($summaryData.Count) items" -ForegroundColor Green

# Debug output to see what's in the summary data
foreach ($item in $summaryData) {
    Write-Host "Resource Type: $($item.ResourceType), Count: $($item.Count), Size TiB: $($item.TotalSizeTiB), Size TB: $($item.TotalSizeTB)" -ForegroundColor Yellow
}

$summaryData | Export-Csv -Path $outputSummary -NoTypeInformation

# Add the summary file to the list of output files
$outputFiles += New-Object -TypeName PSCustomObject -Property @{Files="$outputSummary - Azure Sizing Summary CSV file."}

} catch {
  Write-Error "An error occurred and the script has exited prematurely:"
  Write-Error "Error: $_"
  Write-Error $_.ScriptStackTrace
} finally{
  Stop-Transcript
}

$outputFiles += New-Object -TypeName PSCustomObject -Property @{Files="$output_log - Log file"}

# Extract only the unique file names from the array of objects for compression
$filePaths = $outputFiles | ForEach-Object { $_.Files.Split(' - ')[0] } | Sort-Object -Unique
Compress-SizingArchive -OutputFiles $filePaths -ArchiveFile $archiveFile

Write-Host
Write-Host "Results have been compressed into $archiveFile and original files have been removed." -ForegroundColor Green

# Reset Culture settings back to original value
[System.Threading.Thread]::CurrentThread.CurrentCulture = $CurrentCulture
[System.Threading.Thread]::CurrentThread.CurrentUICulture = $CurrentCulture

Write-Host
Write-Host
if ($pgModuleSkipNotice) {
  Write-Host $pgModuleSkipNotice -ForegroundColor Yellow
  Write-Host "Install the module and re-run to include PostgreSQL in the results." -ForegroundColor Yellow
}
Write-Host "Please send $archiveFile to your Rubrik representative" -ForegroundColor Cyan
Write-Host

# Reset subscription context back to original.
try {
  Set-AzContext -SubscriptionName $context.subscription.Name -TenantId $context.Tenant.Id -ErrorAction Stop | Out-Null
} catch {
  Write-Error "Unable to reset AzContext back to original context."
  Write-Error "Error: $_"
}

if ($azConfig.Value -eq $true) {
  try {
    Update-AzConfig -DisplayBreakingChangeWarning $true  -ErrorAction Stop | Out-Null
  } catch {
    Write-Error "Unable to rest display of breaking changes."
    Write-Error "Error: $_"
  }
}

Show-DecommissionNotice
