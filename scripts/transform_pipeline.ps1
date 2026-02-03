<#
.SYNOPSIS
    Transform Pipeline - Converts CyberArk exports to Secret Server format
.DESCRIPTION
    Reads CyberArk discovery exports and transforms data structures for 
    Secret Server import: Safes→Folders, Platforms→Templates, Permissions→Roles
.PARAMETER InputPath
    Path to discovery export directory
.PARAMETER OutputPath
    Directory for transformed files (default: ./transformed)
.PARAMETER TemplateMapping
    Path to custom platform-to-template mapping JSON (optional)
.EXAMPLE
    ./transform_pipeline.ps1 -InputPath "./exports/20260203_120000" -OutputPath "./transformed"
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [string]$InputPath,
    
    [Parameter(Mandatory=$false)]
    [string]$OutputPath = "./transformed",
    
    [Parameter(Mandatory=$false)]
    [string]$TemplateMapping
)

$ErrorActionPreference = "Stop"
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$transformDir = Join-Path $OutputPath $timestamp

New-Item -Path $transformDir -ItemType Directory -Force | Out-Null
Write-Host "Transform directory: $transformDir" -ForegroundColor Cyan

$logFile = Join-Path $transformDir "transform_log.txt"
function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $entry = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') [$Level] $Message"
    Add-Content -Path $logFile -Value $entry
    switch ($Level) {
        "ERROR" { Write-Host $Message -ForegroundColor Red }
        "WARN"  { Write-Host $Message -ForegroundColor Yellow }
        "SUCCESS" { Write-Host $Message -ForegroundColor Green }
        default { Write-Host $Message }
    }
}

# ============================================
# LOAD SOURCE DATA
# ============================================

Write-Log "Loading source data from $InputPath..."

$safes = Import-Csv (Join-Path $InputPath "Safes.csv")
$accounts = Import-Csv (Join-Path $InputPath "Accounts.csv")
$permissions = Import-Csv (Join-Path $InputPath "SafeMembers.csv")
$platforms = Import-Csv (Join-Path $InputPath "Platforms.csv")

Write-Log "Loaded: $($safes.Count) Safes, $($accounts.Count) Accounts, $($permissions.Count) Permissions, $($platforms.Count) Platforms" "SUCCESS"

# Check for NHI analysis
$nhiPath = Join-Path $InputPath "NHI_Analysis.csv"
$nhiData = $null
if (Test-Path $nhiPath) {
    $nhiData = Import-Csv $nhiPath
    Write-Log "Loaded NHI Analysis: $($nhiData.Count) entries" "SUCCESS"
}

# ============================================
# PLATFORM TO TEMPLATE MAPPING
# ============================================

Write-Log "Creating Platform to Template mapping..."

# Default mapping - customize based on customer's Secret Server templates
$defaultTemplateMap = @{
    # Windows
    'WinServerLocal'        = @{ TemplateId = 6001; TemplateName = 'Windows Account' }
    'WinDomain'             = @{ TemplateId = 6003; TemplateName = 'Active Directory Account' }
    'WindowsDesktopLocal'   = @{ TemplateId = 6001; TemplateName = 'Windows Account' }
    'WindowsServerLocal'    = @{ TemplateId = 6001; TemplateName = 'Windows Account' }
    
    # Unix/Linux
    'UnixSSH'               = @{ TemplateId = 6007; TemplateName = 'Unix Account (SSH)' }
    'UnixSSHKeys'           = @{ TemplateId = 6008; TemplateName = 'Unix Account (SSH Key)' }
    'Unix via SSH'          = @{ TemplateId = 6007; TemplateName = 'Unix Account (SSH)' }
    
    # Databases
    'Oracle'                = @{ TemplateId = 6020; TemplateName = 'Oracle Account' }
    'OracleDB'              = @{ TemplateId = 6020; TemplateName = 'Oracle Account' }
    'MSSql'                 = @{ TemplateId = 6021; TemplateName = 'SQL Server Account' }
    'MSSQL'                 = @{ TemplateId = 6021; TemplateName = 'SQL Server Account' }
    'MySQL'                 = @{ TemplateId = 6022; TemplateName = 'MySQL Account' }
    'PostgreSQL'            = @{ TemplateId = 6023; TemplateName = 'PostgreSQL Account' }
    
    # Network Devices
    'CiscoIOS'              = @{ TemplateId = 6050; TemplateName = 'Cisco Account' }
    'CiscoASA'              = @{ TemplateId = 6050; TemplateName = 'Cisco Account' }
    'JuniperJunOS'          = @{ TemplateId = 6051; TemplateName = 'Juniper Account' }
    
    # Cloud
    'AWSAccessKeys'         = @{ TemplateId = 6100; TemplateName = 'AWS IAM Key' }
    'AzureAD'               = @{ TemplateId = 6101; TemplateName = 'Azure AD Account' }
    
    # Generic fallback
    'Generic'               = @{ TemplateId = 6001; TemplateName = 'Windows Account' }
}

# Load custom mapping if provided
if ($TemplateMapping -and (Test-Path $TemplateMapping)) {
    $customMap = Get-Content $TemplateMapping | ConvertFrom-Json -AsHashtable
    foreach ($key in $customMap.Keys) {
        $defaultTemplateMap[$key] = $customMap[$key]
    }
    Write-Log "Loaded custom template mapping from $TemplateMapping" "SUCCESS"
}

# Export mapping for reference
$mappingExport = $defaultTemplateMap.GetEnumerator() | ForEach-Object {
    [PSCustomObject]@{
        CyberArkPlatform = $_.Key
        SSTemplateId = $_.Value.TemplateId
        SSTemplateName = $_.Value.TemplateName
    }
}
$mappingExport | Export-Csv (Join-Path $transformDir "TemplateMapping.csv") -NoTypeInformation

# Identify unmapped platforms
$usedPlatforms = $accounts | Select-Object -ExpandProperty platformId -Unique
$unmappedPlatforms = $usedPlatforms | Where-Object { -not $defaultTemplateMap.ContainsKey($_) }
if ($unmappedPlatforms) {
    Write-Log "WARNING: Unmapped platforms found (will use Generic template):" "WARN"
    $unmappedPlatforms | ForEach-Object { Write-Log "  - $_" "WARN" }
}

# ============================================
# FOLDER STRUCTURE TRANSFORMATION
# ============================================

Write-Log "Transforming Safe structure to Folders..."

$folderMapping = @()
$folderId = 1000  # Starting folder ID (will be replaced during actual load)

foreach ($safe in $safes) {
    $folderMapping += [PSCustomObject]@{
        CyberArkSafe = $safe.SafeName
        SecretServerFolder = $safe.SafeName
        ParentFolder = "Migrated_CyberArk"  # Root folder for all migrated content
        FolderPath = "Migrated_CyberArk\$($safe.SafeName)"
        TempFolderId = $folderId
        Description = $safe.Description
    }
    $folderId++
}

$folderMapping | Export-Csv (Join-Path $transformDir "FolderMapping.csv") -NoTypeInformation
Write-Log "Created $($folderMapping.Count) folder mappings" "SUCCESS"

# ============================================
# PERMISSION TRANSFORMATION
# ============================================

Write-Log "Transforming Permissions to Secret Server roles..."

<#
CyberArk Permission to Secret Server Role Translation:
- ManageSafe + ManageSafeMembers = Owner
- AddAccounts / UpdateAccountContent / DeleteAccounts = Edit
- RetrieveAccounts / UseAccounts = View
- ListAccounts only = List
#>

function Convert-ToSSRole {
    param($Permission)
    
    if ($Permission.ManageSafe -eq 'True' -or $Permission.ManageSafeMembers -eq 'True') {
        return "Owner"
    }
    if ($Permission.AddAccounts -eq 'True' -or $Permission.UpdateAccountContent -eq 'True' -or $Permission.DeleteAccounts -eq 'True') {
        return "Edit"
    }
    if ($Permission.RetrieveAccounts -eq 'True' -or $Permission.UseAccounts -eq 'True') {
        return "View"
    }
    if ($Permission.ListAccounts -eq 'True') {
        return "List"
    }
    return "None"
}

$transformedPermissions = @()
foreach ($perm in $permissions) {
    # Skip built-in CyberArk users
    if ($perm.MemberName -match '^(Master|Batch|DR|Backup|Auditors|Operators|Administrators|NotificationEngine|PasswordManager)$') {
        continue
    }
    
    $ssRole = Convert-ToSSRole -Permission $perm
    
    if ($ssRole -ne "None") {
        $transformedPermissions += [PSCustomObject]@{
            FolderPath = "Migrated_CyberArk\$($perm.SafeName)"
            MemberName = $perm.MemberName
            MemberType = $perm.MemberType
            SecretServerRole = $ssRole
            # Original permissions for reference
            CA_UseAccounts = $perm.UseAccounts
            CA_RetrieveAccounts = $perm.RetrieveAccounts
            CA_ListAccounts = $perm.ListAccounts
            CA_AddAccounts = $perm.AddAccounts
            CA_UpdateAccountContent = $perm.UpdateAccountContent
            CA_ManageSafe = $perm.ManageSafe
            CA_ManageSafeMembers = $perm.ManageSafeMembers
        }
    }
}

$transformedPermissions | Export-Csv (Join-Path $transformDir "TransformedPermissions.csv") -NoTypeInformation
Write-Log "Transformed $($transformedPermissions.Count) permission entries" "SUCCESS"

# Permission summary
$roleSummary = $transformedPermissions | Group-Object SecretServerRole | Select-Object Name, Count
Write-Log "Role distribution:" "SUCCESS"
$roleSummary | ForEach-Object { Write-Log "  $($_.Name): $($_.Count)" }

# ============================================
# SECRET TRANSFORMATION
# ============================================

Write-Log "Transforming Accounts to Secrets..."

$transformedSecrets = @()
foreach ($account in $accounts) {
    # Get template mapping
    $templateInfo = $defaultTemplateMap[$account.platformId]
    if (-not $templateInfo) {
        $templateInfo = $defaultTemplateMap['Generic']
    }
    
    # Get folder mapping
    $folderInfo = $folderMapping | Where-Object { $_.CyberArkSafe -eq $account.safeName }
    
    # Get NHI classification if available
    $nhiInfo = $null
    if ($nhiData) {
        $nhiInfo = $nhiData | Where-Object { $_.AccountId -eq $account.id }
    }
    
    $transformedSecrets += [PSCustomObject]@{
        # Source identifiers
        SourceAccountId = $account.id
        SourceAccountName = $account.name
        SourceSafe = $account.safeName
        SourcePlatform = $account.platformId
        
        # Target structure
        SecretName = $account.name
        FolderPath = $folderInfo.FolderPath
        TempFolderId = $folderInfo.TempFolderId
        TemplateId = $templateInfo.TemplateId
        TemplateName = $templateInfo.TemplateName
        
        # Field mappings
        Machine = $account.address
        Username = $account.userName
        # Password will be extracted during Load phase
        
        # Metadata
        SecretType = $account.secretType
        LastModified = $account.lastModified
        AutomaticManagement = $account.automaticManagement
        
        # NHI classification
        NHIClassification = if ($nhiInfo) { $nhiInfo.Classification } else { "Unknown" }
        RecommendedWave = if ($nhiInfo) { $nhiInfo.RecommendedWave } else { "Wave 2" }
        
        # Migration tracking
        MigrationStatus = "Pending"
        TargetSecretId = ""
    }
}

$transformedSecrets | Export-Csv (Join-Path $transformDir "TransformedSecrets.csv") -NoTypeInformation
Write-Log "Transformed $($transformedSecrets.Count) secrets" "SUCCESS"

# ============================================
# WAVE ASSIGNMENT
# ============================================

Write-Log "Generating Wave Assignments..."

$waveAssignments = $transformedSecrets | Group-Object RecommendedWave | ForEach-Object {
    [PSCustomObject]@{
        Wave = $_.Name
        Count = $_.Count
        Secrets = ($_.Group | Select-Object -ExpandProperty SecretName) -join "; "
    }
}

$waveAssignments | Export-Csv (Join-Path $transformDir "WaveAssignments.csv") -NoTypeInformation

# Detailed wave export
$waves = @("Wave 1-2", "Wave 2-3", "Wave 3-4", "Wave 4-5")
foreach ($wave in $waves) {
    $waveSecrets = $transformedSecrets | Where-Object { $_.RecommendedWave -eq $wave }
    if ($waveSecrets.Count -gt 0) {
        $waveSecrets | Export-Csv (Join-Path $transformDir "Wave_$($wave -replace '[^0-9]','').csv") -NoTypeInformation
    }
}

# ============================================
# GENERATE TRANSFORM REPORT
# ============================================

$transformReport = @"
================================================================================
                    TRANSFORMATION REPORT
================================================================================
Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
Source: $InputPath
Output: $transformDir

TRANSFORMATION SUMMARY
----------------------
Folders Created:    $($folderMapping.Count)
Secrets Prepared:   $($transformedSecrets.Count)
Permissions Mapped: $($transformedPermissions.Count)

TEMPLATE DISTRIBUTION
---------------------
$(($transformedSecrets | Group-Object TemplateName | Sort-Object Count -Descending | Format-Table Name, Count -AutoSize | Out-String))

WAVE DISTRIBUTION
-----------------
$(($transformedSecrets | Group-Object RecommendedWave | Sort-Object Name | Format-Table Name, Count -AutoSize | Out-String))

ROLE DISTRIBUTION
-----------------
$(($transformedPermissions | Group-Object SecretServerRole | Format-Table Name, Count -AutoSize | Out-String))

UNMAPPED PLATFORMS
------------------
$(if ($unmappedPlatforms) { $unmappedPlatforms -join ", " } else { "None - all platforms mapped" })

FILES GENERATED
---------------
- TemplateMapping.csv
- FolderMapping.csv
- TransformedPermissions.csv
- TransformedSecrets.csv
- WaveAssignments.csv
- Wave_*.csv (per-wave secret lists)

NEXT STEPS
----------
1. Review TransformedSecrets.csv for accuracy
2. Verify wave assignments match business priorities
3. Create any missing Secret Server templates
4. Run load_pipeline.ps1 to begin migration
================================================================================
"@

$transformReport | Out-File (Join-Path $transformDir "Transform_Report.txt")
Write-Host $transformReport

Write-Log "Transform pipeline complete!" "SUCCESS"
return $transformDir
