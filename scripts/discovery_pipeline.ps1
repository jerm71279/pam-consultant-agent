<#
.SYNOPSIS
    CyberArk Discovery Pipeline - Extracts complete environment inventory
.DESCRIPTION
    Connects to CyberArk PVWA and exports all Safes, Accounts, Permissions, 
    Platforms, and identifies Non-Human Identities (NHI) for migration planning.
.PARAMETER PVWAUrl
    CyberArk PVWA URL (e.g., https://pvwa.domain.com)
.PARAMETER AuthType
    Authentication type: LDAP, RADIUS, CyberArk, Windows
.PARAMETER OutputPath
    Directory for export files (default: ./exports)
.PARAMETER IncludeNHIAnalysis
    Run NHI classification analysis
.PARAMETER IncludeCCPScan
    Scan for CCP/AAM integration patterns (requires CodePath)
.PARAMETER CodePath
    Path to application code for CCP scanning
.EXAMPLE
    ./discovery_pipeline.ps1 -PVWAUrl "https://pvwa.company.com" -AuthType LDAP -OutputPath "./exports"
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [string]$PVWAUrl,
    
    [Parameter(Mandatory=$false)]
    [ValidateSet("LDAP", "RADIUS", "CyberArk", "Windows")]
    [string]$AuthType = "LDAP",
    
    [Parameter(Mandatory=$false)]
    [string]$OutputPath = "./exports",
    
    [Parameter(Mandatory=$false)]
    [switch]$IncludeNHIAnalysis,
    
    [Parameter(Mandatory=$false)]
    [switch]$IncludeCCPScan,
    
    [Parameter(Mandatory=$false)]
    [string]$CodePath
)

# ============================================
# CONFIGURATION
# ============================================

$ErrorActionPreference = "Stop"
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$exportDir = Join-Path $OutputPath $timestamp

# Create export directory
New-Item -Path $exportDir -ItemType Directory -Force | Out-Null
Write-Host "Export directory: $exportDir" -ForegroundColor Cyan

# Log file
$logFile = Join-Path $exportDir "discovery_log.txt"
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
# MODULE CHECK
# ============================================

Write-Log "Checking for psPAS module..."
if (-not (Get-Module -ListAvailable -Name psPAS)) {
    Write-Log "psPAS module not found. Installing..." "WARN"
    Install-Module -Name psPAS -Scope CurrentUser -Force
}
Import-Module psPAS -Force
Write-Log "psPAS module loaded" "SUCCESS"

# ============================================
# AUTHENTICATION
# ============================================

Write-Log "Connecting to CyberArk PVWA at $PVWAUrl..."
$credential = Get-Credential -Message "Enter CyberArk credentials"

try {
    New-PASSession -BaseURI $PVWAUrl -Credential $credential -Type $AuthType
    Write-Log "Connected to CyberArk successfully" "SUCCESS"
} catch {
    Write-Log "Failed to connect: $($_.Exception.Message)" "ERROR"
    exit 1
}

# ============================================
# EXPORT SAFES
# ============================================

Write-Log "Exporting Safes..."
try {
    $safes = Get-PASSafe
    $safeData = $safes | Select-Object SafeName, Description, ManagingCPM, NumberOfDaysRetention, NumberOfVersionsRetention, OLACEnabled, AutoPurgeEnabled
    $safeData | Export-Csv (Join-Path $exportDir "Safes.csv") -NoTypeInformation
    Write-Log "Exported $($safes.Count) Safes" "SUCCESS"
} catch {
    Write-Log "Failed to export Safes: $($_.Exception.Message)" "ERROR"
}

# ============================================
# EXPORT ACCOUNTS
# ============================================

Write-Log "Exporting Accounts..."
try {
    $accounts = Get-PASAccount
    $accountData = $accounts | Select-Object id, name, address, userName, platformId, safeName, secretType, 
        @{N='lastModified';E={$_.secretManagement.lastModifiedTime}},
        @{N='status';E={$_.secretManagement.status}},
        @{N='automaticManagement';E={$_.secretManagement.automaticManagementEnabled}}
    $accountData | Export-Csv (Join-Path $exportDir "Accounts.csv") -NoTypeInformation
    Write-Log "Exported $($accounts.Count) Accounts" "SUCCESS"
} catch {
    Write-Log "Failed to export Accounts: $($_.Exception.Message)" "ERROR"
}

# ============================================
# EXPORT SAFE MEMBERS (PERMISSIONS)
# ============================================

Write-Log "Exporting Safe Permissions..."
try {
    $allMembers = @()
    $safeCount = 0
    foreach ($safe in $safes) {
        $safeCount++
        Write-Progress -Activity "Exporting Permissions" -Status "Safe: $($safe.SafeName)" -PercentComplete (($safeCount / $safes.Count) * 100)
        
        try {
            $members = Get-PASSafeMember -SafeName $safe.SafeName -ErrorAction SilentlyContinue
            foreach ($member in $members) {
                $allMembers += [PSCustomObject]@{
                    SafeName = $safe.SafeName
                    MemberName = $member.MemberName
                    MemberType = $member.MemberType
                    UseAccounts = $member.Permissions.UseAccounts
                    RetrieveAccounts = $member.Permissions.RetrieveAccounts
                    ListAccounts = $member.Permissions.ListAccounts
                    AddAccounts = $member.Permissions.AddAccounts
                    UpdateAccountContent = $member.Permissions.UpdateAccountContent
                    UpdateAccountProperties = $member.Permissions.UpdateAccountProperties
                    InitiateCPMAccountManagementOperations = $member.Permissions.InitiateCPMAccountManagementOperations
                    SpecifyNextAccountContent = $member.Permissions.SpecifyNextAccountContent
                    RenameAccounts = $member.Permissions.RenameAccounts
                    DeleteAccounts = $member.Permissions.DeleteAccounts
                    UnlockAccounts = $member.Permissions.UnlockAccounts
                    ManageSafe = $member.Permissions.ManageSafe
                    ManageSafeMembers = $member.Permissions.ManageSafeMembers
                    ViewAuditLog = $member.Permissions.ViewAuditLog
                    ViewSafeMembers = $member.Permissions.ViewSafeMembers
                    RequestsAuthorizationLevel1 = $member.Permissions.RequestsAuthorizationLevel1
                    RequestsAuthorizationLevel2 = $member.Permissions.RequestsAuthorizationLevel2
                    AccessWithoutConfirmation = $member.Permissions.AccessWithoutConfirmation
                }
            }
        } catch {
            Write-Log "Could not get members for Safe: $($safe.SafeName)" "WARN"
        }
    }
    $allMembers | Export-Csv (Join-Path $exportDir "SafeMembers.csv") -NoTypeInformation
    Write-Log "Exported $($allMembers.Count) Safe Member entries" "SUCCESS"
} catch {
    Write-Log "Failed to export Permissions: $($_.Exception.Message)" "ERROR"
}

# ============================================
# EXPORT PLATFORMS
# ============================================

Write-Log "Exporting Platforms..."
try {
    $platforms = Get-PASPlatform
    $platformData = $platforms | Select-Object ID, PlatformID, Name, Active, SystemType
    $platformData | Export-Csv (Join-Path $exportDir "Platforms.csv") -NoTypeInformation
    Write-Log "Exported $($platforms.Count) Platforms" "SUCCESS"
} catch {
    Write-Log "Failed to export Platforms: $($_.Exception.Message)" "ERROR"
}

# ============================================
# NHI (NON-HUMAN IDENTITY) ANALYSIS
# ============================================

if ($IncludeNHIAnalysis) {
    Write-Log "Running NHI Analysis..."
    
    $nhiResults = @()
    foreach ($account in $accounts) {
        $nhiScore = 0
        $nhiIndicators = @()
        
        $username = $account.userName.ToLower()
        if ($username -match '^(svc|service|app|api|batch|job|task|auto|system|admin)') {
            $nhiScore += 30
            $nhiIndicators += "Service naming pattern"
        }
        if ($username -match '\d{3,}') {
            $nhiScore += 10
            $nhiIndicators += "Contains numeric sequence"
        }
        
        $platformId = $account.platformId.ToLower()
        if ($platformId -match '(service|application|database|oracle|sql|unix)') {
            $nhiScore += 20
            $nhiIndicators += "Service platform type"
        }
        
        $safeName = $account.safeName.ToLower()
        if ($safeName -match '(service|app|api|automation|integration)') {
            $nhiScore += 15
            $nhiIndicators += "Service-oriented safe"
        }
        
        $nhiClassification = switch ($nhiScore) {
            {$_ -ge 50} { "HIGH - Likely NHI" }
            {$_ -ge 30} { "MEDIUM - Possible NHI" }
            {$_ -ge 10} { "LOW - Review needed" }
            default { "HUMAN - Likely human user" }
        }
        
        $nhiResults += [PSCustomObject]@{
            AccountId = $account.id
            AccountName = $account.name
            UserName = $account.userName
            Address = $account.address
            Platform = $account.platformId
            Safe = $account.safeName
            NHIScore = $nhiScore
            Classification = $nhiClassification
            Indicators = ($nhiIndicators -join "; ")
            RecommendedWave = switch ($nhiClassification) {
                "HIGH - Likely NHI" { "Wave 4-5" }
                "MEDIUM - Possible NHI" { "Wave 3-4" }
                "LOW - Review needed" { "Wave 2-3" }
                default { "Wave 1-2" }
            }
        }
    }
    
    $nhiResults | Export-Csv (Join-Path $exportDir "NHI_Analysis.csv") -NoTypeInformation
    $nhiSummary = $nhiResults | Group-Object Classification | Select-Object Name, Count
    Write-Log "NHI Analysis Complete:" "SUCCESS"
    $nhiSummary | ForEach-Object { Write-Log "  $($_.Name): $($_.Count)" }
}

# ============================================
# GENERATE SUMMARY REPORT
# ============================================

Write-Log "Generating Summary Report..."

$summaryReport = @"
================================================================================
                    CYBERARK ENVIRONMENT DISCOVERY REPORT
================================================================================
Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
PVWA URL: $PVWAUrl

ENVIRONMENT SUMMARY
-------------------
Total Safes:        $($safes.Count)
Total Accounts:     $($accounts.Count)
Total Platforms:    $($platforms.Count)
Permission Entries: $($allMembers.Count)

MIGRATION COMPLEXITY ESTIMATE
-----------------------------
Account Volume:     $(switch ($accounts.Count) { {$_ -lt 5000} {"Low (<5K)"} {$_ -lt 50000} {"Medium"} default {"High (50K+)"}})
Estimated Timeline: $(switch ($accounts.Count) { {$_ -lt 5000} {"4-6 months"} {$_ -lt 50000} {"6-12 months"} default {"12-18 months"}})

FILES EXPORTED
--------------
- Safes.csv
- Accounts.csv  
- SafeMembers.csv
- Platforms.csv
$(if ($IncludeNHIAnalysis) {"- NHI_Analysis.csv"})

NEXT STEPS
----------
1. Review exports and NHI analysis
2. Run transform_pipeline.ps1 to prepare data for Secret Server
3. Identify stakeholders for wave assignments
================================================================================
"@

$summaryReport | Out-File (Join-Path $exportDir "Summary_Report.txt")
Write-Host $summaryReport

# Cleanup
Write-Log "Closing CyberArk session..."
Close-PASSession
Write-Log "Discovery pipeline complete!" "SUCCESS"

return $exportDir
