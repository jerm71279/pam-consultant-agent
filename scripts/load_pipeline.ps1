<#
.SYNOPSIS
    Load Pipeline - Migrates secrets from CyberArk to Secret Server
.DESCRIPTION
    Creates folder structure in Secret Server, extracts passwords from CyberArk,
    creates secrets in Secret Server, and applies permissions.
.PARAMETER TransformPath
    Path to transform output directory
.PARAMETER CyberArkUrl
    CyberArk PVWA URL for password extraction
.PARAMETER SecretServerUrl
    Secret Server URL
.PARAMETER Wave
    Wave number to migrate (1-5, or "all")
.PARAMETER DryRun
    Simulate migration without making changes
.PARAMETER BatchSize
    Number of secrets to process per batch (default: 100)
.EXAMPLE
    ./load_pipeline.ps1 -TransformPath "./transformed/20260203" -CyberArkUrl "https://pvwa.company.com" -SecretServerUrl "https://ss.company.com" -Wave 1
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [string]$TransformPath,
    
    [Parameter(Mandatory=$true)]
    [string]$CyberArkUrl,
    
    [Parameter(Mandatory=$true)]
    [string]$SecretServerUrl,
    
    [Parameter(Mandatory=$false)]
    [ValidateSet("1", "2", "3", "4", "5", "all")]
    [string]$Wave = "1",
    
    [Parameter(Mandatory=$false)]
    [switch]$DryRun,
    
    [Parameter(Mandatory=$false)]
    [int]$BatchSize = 100
)

$ErrorActionPreference = "Stop"
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$loadDir = Join-Path $TransformPath "load_$timestamp"

New-Item -Path $loadDir -ItemType Directory -Force | Out-Null
Write-Host "Load directory: $loadDir" -ForegroundColor Cyan

if ($DryRun) {
    Write-Host "=== DRY RUN MODE - No changes will be made ===" -ForegroundColor Yellow
}

$logFile = Join-Path $loadDir "load_log.txt"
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

Write-Log "Checking for required modules..."

if (-not (Get-Module -ListAvailable -Name psPAS)) {
    Install-Module -Name psPAS -Scope CurrentUser -Force
}
Import-Module psPAS -Force

if (-not (Get-Module -ListAvailable -Name Thycotic.SecretServer)) {
    Install-Module -Name Thycotic.SecretServer -Scope CurrentUser -Force
}
Import-Module Thycotic.SecretServer -Force

Write-Log "Modules loaded" "SUCCESS"

# ============================================
# LOAD TRANSFORM DATA
# ============================================

Write-Log "Loading transform data..."

$folderMapping = Import-Csv (Join-Path $TransformPath "FolderMapping.csv")
$transformedSecrets = Import-Csv (Join-Path $TransformPath "TransformedSecrets.csv")
$transformedPermissions = Import-Csv (Join-Path $TransformPath "TransformedPermissions.csv")

# Filter by wave if specified
if ($Wave -ne "all") {
    $wavePattern = "Wave.*$Wave"
    $transformedSecrets = $transformedSecrets | Where-Object { $_.RecommendedWave -match $wavePattern }
    Write-Log "Filtered to Wave $Wave : $($transformedSecrets.Count) secrets" "SUCCESS"
}

Write-Log "Loaded: $($transformedSecrets.Count) secrets, $($folderMapping.Count) folders, $($transformedPermissions.Count) permissions" "SUCCESS"

# ============================================
# AUTHENTICATION
# ============================================

Write-Log "Authenticating to CyberArk..."
$caCredential = Get-Credential -Message "Enter CyberArk credentials"

if (-not $DryRun) {
    try {
        New-PASSession -BaseURI $CyberArkUrl -Credential $caCredential -Type LDAP
        Write-Log "Connected to CyberArk" "SUCCESS"
    } catch {
        Write-Log "Failed to connect to CyberArk: $($_.Exception.Message)" "ERROR"
        exit 1
    }
}

Write-Log "Authenticating to Secret Server..."
$ssCredential = Get-Credential -Message "Enter Secret Server credentials"

if (-not $DryRun) {
    try {
        $ssSession = New-TssSession -SecretServer $SecretServerUrl -Credential $ssCredential
        Write-Log "Connected to Secret Server" "SUCCESS"
    } catch {
        Write-Log "Failed to connect to Secret Server: $($_.Exception.Message)" "ERROR"
        Close-PASSession -ErrorAction SilentlyContinue
        exit 1
    }
}

# ============================================
# CREATE FOLDER STRUCTURE
# ============================================

Write-Log "Creating folder structure in Secret Server..."

$folderIdMap = @{}  # Maps CyberArk Safe to Secret Server Folder ID

# First, create or get root folder
$rootFolderName = "Migrated_CyberArk"

if (-not $DryRun) {
    # Check if root folder exists
    $existingRoot = Search-TssFolder -TssSession $ssSession -SearchText $rootFolderName | 
        Where-Object { $_.FolderName -eq $rootFolderName -and $_.ParentFolderId -eq -1 }
    
    if ($existingRoot) {
        $rootFolderId = $existingRoot.FolderId
        Write-Log "Using existing root folder: $rootFolderName (ID: $rootFolderId)" "SUCCESS"
    } else {
        $newRoot = New-TssFolder -TssSession $ssSession -FolderName $rootFolderName -ParentFolderId -1
        $rootFolderId = $newRoot.FolderId
        Write-Log "Created root folder: $rootFolderName (ID: $rootFolderId)" "SUCCESS"
    }
} else {
    $rootFolderId = 9999
    Write-Log "[DRY RUN] Would create root folder: $rootFolderName"
}

# Create Safe folders
foreach ($folder in $folderMapping) {
    if (-not $DryRun) {
        try {
            # Check if folder exists
            $existingFolder = Search-TssFolder -TssSession $ssSession -SearchText $folder.SecretServerFolder |
                Where-Object { $_.FolderName -eq $folder.SecretServerFolder -and $_.ParentFolderId -eq $rootFolderId }
            
            if ($existingFolder) {
                $folderIdMap[$folder.CyberArkSafe] = $existingFolder.FolderId
                Write-Log "Using existing folder: $($folder.SecretServerFolder)"
            } else {
                $newFolder = New-TssFolder -TssSession $ssSession -FolderName $folder.SecretServerFolder -ParentFolderId $rootFolderId
                $folderIdMap[$folder.CyberArkSafe] = $newFolder.FolderId
                Write-Log "Created folder: $($folder.SecretServerFolder) (ID: $($newFolder.FolderId))" "SUCCESS"
            }
        } catch {
            Write-Log "Failed to create folder $($folder.SecretServerFolder): $($_.Exception.Message)" "ERROR"
        }
    } else {
        $folderIdMap[$folder.CyberArkSafe] = 1000 + $folderMapping.IndexOf($folder)
        Write-Log "[DRY RUN] Would create folder: $($folder.SecretServerFolder)"
    }
}

# Export folder ID mapping
$folderIdMap.GetEnumerator() | ForEach-Object {
    [PSCustomObject]@{ CyberArkSafe = $_.Key; SecretServerFolderId = $_.Value }
} | Export-Csv (Join-Path $loadDir "FolderIdMapping.csv") -NoTypeInformation

# ============================================
# MIGRATE SECRETS
# ============================================

Write-Log "Starting secret migration..."
Write-Log "============================================"
Write-Log "CHANGE FREEZE REMINDER: Ensure no password changes in CyberArk during migration"
Write-Log "============================================"

$migrationResults = @()
$successCount = 0
$failCount = 0
$batchNum = 0

# Process in batches
$batches = [System.Collections.ArrayList]@()
for ($i = 0; $i -lt $transformedSecrets.Count; $i += $BatchSize) {
    $batch = $transformedSecrets[$i..([Math]::Min($i + $BatchSize - 1, $transformedSecrets.Count - 1))]
    [void]$batches.Add($batch)
}

foreach ($batch in $batches) {
    $batchNum++
    Write-Log "Processing batch $batchNum of $($batches.Count)..."
    
    foreach ($secret in $batch) {
        $result = [PSCustomObject]@{
            SourceAccountId = $secret.SourceAccountId
            SourceAccountName = $secret.SourceAccountName
            SourceSafe = $secret.SourceSafe
            TargetSecretId = ""
            TargetFolderId = ""
            Status = "Pending"
            ErrorMessage = ""
            Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        }
        
        try {
            # Get folder ID
            $folderId = $folderIdMap[$secret.SourceSafe]
            if (-not $folderId) {
                throw "No folder mapping found for Safe: $($secret.SourceSafe)"
            }
            $result.TargetFolderId = $folderId
            
            if (-not $DryRun) {
                # Extract password from CyberArk
                Write-Log "Extracting password for: $($secret.SourceAccountName)"
                $password = Get-PASAccountPassword -AccountID $secret.SourceAccountId -Reason "PAM Migration to Secret Server"
                
                # Create secret stub
                $stub = Get-TssSecretStub -TssSession $ssSession -SecretTemplateId $secret.TemplateId -FolderId $folderId
                
                # Set field values
                $stub.Name = $secret.SecretName
                
                # Map fields based on template type
                switch -Regex ($secret.TemplateName) {
                    "Windows|Active Directory" {
                        $stub.SetFieldValue('Machine', $secret.Machine)
                        $stub.SetFieldValue('Username', $secret.Username)
                        $stub.SetFieldValue('Password', $password.Password)
                    }
                    "Unix|SSH" {
                        $stub.SetFieldValue('Machine', $secret.Machine)
                        $stub.SetFieldValue('Username', $secret.Username)
                        $stub.SetFieldValue('Password', $password.Password)
                    }
                    "Oracle|SQL|MySQL|PostgreSQL" {
                        $stub.SetFieldValue('Server', $secret.Machine)
                        $stub.SetFieldValue('Username', $secret.Username)
                        $stub.SetFieldValue('Password', $password.Password)
                    }
                    default {
                        $stub.SetFieldValue('Machine', $secret.Machine)
                        $stub.SetFieldValue('Username', $secret.Username)
                        $stub.SetFieldValue('Password', $password.Password)
                    }
                }
                
                # Create secret
                $newSecret = New-TssSecret -TssSession $ssSession -SecretStub $stub
                
                $result.TargetSecretId = $newSecret.Id
                $result.Status = "Success"
                $successCount++
                
                Write-Log "  Created: $($secret.SecretName) -> Secret ID: $($newSecret.Id)" "SUCCESS"
            } else {
                $result.TargetSecretId = "DRY-RUN-" + (Get-Random -Maximum 99999)
                $result.Status = "DryRun"
                $successCount++
                Write-Log "[DRY RUN] Would create: $($secret.SecretName) in folder $folderId"
            }
        } catch {
            $result.Status = "Failed"
            $result.ErrorMessage = $_.Exception.Message
            $failCount++
            Write-Log "  FAILED: $($secret.SourceAccountName) - $($_.Exception.Message)" "ERROR"
        }
        
        $migrationResults += $result
    }
    
    # Progress report
    $totalProcessed = $successCount + $failCount
    $percentComplete = [math]::Round(($totalProcessed / $transformedSecrets.Count) * 100, 1)
    Write-Log "Progress: $totalProcessed / $($transformedSecrets.Count) ($percentComplete%) - Success: $successCount, Failed: $failCount"
}

# Export results
$migrationResults | Export-Csv (Join-Path $loadDir "MigrationResults.csv") -NoTypeInformation

# Export failures for retry
$failures = $migrationResults | Where-Object { $_.Status -eq "Failed" }
if ($failures.Count -gt 0) {
    $failures | Export-Csv (Join-Path $loadDir "FailedMigrations.csv") -NoTypeInformation
    Write-Log "$($failures.Count) failed migrations saved to FailedMigrations.csv" "WARN"
}

# ============================================
# APPLY PERMISSIONS (EXPORT ONLY - MANUAL APPLICATION REQUIRED)
# ============================================

# NOTE: The Thycotic.SecretServer PowerShell module does not have built-in
# cmdlets for applying folder permissions. Permissions must be applied via:
# 1. Secret Server REST API directly, OR
# 2. Secret Server Web UI, OR
# 3. Custom API calls
#
# This section exports the permission mapping for manual application.

if ($successCount -gt 0) {
    Write-Log "Exporting permission mapping for manual application..."
    Write-Log "NOTE: Automatic permission application is NOT supported by this script" "WARN"
    Write-Log "Permissions must be applied manually via Secret Server UI or REST API" "WARN"
    
    # Create detailed permission export with folder IDs
    $permissionExport = @()
    $foldersToProcess = $transformedPermissions | Select-Object -ExpandProperty FolderPath -Unique
    
    foreach ($folderPath in $foldersToProcess) {
        $safeName = ($folderPath -split '\\')[-1]
        $folderId = $folderIdMap[$safeName]
        
        if (-not $folderId) {
            Write-Log "No folder ID for $safeName" "WARN"
            continue
        }
        
        $folderPerms = $transformedPermissions | Where-Object { $_.FolderPath -eq $folderPath }
        
        foreach ($perm in $folderPerms) {
            $permissionExport += [PSCustomObject]@{
                SecretServerFolderId = $folderId
                FolderPath = $folderPath
                MemberName = $perm.MemberName
                MemberType = $perm.MemberType
                SecretServerRole = $perm.SecretServerRole
                # Original CyberArk permissions for reference
                CA_UseAccounts = $perm.CA_UseAccounts
                CA_RetrieveAccounts = $perm.CA_RetrieveAccounts
                CA_ManageSafe = $perm.CA_ManageSafe
                Status = "PENDING_MANUAL_APPLICATION"
            }
        }
    }
    
    $permissionExport | Export-Csv (Join-Path $loadDir "PermissionsToApply.csv") -NoTypeInformation
    Write-Log "Exported $($permissionExport.Count) permissions to PermissionsToApply.csv" "SUCCESS"
    Write-Log "ACTION REQUIRED: Apply these permissions manually in Secret Server" "WARN"
}

# ============================================
# GENERATE LOAD REPORT
# ============================================

$loadReport = @"
================================================================================
                    MIGRATION LOAD REPORT
================================================================================
Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
Wave: $Wave
Mode: $(if ($DryRun) { "DRY RUN" } else { "LIVE" })

MIGRATION SUMMARY
-----------------
Total Secrets Processed: $($transformedSecrets.Count)
Successful:              $successCount
Failed:                  $failCount
Success Rate:            $([math]::Round(($successCount / [Math]::Max($transformedSecrets.Count, 1)) * 100, 1))%

FOLDER SUMMARY
--------------
Folders Created/Used: $($folderIdMap.Count)

$(if ($failures.Count -gt 0) {
@"
FAILURES REQUIRING ATTENTION
----------------------------
$($failures | Format-Table SourceAccountName, ErrorMessage -AutoSize | Out-String)
"@
})

FILES GENERATED
---------------
- MigrationResults.csv (all results)
- FolderIdMapping.csv (folder ID reference)
- PermissionsToApply.csv (permissions requiring manual application)
$(if ($failures.Count -gt 0) { "- FailedMigrations.csv (retry list)" })
- load_log.txt

IMPORTANT LIMITATIONS
---------------------
- PERMISSIONS NOT APPLIED: Review PermissionsToApply.csv and apply manually
- The Thycotic.SecretServer module does not support automated permission assignment
- Apply permissions via Secret Server Web UI or REST API

NEXT STEPS
----------
$(if ($failures.Count -gt 0) {
"1. Review FailedMigrations.csv and resolve issues
2. Re-run load_pipeline.ps1 with -RetryFailed flag (if implemented)
3. Run validation_pipeline.ps1 to verify migration"
} else {
"1. Run validation_pipeline.ps1 to verify migration
2. Proceed to next wave if applicable
3. Begin parallel running period"
})
================================================================================
"@

$loadReport | Out-File (Join-Path $loadDir "Load_Report.txt")
Write-Host $loadReport

# ============================================
# CLEANUP
# ============================================

if (-not $DryRun) {
    Write-Log "Closing sessions..."
    Close-PASSession -ErrorAction SilentlyContinue
    Close-TssSession -TssSession $ssSession -ErrorAction SilentlyContinue
}

Write-Log "Load pipeline complete!" "SUCCESS"
return $loadDir
