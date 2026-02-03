<#
.SYNOPSIS
    Validation Pipeline - Verifies migration accuracy and secret health
.DESCRIPTION
    Validates migrated secrets by running count comparisons, heartbeat tests,
    and RPC (password change) tests. Generates validation report.
.PARAMETER LoadPath
    Path to load output directory containing MigrationResults.csv
.PARAMETER SecretServerUrl
    Secret Server URL
.PARAMETER RunHeartbeat
    Run heartbeat validation on all migrated secrets
.PARAMETER RunRPC
    Run RPC (password change) test on sample secrets
.PARAMETER RPCSampleSize
    Number of secrets to test RPC (default: 10)
.EXAMPLE
    ./validation_pipeline.ps1 -LoadPath "./transformed/20260203/load_20260203" -SecretServerUrl "https://ss.company.com" -RunHeartbeat
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [string]$LoadPath,
    
    [Parameter(Mandatory=$true)]
    [string]$SecretServerUrl,
    
    [Parameter(Mandatory=$false)]
    [switch]$RunHeartbeat,
    
    [Parameter(Mandatory=$false)]
    [switch]$RunRPC,
    
    [Parameter(Mandatory=$false)]
    [int]$RPCSampleSize = 10
)

$ErrorActionPreference = "Stop"
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$validationDir = Join-Path $LoadPath "validation_$timestamp"

New-Item -Path $validationDir -ItemType Directory -Force | Out-Null
Write-Host "Validation directory: $validationDir" -ForegroundColor Cyan

$logFile = Join-Path $validationDir "validation_log.txt"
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

Write-Log "Loading Thycotic.SecretServer module..."
if (-not (Get-Module -ListAvailable -Name Thycotic.SecretServer)) {
    Install-Module -Name Thycotic.SecretServer -Scope CurrentUser -Force
}
Import-Module Thycotic.SecretServer -Force
Write-Log "Module loaded" "SUCCESS"

# ============================================
# LOAD MIGRATION DATA
# ============================================

Write-Log "Loading migration results..."

$migrationResultsPath = Join-Path $LoadPath "MigrationResults.csv"
if (-not (Test-Path $migrationResultsPath)) {
    Write-Log "MigrationResults.csv not found at $migrationResultsPath" "ERROR"
    exit 1
}

$migrationResults = Import-Csv $migrationResultsPath
$successfulMigrations = $migrationResults | Where-Object { $_.Status -eq "Success" }

Write-Log "Loaded $($migrationResults.Count) total records, $($successfulMigrations.Count) successful migrations" "SUCCESS"

# ============================================
# AUTHENTICATION
# ============================================

Write-Log "Authenticating to Secret Server..."
$credential = Get-Credential -Message "Enter Secret Server credentials"

try {
    $ssSession = New-TssSession -SecretServer $SecretServerUrl -Credential $credential
    Write-Log "Connected to Secret Server" "SUCCESS"
} catch {
    Write-Log "Failed to connect: $($_.Exception.Message)" "ERROR"
    exit 1
}

# ============================================
# COUNT VALIDATION
# ============================================

Write-Log "Running count validation..."

$countValidation = [PSCustomObject]@{
    SourceCount = $migrationResults.Count
    AttemptedCount = $migrationResults.Count
    SuccessCount = $successfulMigrations.Count
    FailedCount = ($migrationResults | Where-Object { $_.Status -eq "Failed" }).Count
    DryRunCount = ($migrationResults | Where-Object { $_.Status -eq "DryRun" }).Count
    Variance = 0
    VariancePercent = 0
    Status = "Unknown"
}

$countValidation.Variance = $countValidation.SourceCount - $countValidation.SuccessCount
$countValidation.VariancePercent = if ($countValidation.SourceCount -gt 0) {
    [math]::Round(($countValidation.Variance / $countValidation.SourceCount) * 100, 2)
} else { 0 }

$countValidation.Status = if ($countValidation.VariancePercent -le 1) { "PASS" } 
                          elseif ($countValidation.VariancePercent -le 5) { "WARN" }
                          else { "FAIL" }

Write-Log "Count Validation: $($countValidation.Status)" $(if ($countValidation.Status -eq "PASS") { "SUCCESS" } else { "WARN" })
Write-Log "  Source: $($countValidation.SourceCount), Migrated: $($countValidation.SuccessCount), Variance: $($countValidation.VariancePercent)%"

# ============================================
# HEARTBEAT VALIDATION
# ============================================

$heartbeatResults = @()

if ($RunHeartbeat -and $successfulMigrations.Count -gt 0) {
    Write-Log "Running heartbeat validation on $($successfulMigrations.Count) secrets..."
    
    $hbSuccess = 0
    $hbFailed = 0
    $hbPending = 0
    $processed = 0
    
    foreach ($migration in $successfulMigrations) {
        $processed++
        
        if ($processed % 50 -eq 0) {
            Write-Progress -Activity "Heartbeat Validation" -Status "$processed of $($successfulMigrations.Count)" -PercentComplete (($processed / $successfulMigrations.Count) * 100)
        }
        
        $result = [PSCustomObject]@{
            SecretId = $migration.TargetSecretId
            SecretName = $migration.SourceAccountName
            HeartbeatStatus = "Unknown"
            LastHeartbeat = ""
            CheckTime = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        }
        
        try {
            # Trigger heartbeat
            Start-TssSecretHeartbeat -TssSession $ssSession -Id $migration.TargetSecretId -ErrorAction SilentlyContinue
            
            # Wait briefly for heartbeat to complete
            Start-Sleep -Milliseconds 500
            
            # Get secret status
            $secret = Get-TssSecret -TssSession $ssSession -Id $migration.TargetSecretId
            
            $result.HeartbeatStatus = $secret.LastHeartBeatStatus
            $result.LastHeartbeat = $secret.LastHeartBeatCheck
            
            switch ($secret.LastHeartBeatStatus) {
                "Success" { $hbSuccess++ }
                "Failed"  { $hbFailed++ }
                "Pending" { $hbPending++ }
                default   { $hbPending++ }
            }
            
        } catch {
            $result.HeartbeatStatus = "Error"
            $result.LastHeartbeat = $_.Exception.Message
            $hbFailed++
        }
        
        $heartbeatResults += $result
    }
    
    Write-Progress -Activity "Heartbeat Validation" -Completed
    
    $heartbeatResults | Export-Csv (Join-Path $validationDir "HeartbeatResults.csv") -NoTypeInformation
    
    # Export failures
    $hbFailures = $heartbeatResults | Where-Object { $_.HeartbeatStatus -eq "Failed" -or $_.HeartbeatStatus -eq "Error" }
    if ($hbFailures.Count -gt 0) {
        $hbFailures | Export-Csv (Join-Path $validationDir "HeartbeatFailures.csv") -NoTypeInformation
    }
    
    $hbPassRate = if ($successfulMigrations.Count -gt 0) {
        [math]::Round(($hbSuccess / $successfulMigrations.Count) * 100, 1)
    } else { 0 }
    
    Write-Log "Heartbeat Results: Success=$hbSuccess, Failed=$hbFailed, Pending=$hbPending (Pass Rate: $hbPassRate%)" $(if ($hbPassRate -ge 95) { "SUCCESS" } else { "WARN" })
}

# ============================================
# RPC CONFIGURATION CHECK (NOT A FUNCTIONAL TEST)
# ============================================

# NOTE: This section only checks if RPC is CONFIGURED on secrets.
# It does NOT actually test if password rotation works.
# To verify RPC functionality, you must:
# 1. Manually trigger a password change on test secrets
# 2. Verify the password changed on the target system
# 3. Verify Secret Server updated the stored password

$rpcResults = @()

if ($RunRPC -and $successfulMigrations.Count -gt 0) {
    Write-Log "Checking RPC configuration on sample of $RPCSampleSize secrets..."
    Write-Log "NOTE: This only checks if RPC is configured, NOT if it works" "WARN"
    
    # Select sample
    $sample = $successfulMigrations | Get-Random -Count ([Math]::Min($RPCSampleSize, $successfulMigrations.Count))
    
    $rpcConfigured = 0
    $rpcNotConfigured = 0
    $rpcError = 0
    
    foreach ($migration in $sample) {
        $result = [PSCustomObject]@{
            SecretId = $migration.TargetSecretId
            SecretName = $migration.SourceAccountName
            RPCConfigured = "Unknown"
            AutoChangeEnabled = ""
            CheckTime = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            Note = "Configuration check only - does not verify RPC functionality"
        }
        
        try {
            Write-Log "  Checking config for: $($migration.SourceAccountName)"
            
            # Get secret to check RPC configuration
            $secret = Get-TssSecret -TssSession $ssSession -Id $migration.TargetSecretId
            
            # Check if auto-change is enabled (this is the RPC setting)
            # Note: Property name may vary - check Thycotic.SecretServer documentation
            $autoChangeEnabled = $false
            if ($secret.PSObject.Properties['AutoChangeEnabled']) {
                $autoChangeEnabled = $secret.AutoChangeEnabled
            } elseif ($secret.PSObject.Properties['EnableInheritSecretPolicy']) {
                $autoChangeEnabled = $secret.EnableInheritSecretPolicy
            }
            
            $result.AutoChangeEnabled = $autoChangeEnabled
            
            if ($autoChangeEnabled) {
                $result.RPCConfigured = "Yes"
                $rpcConfigured++
            } else {
                $result.RPCConfigured = "No"
                $rpcNotConfigured++
            }
            
        } catch {
            $result.RPCConfigured = "Error"
            $result.AutoChangeEnabled = $_.Exception.Message
            $rpcError++
        }
        
        $rpcResults += $result
    }
    
    $rpcResults | Export-Csv (Join-Path $validationDir "RPCConfigCheck.csv") -NoTypeInformation
    
    Write-Log "RPC Config Check: Configured=$rpcConfigured, Not Configured=$rpcNotConfigured, Errors=$rpcError" $(if ($rpcError -eq 0) { "SUCCESS" } else { "WARN" })
    Write-Log "ACTION REQUIRED: Manually test RPC on sample secrets to verify functionality" "WARN"
}

# ============================================
# FOLDER STRUCTURE VALIDATION
# ============================================

Write-Log "Validating folder structure..."

$folderMappingPath = Join-Path $LoadPath "FolderIdMapping.csv"
$folderValidation = @()

if (Test-Path $folderMappingPath) {
    $folderMapping = Import-Csv $folderMappingPath
    
    foreach ($folder in $folderMapping) {
        $result = [PSCustomObject]@{
            CyberArkSafe = $folder.CyberArkSafe
            SecretServerFolderId = $folder.SecretServerFolderId
            Exists = $false
            SecretCount = 0
        }
        
        try {
            $ssFolder = Get-TssFolder -TssSession $ssSession -Id $folder.SecretServerFolderId -ErrorAction SilentlyContinue
            if ($ssFolder) {
                $result.Exists = $true
                # Count secrets in folder
                $secrets = Search-TssSecret -TssSession $ssSession -FolderId $folder.SecretServerFolderId
                $result.SecretCount = $secrets.Count
            }
        } catch {
            $result.Exists = $false
        }
        
        $folderValidation += $result
    }
    
    $folderValidation | Export-Csv (Join-Path $validationDir "FolderValidation.csv") -NoTypeInformation
    
    $foldersExist = ($folderValidation | Where-Object { $_.Exists }).Count
    Write-Log "Folder Validation: $foldersExist of $($folderMapping.Count) folders verified" "SUCCESS"
}

# ============================================
# GENERATE VALIDATION REPORT
# ============================================

$overallStatus = "PASS"
if ($countValidation.Status -eq "FAIL") { $overallStatus = "FAIL" }
if ($RunHeartbeat -and $hbPassRate -lt 95) { $overallStatus = "WARN" }

$validationReport = @"
================================================================================
                    MIGRATION VALIDATION REPORT
================================================================================
Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
Source: $LoadPath

================================================================================
                         OVERALL STATUS: $overallStatus
================================================================================

COUNT VALIDATION
----------------
Status:         $($countValidation.Status)
Source Count:   $($countValidation.SourceCount)
Migrated:       $($countValidation.SuccessCount)
Failed:         $($countValidation.FailedCount)
Variance:       $($countValidation.Variance) ($($countValidation.VariancePercent)%)

Threshold: <1% variance = PASS, 1-5% = WARN, >5% = FAIL

$(if ($RunHeartbeat) {
@"
HEARTBEAT VALIDATION
--------------------
Status:         $(if ($hbPassRate -ge 95) { "PASS" } elseif ($hbPassRate -ge 80) { "WARN" } else { "FAIL" })
Total Tested:   $($successfulMigrations.Count)
Success:        $hbSuccess
Failed:         $hbFailed
Pending:        $hbPending
Pass Rate:      $hbPassRate%

Threshold: >=95% = PASS, 80-95% = WARN, <80% = FAIL

$(if ($hbFailures.Count -gt 0) {
"Failed Heartbeats (Top 10):
$($hbFailures | Select-Object -First 10 | Format-Table SecretName, HeartbeatStatus -AutoSize | Out-String)"
})
"@
})

$(if ($RunRPC) {
@"
RPC CONFIGURATION CHECK (NOT FUNCTIONAL TEST)
---------------------------------------------
NOTE: This only verifies RPC is configured, NOT that it works!
Sample Size:    $($sample.Count)
RPC Configured: $rpcConfigured
Not Configured: $rpcNotConfigured
Errors:         $rpcError

ACTION REQUIRED: Manually test password rotation on sample secrets
"@
})

FOLDER VALIDATION
-----------------
$(if ($folderValidation) {
"Folders Verified: $foldersExist of $($folderMapping.Count)
$(if ($foldersExist -eq $folderMapping.Count) { "Status: PASS" } else { "Status: WARN - Some folders missing" })"
} else {
"Folder mapping not found - skipped"
})

FILES GENERATED
---------------
- validation_log.txt
$(if ($RunHeartbeat) { "- HeartbeatResults.csv" })
$(if ($hbFailures.Count -gt 0) { "- HeartbeatFailures.csv" })
$(if ($RunRPC) { "- RPCResults.csv" })
$(if ($folderValidation) { "- FolderValidation.csv" })

================================================================================
                              RECOMMENDATIONS
================================================================================
$(if ($countValidation.Status -ne "PASS") {
"- CRITICAL: Review failed migrations in FailedMigrations.csv
- Resolve issues and retry failed secrets"
})
$(if ($RunHeartbeat -and $hbPassRate -lt 95) {
"- Review HeartbeatFailures.csv for connectivity issues
- Verify target system credentials are correct
- Check network connectivity to target systems"
})
$(if ($RunRPC -and $rpcNotConfigured -gt 0) {
"- RPC not configured on $rpcNotConfigured secrets in sample
- Configure password changers for these secrets if rotation is required
- IMPORTANT: Manually test RPC on sample secrets to verify it actually works"
})
$(if ($overallStatus -eq "PASS") {
"- Validation PASSED - proceed with parallel running period
- Monitor daily during parallel running
- Plan cutover after 2-4 weeks of stable operation"
})
================================================================================
"@

$validationReport | Out-File (Join-Path $validationDir "Validation_Report.txt")
Write-Host $validationReport

# ============================================
# CLEANUP
# ============================================

Write-Log "Closing Secret Server session..."
Close-TssSession -TssSession $ssSession -ErrorAction SilentlyContinue

Write-Log "Validation pipeline complete!" "SUCCESS"

# Return validation status for automation
return [PSCustomObject]@{
    OverallStatus = $overallStatus
    CountStatus = $countValidation.Status
    HeartbeatPassRate = if ($RunHeartbeat) { $hbPassRate } else { $null }
    RPCPassRate = if ($RunRPC) { $rpcPassRate } else { $null }
    ReportPath = (Join-Path $validationDir "Validation_Report.txt")
}
