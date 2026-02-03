# Enhanced ETL Migration Methodology v2.0

## Overview

This methodology addresses five critical bottlenecks in PAM migrations:

1. **NHI Complexity** - Non-human identities are highest risk
2. **Integration Rework** - CCP/AAM requires code changes
3. **Permission Granularity** - 15 CyberArk → 4 Secret Server permissions
4. **Scalability** - Large environments need batching
5. **Compliance** - Audit trails and recordings must be preserved

## Phase 1: Pre-Migration (Months 1-2)

### Week 1-2: Environment Assessment

```powershell
# Connect to CyberArk
New-PASSession -BaseURI $cyberArkUrl -Credential $cred -Type LDAP

# Environment sizing
$safes = Get-PASSafe
$accounts = Get-PASAccount
$platforms = Get-PASPlatform

Write-Host "Environment Assessment:"
Write-Host "  Safes: $($safes.Count)"
Write-Host "  Accounts: $($accounts.Count)"
Write-Host "  Platforms: $($platforms.Count)"
```

### Week 3-4: Integration Mapping

1. Identify all CCP/AAM applications
2. Scan codebases for CyberArk patterns
3. Document application owners
4. Classify by risk and frequency

### Week 5-8: Infrastructure Deployment

1. Deploy Secret Server (on-prem or cloud)
2. Configure SQL Server
3. Deploy Distributed Engines for remote sites
4. Configure AD integration
5. Validate backup strategy

## Phase 2: ETL Extract (Month 3)

### Extract Safes
```powershell
$extractPath = 'C:\PAM_Migration\Extracts'
New-Item -Path $extractPath -ItemType Directory -Force

$safes = Get-PASSafe
$safes | Export-Csv "$extractPath\Safes.csv" -NoTypeInformation
```

### Extract Accounts (Metadata Only)
```powershell
$accounts = Get-PASAccount
$accounts | Export-Csv "$extractPath\Accounts.csv" -NoTypeInformation
```

### Extract Permissions
```powershell
$allMembers = @()
foreach ($safe in $safes) {
    $members = Get-PASSafeMember -SafeName $safe.SafeName
    foreach ($m in $members) {
        $allMembers += [PSCustomObject]@{
            SafeName = $safe.SafeName
            MemberName = $m.MemberName
            MemberType = $m.MemberType
            UseAccounts = $m.UseAccounts
            RetrieveAccounts = $m.RetrieveAccounts
            ListAccounts = $m.ListAccounts
            AddAccounts = $m.AddAccounts
            UpdateAccountContent = $m.UpdateAccountContent
            ManageSafe = $m.ManageSafe
            ManageSafeMembers = $m.ManageSafeMembers
        }
    }
}
$allMembers | Export-Csv "$extractPath\SafeMembers.csv" -NoTypeInformation
```

### Extract Platforms
```powershell
$platforms = Get-PASPlatform
$platforms | Export-Csv "$extractPath\Platforms.csv" -NoTypeInformation
```

## Phase 3: ETL Transform (Months 3-4)

### Create Folder Structure
```powershell
$session = New-TssSession -SecretServer $ssUrl -Credential $ssCred

$rootFolder = New-TssFolder -TssSession $session `
    -FolderName 'Migrated_CyberArk' -ParentFolderId 1

$folderMapping = @{}
foreach ($safe in $safes) {
    $folder = New-TssFolder -TssSession $session `
        -FolderName $safe.SafeName `
        -ParentFolderId $rootFolder.Id
    $folderMapping[$safe.SafeName] = $folder.Id
}
$folderMapping | ConvertTo-Json | Out-File "$transformPath\FolderMapping.json"
```

### Platform to Template Mapping
```powershell
$templateMapping = @{
    'WinServerLocal' = 6001  # Windows Account
    'WinDomain'      = 6003  # AD Account
    'UnixSSH'        = 6007  # Unix SSH
    'Oracle'         = 6020  # Oracle
    'MSSql'          = 6021  # SQL Server
}
```

### Permission Translation
```powershell
function Convert-CyberArkPermission {
    param($member)
    if ($member.ManageSafe -eq 'True') { return 'Owner' }
    if ($member.UpdateAccountContent -eq 'True') { return 'Edit' }
    if ($member.RetrieveAccounts -eq 'True') { return 'View' }
    return 'List'
}
```

## Phase 4: ETL Load (Months 5-6)

### CRITICAL: Change Freeze
```powershell
$freezeDate = Get-Date
Write-Host '========================================'
Write-Host ' CHANGE FREEZE IN EFFECT' -ForegroundColor Red
Write-Host ' No password changes in CyberArk'
Write-Host " Started: $freezeDate"
Write-Host '========================================'
```

### Load Secrets with Passwords
```powershell
$results = @()
foreach ($secret in $transformedSecrets) {
    try {
        # Get password from CyberArk
        $pw = Get-PASAccountPassword -AccountID $secret.SourceId `
            -Reason 'PAM Migration'
        
        # Create secret in Secret Server
        $stub = Get-TssSecretStub -TssSession $session `
            -SecretTemplateId $secret.TemplateId `
            -FolderId $secret.FolderId
        
        $stub.Name = $secret.SecretName
        $stub.SetFieldValue('Machine', $secret.Machine)
        $stub.SetFieldValue('Username', $secret.Username)
        $stub.SetFieldValue('Password', $pw.Password)
        
        $newSecret = New-TssSecret -TssSession $session -SecretStub $stub
        
        $results += [PSCustomObject]@{
            SourceId = $secret.SourceId
            SecretName = $secret.SecretName
            NewSecretId = $newSecret.Id
            Status = 'Success'
        }
    } catch {
        $results += [PSCustomObject]@{
            SourceId = $secret.SourceId
            SecretName = $secret.SecretName
            NewSecretId = ''
            Status = 'Failed'
            Error = $_.Exception.Message
        }
    }
}
$results | Export-Csv "$logPath\LoadResults.csv" -NoTypeInformation
```

## Phase 5: Validation (Month 6)

### Count Validation
```powershell
$sourceCount = $secrets.Count
$targetCount = ($results | Where-Object Status -eq 'Success').Count
$variance = [math]::Round((($sourceCount - $targetCount) / $sourceCount) * 100, 2)

Write-Host "Count Validation: $variance% variance"
if ($variance -lt 1) { Write-Host 'PASS' -ForegroundColor Green }
else { Write-Host 'FAIL - Investigate' -ForegroundColor Red }
```

### Heartbeat Validation
```powershell
$heartbeatResults = @()
$successLoads = $results | Where-Object Status -eq 'Success'

foreach ($load in $successLoads) {
    Start-TssSecretHeartbeat -TssSession $session -Id $load.NewSecretId
    Start-Sleep -Milliseconds 500
    
    $secret = Get-TssSecret -TssSession $session -Id $load.NewSecretId
    $heartbeatResults += [PSCustomObject]@{
        SecretId = $load.NewSecretId
        SecretName = $load.SecretName
        Status = $secret.LastHeartBeatStatus
    }
}

$hbPass = ($heartbeatResults | Where-Object Status -eq 'Success').Count
$hbFail = ($heartbeatResults | Where-Object Status -ne 'Success').Count
Write-Host "Heartbeat: $hbPass passed, $hbFail failed"
```

## Phase 6: Parallel Running (2-4 Weeks)

### Daily Monitoring
```powershell
$date = Get-Date -Format 'yyyy-MM-dd'
$allSecrets = Search-TssSecret -TssSession $session
$failed = $allSecrets | Where-Object LastHeartBeatStatus -eq 'Failed'

$report = @"
DAILY STATUS - $date
====================
Total Secrets: $($allSecrets.Count)
Failed Heartbeats: $($failed.Count)
"@
$report | Out-File "$logPath\Daily_$date.txt"
```

## Phase 7: Cutover (Months 7-8)

### Pre-Cutover Checklist
- [ ] Validation report approved
- [ ] Parallel period completed (2-4 weeks minimum)
- [ ] Stakeholder sign-off
- [ ] Rollback plan documented
- [ ] User communication sent

### Archive CyberArk Data
```powershell
# Archive PSM recordings
$recordings = Get-PASPSMRecording -Limit 1000
foreach ($rec in $recordings) {
    Export-PASPSMRecording -RecordingID $rec.RecordingID `
        -Path "$archivePath\$($rec.RecordingID).avi"
}

# Export audit logs (run EVD utility on Vault server)
# EVD.exe /LogNumOfDays=365 /OutputPath=C:\AuditExport
```

### Disable CyberArk Access
1. Disable LDAP integration
2. Remove end-user Safe permissions
3. Retain admin access for historical queries
4. Document decommission date

## Wave-Based Migration Strategy

| Wave | Contents | Risk | Duration |
|------|----------|------|----------|
| 1 | Non-critical human users | Low | Week 1-2 |
| 2 | Critical human users | Low | Week 3-4 |
| 3 | Low-frequency service accounts | Medium | Week 5-6 |
| 4 | High-frequency NHI, scheduled tasks | High | Week 7-8 |
| 5 | CCP/AAM integrations | Critical | Week 9-12 |

## Rollback Procedure

If critical issues during migration:

1. **Stop** new secret creation in Secret Server
2. **Re-enable** CyberArk user access
3. **Revert** DNS/URL changes
4. **Document** issues encountered
5. **Plan** remediation before retry
