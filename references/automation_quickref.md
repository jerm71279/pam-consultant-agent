# PAM Migration Automation Quick Reference

## ⚠️ IMPORTANT: Read LIMITATIONS.md First

These scripts are **functional templates** requiring testing before production use.

**Key Limitations:**
- Permission migration is NOT automated (exports CSV for manual application)
- RPC validation only checks configuration, doesn't test functionality
- API property names are assumptions - verify against actual modules
- No retry logic for failed migrations

---

## Pipeline Overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                      PAM MIGRATION PIPELINE                                  │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│   ┌──────────────┐    ┌──────────────┐    ┌──────────────┐    ┌──────────┐ │
│   │  DISCOVERY   │───▶│  TRANSFORM   │───▶│    LOAD      │───▶│ VALIDATE │ │
│   │  [Automated] │    │  [Automated] │    │  [Partial]   │    │ [Partial]│ │
│   │              │    │              │    │              │    │          │ │
│   │ ✅ Safes     │    │ ✅ Folders   │    │ ✅ Folders   │    │ ✅ Count │ │
│   │ ✅ Accounts  │    │ ✅ Templates │    │ ✅ Secrets   │    │ ⚠️ HB    │ │
│   │ ✅ Perms     │    │ ✅ Perms     │    │ ❌ Perms*    │    │ ❌ RPC*  │ │
│   │ ✅ NHI       │    │ ✅ Waves     │    │              │    │          │ │
│   └──────────────┘    └──────────────┘    └──────────────┘    └──────────┘ │
│                                                  │                          │
│                                                  ▼                          │
│                                    ┌─────────────────────────┐             │
│                                    │   MANUAL STEPS REQUIRED │             │
│                                    │   • Apply permissions   │             │
│                                    │   • Test RPC manually   │             │
│                                    │   • Verify heartbeats   │             │
│                                    └─────────────────────────┘             │
│                                                                              │
│   * Permissions exported to CSV for manual application                      │
│   * RPC only checks config, doesn't test functionality                      │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Quick Start

### 1. Initialize Project
```powershell
./migration_orchestrator.ps1 -Mode Init
```
Creates `migration_config.json` with your CyberArk and Secret Server URLs.

### 2. Run Discovery
```powershell
./migration_orchestrator.ps1 -Mode Discovery -ConfigFile ./migration_config.json
```
Exports all Safes, Accounts, Permissions, Platforms, and NHI analysis.

### 3. Run Transform
```powershell
./migration_orchestrator.ps1 -Mode Transform -ConfigFile ./migration_config.json
```
Converts CyberArk structures to Secret Server format with wave assignments.

### 4. Run Load (Per Wave)
```powershell
./migration_orchestrator.ps1 -Mode Load -ConfigFile ./migration_config.json -Wave 1
./migration_orchestrator.ps1 -Mode Load -ConfigFile ./migration_config.json -Wave 2
# ... repeat for each wave
```
Creates folders, extracts passwords, creates secrets in Secret Server.

### 5. Run Validation
```powershell
./migration_orchestrator.ps1 -Mode Validate -ConfigFile ./migration_config.json
```
Runs count comparison, heartbeat tests, and generates validation report.

### Full Pipeline (Automated)
```powershell
./migration_orchestrator.ps1 -Mode Full -ConfigFile ./migration_config.json -SkipCheckpoints
```
Runs all phases with automatic checkpoint approval (use for testing only).

---

## Individual Script Usage

### discovery_pipeline.ps1
```powershell
./discovery_pipeline.ps1 `
    -PVWAUrl "https://pvwa.company.com" `
    -AuthType LDAP `
    -OutputPath "./exports" `
    -IncludeNHIAnalysis
```

**Outputs:**
- `Safes.csv` - All CyberArk Safes
- `Accounts.csv` - All accounts (metadata only)
- `SafeMembers.csv` - All permissions
- `Platforms.csv` - Platform definitions
- `NHI_Analysis.csv` - Non-human identity classification
- `Summary_Report.txt` - Environment overview

---

### transform_pipeline.ps1
```powershell
./transform_pipeline.ps1 `
    -InputPath "./exports/20260203_120000" `
    -OutputPath "./transformed"
```

**Outputs:**
- `TemplateMapping.csv` - Platform to Secret Template mapping
- `FolderMapping.csv` - Safe to Folder mapping
- `TransformedPermissions.csv` - Permissions with SS roles
- `TransformedSecrets.csv` - Secrets ready for load
- `WaveAssignments.csv` - Wave distribution summary
- `Wave_12.csv`, `Wave_34.csv`, etc. - Per-wave secret lists

---

### load_pipeline.ps1
```powershell
./load_pipeline.ps1 `
    -TransformPath "./transformed/20260203_130000" `
    -CyberArkUrl "https://pvwa.company.com" `
    -SecretServerUrl "https://ss.company.com" `
    -Wave 1 `
    -BatchSize 100
```

**Options:**
- `-DryRun` - Simulate without making changes
- `-Wave all` - Load all waves at once

**Outputs:**
- `MigrationResults.csv` - All migration attempts with status
- `FailedMigrations.csv` - Failed items for retry
- `FolderIdMapping.csv` - CyberArk Safe to SS Folder ID
- `Load_Report.txt` - Summary report

---

### validation_pipeline.ps1
```powershell
./validation_pipeline.ps1 `
    -LoadPath "./transformed/20260203_130000/load_20260203_140000" `
    -SecretServerUrl "https://ss.company.com" `
    -RunHeartbeat `
    -RunRPC `
    -RPCSampleSize 10
```

**Outputs:**
- `HeartbeatResults.csv` - Heartbeat status per secret
- `HeartbeatFailures.csv` - Failed heartbeats
- `RPCResults.csv` - RPC configuration status
- `FolderValidation.csv` - Folder verification
- `Validation_Report.txt` - Overall validation summary

---

## Wave Strategy

| Wave | Contents | Risk | Timing |
|------|----------|------|--------|
| 1 | Low-risk human users | Low | Week 1-2 |
| 2 | Standard human users | Low | Week 3-4 |
| 3 | Low-frequency service accounts | Medium | Week 5-6 |
| 4 | High-frequency NHI, scheduled tasks | High | Week 7-8 |
| 5 | CCP/AAM integrations | Critical | Week 9-12 |

---

## Validation Thresholds

| Metric | PASS | WARN | FAIL |
|--------|------|------|------|
| Count Variance | <1% | 1-5% | >5% |
| Heartbeat Rate | ≥95% | 80-95% | <80% |
| RPC Enabled | ≥90% | 70-90% | <70% |

---

## Troubleshooting

### Discovery Fails to Connect
```
ERROR: Failed to connect to CyberArk
```
- Verify PVWA URL is correct
- Check credentials have API access
- Ensure network connectivity to PVWA

### Transform Shows Unmapped Platforms
```
WARNING: Unmapped platforms found
```
- Review `TemplateMapping.csv`
- Create custom Secret Server templates if needed
- Update mapping and re-run transform

### Load Password Extraction Fails
```
ERROR: Failed to extract password
```
- Verify account exists in CyberArk
- Check user has "Retrieve" permission
- Ensure account is not locked

### Heartbeat Failures After Migration
```
HeartbeatStatus: Failed
```
- Verify target system is reachable from Secret Server
- Check Distributed Engine connectivity
- Verify password was migrated correctly
- Check Secret Server RPC configuration

---

## File Locations

```
pam_migration/
├── migration_config.json      # Project configuration
├── exports/
│   └── 20260203_120000/       # Discovery outputs
│       ├── Safes.csv
│       ├── Accounts.csv
│       └── ...
├── transformed/
│   └── 20260203_130000/       # Transform outputs
│       ├── TransformedSecrets.csv
│       ├── load_20260203_140000/  # Load outputs
│       │   ├── MigrationResults.csv
│       │   └── validation_20260203_150000/  # Validation
│       │       └── Validation_Report.txt
```

---

## Required PowerShell Modules

```powershell
# CyberArk
Install-Module -Name psPAS -Scope CurrentUser

# Secret Server
Install-Module -Name Thycotic.SecretServer -Scope CurrentUser
```

---

## Support

For issues or customization:
1. Review log files in each output directory
2. Check `*_Report.txt` for detailed status
3. Export `FailedMigrations.csv` for retry analysis
