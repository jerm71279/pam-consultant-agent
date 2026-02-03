# PAM Migration Scripts - Limitations & Requirements

## IMPORTANT: READ BEFORE USE

These scripts are **functional templates** that demonstrate the migration approach. They require testing and customization before production use.

---

## What These Scripts Actually Do

### discovery_pipeline.ps1
| Feature | Status | Notes |
|---------|--------|-------|
| Export Safes | ✅ Implemented | Uses Get-PASSafe |
| Export Accounts | ✅ Implemented | Metadata only, no passwords |
| Export Permissions | ✅ Implemented | Uses Get-PASSafeMember |
| Export Platforms | ✅ Implemented | Uses Get-PASPlatform |
| NHI Classification | ✅ Implemented | Heuristic scoring based on naming patterns |
| CCP Code Scan | ⚠️ Partial | Requires separate Python script in path |

### transform_pipeline.ps1
| Feature | Status | Notes |
|---------|--------|-------|
| Safe → Folder mapping | ✅ Implemented | Creates mapping CSV |
| Platform → Template mapping | ✅ Implemented | Hardcoded defaults, may need customization |
| Permission translation | ✅ Implemented | Maps 15 CyberArk perms to 4 SS roles |
| Wave assignment | ✅ Implemented | Based on NHI classification |

### load_pipeline.ps1
| Feature | Status | Notes |
|---------|--------|-------|
| Create folders | ✅ Implemented | Uses New-TssFolder |
| Extract passwords | ✅ Implemented | Uses Get-PASAccountPassword |
| Create secrets | ✅ Implemented | Uses New-TssSecret |
| Apply permissions | ❌ NOT IMPLEMENTED | Exports CSV for manual application |
| Batch processing | ✅ Implemented | Configurable batch size |
| Dry run mode | ✅ Implemented | Simulates without changes |

### validation_pipeline.ps1
| Feature | Status | Notes |
|---------|--------|-------|
| Count comparison | ✅ Implemented | Compares source vs target counts |
| Heartbeat testing | ⚠️ Partial | Triggers heartbeat, API property names unverified |
| RPC testing | ❌ NOT IMPLEMENTED | Only checks if configured, doesn't test functionality |
| Folder validation | ✅ Implemented | Verifies folders exist |

---

## Known Limitations

### 1. Permission Migration NOT Automated
The Thycotic.SecretServer PowerShell module does not include cmdlets for managing folder permissions. After running load_pipeline.ps1:
- Review `PermissionsToApply.csv`
- Apply permissions manually via Secret Server Web UI
- Or use Secret Server REST API directly

### 2. RPC Not Actually Tested
The `-RunRPC` flag only checks if password rotation is **configured**, not if it **works**. You must:
- Manually trigger password change on test secrets
- Verify password changed on target system
- Verify Secret Server stored new password

### 3. API Property Names Unverified
Scripts assume specific property names from Thycotic.SecretServer module:
- `$stub.SetFieldValue()` - may need adjustment
- `$secret.LastHeartBeatStatus` - property name unverified
- `$secret.AutoChangeEnabled` - property name unverified

Test with actual module before production use.

### 4. Template Field Mapping May Need Adjustment
The load script maps fields based on template name patterns:
```powershell
switch -Regex ($secret.TemplateName) {
    "Windows|Active Directory" { ... }
    "Unix|SSH" { ... }
}
```
Your Secret Server templates may have different field names.

### 5. No Retry Logic
Failed migrations must be manually retried. The `-RetryFailed` flag mentioned in reports is not implemented.

### 6. CyberArk API Pagination
For environments with >1000 accounts, the psPAS cmdlets may need pagination. Large environments should test with subset first.

---

## Prerequisites

### PowerShell Modules
```powershell
# CyberArk
Install-Module -Name psPAS -Scope CurrentUser

# Secret Server  
Install-Module -Name Thycotic.SecretServer -Scope CurrentUser
```

### Required Permissions

**CyberArk:**
- List Safes
- List Accounts
- List Safe Members
- Retrieve Passwords (for load phase)
- Reason required for password retrieval

**Secret Server:**
- Create Folders
- Create Secrets
- Administer Folders (for permissions - manual step)

---

## Testing Checklist

Before production use:

- [ ] Test discovery against non-production CyberArk (if available)
- [ ] Verify psPAS cmdlet output matches expected format
- [ ] Test transform with sample data
- [ ] Verify Secret Server template IDs match your environment
- [ ] Test load in dry-run mode first
- [ ] Test load with 5-10 secrets before full migration
- [ ] Verify `$stub.SetFieldValue()` works with your templates
- [ ] Manually verify created secrets have correct values
- [ ] Manually test heartbeat on created secrets
- [ ] Manually test password rotation on test secrets
- [ ] Apply permissions manually and verify access

---

## What's NOT Included

1. **Rollback scripts** - No automated way to undo migration
2. **Parallel running monitoring** - No dashboard or alerting
3. **Application integration migration** - CCP code converter is separate
4. **EPM migration** - Endpoint agents not covered by these scripts
5. **Session recording migration** - PSM recordings not migrated
6. **Audit log export** - CyberArk audit logs not exported

---

## Recommended Approach

1. **Discovery** - Run against production CyberArk (read-only)
2. **Transform** - Review outputs, adjust mappings as needed
3. **Test Load** - Use dry-run mode, then migrate 5-10 test secrets
4. **Verify** - Manually check created secrets
5. **Pilot Wave** - Migrate Wave 1 (low-risk accounts)
6. **Manual Steps** - Apply permissions, configure RPC
7. **Validate** - Run validation, manually test RPC
8. **Continue** - Proceed with additional waves

---

## Support

These scripts are provided as templates. For production migrations:
- Test thoroughly in non-production environment
- Verify all API calls against current module documentation
- Plan for manual steps (permissions, RPC testing)
- Have rollback plan (manual re-creation in CyberArk if needed)
