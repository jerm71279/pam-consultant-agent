# PAM Gap Analysis & Remediation Guide

## Overview

This guide provides structured remediation recommendations based on assessment findings. Each gap maps to:
1. Business risk
2. Regulatory impact
3. Remediation options (quick wins vs strategic)
4. Effort estimation
5. Vendor-agnostic implementation guidance

---

## Domain 1: Privileged Account Discovery & Inventory

### Gap: No Automated Discovery (D1.1 = L1)

**Risk**: Unknown privileged accounts = unmanaged attack surface
**Regulatory Impact**: NIST AC-2, CIS 5.1, PCI 8.2.1, ISO A.9.2.1

**Remediation Options**:

| Option | Effort | Timeline | Description |
|--------|--------|----------|-------------|
| Quick Win | Low | 1-2 weeks | PowerShell/script-based discovery of local admins, AD privileged groups |
| Tactical | Medium | 1-2 months | Deploy PAM vendor discovery module |
| Strategic | High | 3-6 months | Continuous discovery with auto-onboarding |

**Implementation Guidance**:
```powershell
# Quick Win: Discover local admins across Windows servers
$servers = Get-ADComputer -Filter {OperatingSystem -like "*Server*"} | Select -Expand Name
foreach ($server in $servers) {
    Invoke-Command -ComputerName $server -ScriptBlock {
        Get-LocalGroupMember -Group "Administrators"
    }
}

# Quick Win: Discover AD privileged group members
$privGroups = @("Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators")
foreach ($group in $privGroups) {
    Get-ADGroupMember -Identity $group -Recursive | Select Name, ObjectClass
}
```

### Gap: Service Account Inventory Incomplete (D1.2 = L1)

**Risk**: Unknown service accounts can't be rotated or monitored
**Regulatory Impact**: NIST AC-2, CIS 5.5, PCI 7.2.6, SOC2 CC6.1

**Remediation Options**:

| Option | Effort | Timeline | Description |
|--------|--------|----------|-------------|
| Quick Win | Low | 1 week | Query AD for accounts with "ServicePrincipalName" or "Service" in description |
| Tactical | Medium | 2-4 weeks | Audit Windows Services, Scheduled Tasks, IIS App Pools |
| Strategic | High | 2-3 months | Implement NHI discovery framework with risk classification |

**Implementation Guidance**:
```powershell
# Find accounts with SPNs (likely service accounts)
Get-ADUser -Filter {ServicePrincipalName -like "*"} -Properties ServicePrincipalName

# Find Windows service accounts
Get-WmiObject Win32_Service | Select Name, StartName | Where {$_.StartName -notlike "LocalSystem" -and $_.StartName -notlike "NT AUTHORITY*"}

# Find Scheduled Task accounts
Get-ScheduledTask | ForEach {
    [PSCustomObject]@{
        TaskName = $_.TaskName
        Principal = $_.Principal.UserId
    }
}
```

---

## Domain 2: Credential Vaulting & Protection

### Gap: Credentials Not Centrally Vaulted (D2.1 = L1)

**Risk**: Credentials stored in scripts, config files, spreadsheets = breach waiting to happen
**Regulatory Impact**: NIST AC-6(5), CIS 5.6, PCI 8.2.2, HIPAA 312(a)(2)(iv), SOC2 CC6.6

**Remediation Options**:

| Option | Effort | Timeline | Description |
|--------|--------|----------|-------------|
| Quick Win | Low | 1-2 weeks | Identify and remove hardcoded credentials from scripts |
| Tactical | Medium | 1-3 months | Deploy PAM vault, onboard high-risk accounts first |
| Strategic | High | 6-12 months | 100% credential vaulting with automated rotation |

**Priority Onboarding Order**:
1. Domain Admin / Enterprise Admin accounts
2. Database admin accounts (SA, root)
3. Cloud admin accounts (AWS root, Azure Global Admin)
4. Application service accounts with broad access
5. Network device admin accounts
6. All remaining privileged accounts

### Gap: No Encryption at Rest (D2.2 = L1)

**Risk**: Vault compromise exposes all credentials
**Regulatory Impact**: NIST IA-5, PCI 8.3.2, HIPAA 312(a)(2)(iv)

**Remediation Options**:

| Option | Effort | Timeline | Description |
|--------|--------|----------|-------------|
| Quick Win | Low | 1 day | Verify current PAM encryption settings |
| Tactical | Medium | 1-2 weeks | Enable AES-256 encryption if not already |
| Strategic | High | 1-3 months | Implement HSM-backed encryption keys |

---

## Domain 3: Password Management & Rotation

### Gap: No Automated Rotation (D3.1 = L1)

**Risk**: Static passwords can be compromised and used indefinitely
**Regulatory Impact**: NIST IA-5(1), PCI 8.3.9, HIPAA 308(a)(5)(ii)(D), SOC2 CC6.3

**Remediation Options**:

| Option | Effort | Timeline | Description |
|--------|--------|----------|-------------|
| Quick Win | Low | 1-2 weeks | Enable rotation for 10-20 highest-risk accounts |
| Tactical | Medium | 1-2 months | Configure rotation for all human admin accounts |
| Strategic | High | 3-6 months | Full rotation including service accounts with dependency mapping |

**Rotation Frequency Recommendations**:
| Account Type | Recommended Interval | Rationale |
|--------------|---------------------|-----------|
| Domain Admin | 30 days | Highest risk |
| Database Admin | 60 days | High risk, app impact |
| Service Account | 90 days | Requires coordination |
| Break-glass | After each use | Emergency access |
| Vendor/Third-party | 30 days | External exposure |

### Gap: Passwords Not Verified (D3.5 = L1)

**Risk**: Passwords may be out of sync with target systems
**Regulatory Impact**: Operational risk, not directly regulated but critical

**Remediation Options**:

| Option | Effort | Timeline | Description |
|--------|--------|----------|-------------|
| Quick Win | Low | 1 day | Run manual heartbeat/verify on all accounts |
| Tactical | Medium | 1 week | Enable scheduled heartbeat (daily) |
| Strategic | High | 2-4 weeks | Continuous heartbeat with alerting on failures |

---

## Domain 4: Access Control & Least Privilege

### Gap: No Role-Based Access Control (D4.1 = L1)

**Risk**: Over-privileged users, access sprawl
**Regulatory Impact**: NIST AC-3, AC-6, CIS 6.7, PCI 7.2.1, HIPAA 312(a)(1), SOC2 CC6.1, ISO A.9.2.3

**Remediation Options**:

| Option | Effort | Timeline | Description |
|--------|--------|----------|-------------|
| Quick Win | Low | 1-2 weeks | Define 3-5 basic roles (Admin, Operator, Auditor, User) |
| Tactical | Medium | 1-2 months | Map users to roles, remove direct permissions |
| Strategic | High | 3-6 months | Fine-grained RBAC with attribute-based policies |

**Recommended Role Structure**:
| Role | Capabilities | Use Case |
|------|--------------|----------|
| PAM Admin | Full control | PAM team only |
| Safe Owner | Manage specific safe/folder | Application owners |
| Power User | Retrieve + rotate | Operations teams |
| User | Retrieve only | Developers, analysts |
| Auditor | View logs, no retrieve | Compliance team |

### Gap: No Just-in-Time Access (D4.2 = L1)

**Risk**: Standing privileges increase blast radius of compromise
**Regulatory Impact**: NIST AC-2(11), Zero Trust principles

**Remediation Options**:

| Option | Effort | Timeline | Description |
|--------|--------|----------|-------------|
| Quick Win | Low | 1-2 weeks | Implement checkout/checkin with time limits |
| Tactical | Medium | 1-2 months | Add approval workflows for sensitive accounts |
| Strategic | High | 3-6 months | Full JIT with automatic privilege elevation/removal |

---

## Domain 5: Session Management & Monitoring

### Gap: No Session Isolation (D5.1 = L1)

**Risk**: Credentials exposed on admin workstations, pass-the-hash attacks
**Regulatory Impact**: NIST AC-12, AC-17, HIPAA 312(a)(2)(iii)

**Remediation Options**:

| Option | Effort | Timeline | Description |
|--------|--------|----------|-------------|
| Quick Win | Low | 1-2 weeks | Deploy jump server with credential injection |
| Tactical | Medium | 1-2 months | Route all privileged sessions through PAM |
| Strategic | High | 3-6 months | Full session isolation with recording |

### Gap: No Session Recording (D5.2 = L1)

**Risk**: No forensic evidence of privileged activity
**Regulatory Impact**: NIST AU-10, SOC2 CC7.2

**Remediation Options**:

| Option | Effort | Timeline | Description |
|--------|--------|----------|-------------|
| Quick Win | Low | 1 week | Enable recording for Domain Admin sessions |
| Tactical | Medium | 1-2 months | Enable for all Tier 0/1 assets |
| Strategic | High | 3-6 months | Record all privileged sessions, implement retention policy |

---

## Domain 6: Multi-Factor Authentication

### Gap: No MFA for Vault Access (D6.1 = L1)

**Risk**: Single-factor auth = credential theft leads to vault compromise
**Regulatory Impact**: NIST IA-2(1), CIS 6.5, PCI 8.3.1, 8.4, HIPAA 312(d), ISO A.9.4.2

**Remediation Options**:

| Option | Effort | Timeline | Description |
|--------|--------|----------|-------------|
| Quick Win | Low | 1-2 weeks | Enable MFA for PAM admin accounts |
| Tactical | Medium | 2-4 weeks | Enable MFA for all PAM users |
| Strategic | High | 1-2 months | Phishing-resistant MFA (FIDO2) |

**MFA Method Strength Ranking**:
1. FIDO2/WebAuthn (strongest - phishing-resistant)
2. Hardware token (YubiKey OTP)
3. Authenticator app (TOTP/Push)
4. SMS/Voice (weakest - SIM swap vulnerable)

### Gap: No MFA for Privileged Sessions (D6.2 = L1)

**Risk**: Compromised session can be hijacked
**Regulatory Impact**: NIST IA-2(1), CIS 6.4, PCI 8.3.4

**Remediation Options**:

| Option | Effort | Timeline | Description |
|--------|--------|----------|-------------|
| Quick Win | Low | 1 week | Enable step-up auth for sensitive targets |
| Tactical | Medium | 2-4 weeks | MFA for all RDP/SSH sessions |
| Strategic | High | 1-2 months | Context-aware MFA (location, device, risk score) |

---

## Domain 7: Audit & Compliance

### Gap: No SIEM Integration (D7.3 = L1)

**Risk**: Privileged activity not correlated with security events
**Regulatory Impact**: NIST AU-6, CIS 8.9, PCI 10.4, SOC2 CC7.1

**Remediation Options**:

| Option | Effort | Timeline | Description |
|--------|--------|----------|-------------|
| Quick Win | Low | 1 week | Forward logs via syslog to SIEM |
| Tactical | Medium | 2-4 weeks | Configure correlation rules for PAM events |
| Strategic | High | 1-2 months | Build PAM-specific dashboards and alerting |

**Key Events to Forward**:
| Event | Priority | Alert Threshold |
|-------|----------|-----------------|
| Failed login | High | 5 in 10 minutes |
| Password retrieval (off-hours) | Medium | Any |
| Rotation failure | High | Any |
| Admin account creation | Critical | Any |
| Bulk export | Critical | Any |
| Session termination (forced) | High | Any |

---

## Domain 8: Threat Detection & Response

### Gap: No Behavioral Analytics (D8.1 = L1)

**Risk**: Anomalous privileged activity goes undetected
**Regulatory Impact**: NIST AC-2(12), CIS 8.11, PCI 10.4, HIPAA 308(a)(1)(ii)(D), SOC2 CC7.3

**Remediation Options**:

| Option | Effort | Timeline | Description |
|--------|--------|----------|-------------|
| Quick Win | Low | 1-2 weeks | Create basic SIEM rules for privileged anomalies |
| Tactical | Medium | 1-2 months | Enable PAM vendor's analytics features |
| Strategic | High | 3-6 months | ML-based behavioral analytics with UEBA |

**Basic Detection Rules**:
| Rule | Condition | Action |
|------|-----------|--------|
| Off-hours access | Retrieval outside 8am-6pm | Alert |
| Geographic anomaly | Access from new location | Alert + MFA |
| Velocity anomaly | >10 retrievals in 5 min | Alert + Block |
| Failed rotation spike | >3 failures for same account | Alert |
| First-time access | User accessing new safe | Log |

---

## Domain 9: Endpoint Privilege Management

### Gap: Users Have Local Admin (D9.1 = L1)

**Risk**: Malware can elevate, lateral movement enabled
**Regulatory Impact**: NIST AC-6(2), ISO A.9.4.4

**Remediation Options**:

| Option | Effort | Timeline | Description |
|--------|--------|----------|-------------|
| Quick Win | Low | 1-2 weeks | Audit who has local admin and why |
| Tactical | Medium | 1-3 months | Remove local admin, implement elevation policies |
| Strategic | High | 6-12 months | Full EPM deployment with application control |

**Local Admin Removal Approach**:
1. Discovery: Identify all users with local admin
2. Justification: Document why each user needs admin
3. Elevation Policies: Create policies for justified use cases
4. Communication: Notify users of change
5. Removal: Remove local admin rights
6. Support: Handle exceptions through elevation requests

---

## Domain 10: Cloud & DevOps Integration

### Gap: Hardcoded Secrets in Code (D10.2 = L1)

**Risk**: Secrets exposed in source control, CI/CD logs
**Regulatory Impact**: ISO A.9.4.5, general security best practice

**Remediation Options**:

| Option | Effort | Timeline | Description |
|--------|--------|----------|-------------|
| Quick Win | Low | 1 week | Scan repos for exposed secrets |
| Tactical | Medium | 2-4 weeks | Implement vault integration in CI/CD |
| Strategic | High | 2-3 months | Dynamic secrets with automatic rotation |

**Secrets Scanning Tools**:
- git-secrets (AWS)
- truffleHog
- Gitleaks
- GitHub Secret Scanning

**CI/CD Integration Pattern**:
```yaml
# Example: GitHub Actions with Secret Server
- name: Retrieve Database Password
  id: get-secret
  uses: thycotic/secret-server-action@v1
  with:
    secret-id: 12345
    server-url: ${{ secrets.SS_URL }}
    client-id: ${{ secrets.SS_CLIENT_ID }}
    client-secret: ${{ secrets.SS_CLIENT_SECRET }}
    
- name: Deploy
  env:
    DB_PASSWORD: ${{ steps.get-secret.outputs.password }}
```

---

## Remediation Prioritization Framework

### Priority Matrix

| Gap Category | Business Impact | Effort | Recommended Priority |
|--------------|----------------|--------|---------------------|
| No MFA (D6.1) | Critical | Low | P1 - Immediate |
| No Vaulting (D2.1) | Critical | Medium | P1 - Immediate |
| No Rotation (D3.1) | High | Medium | P1 - 30 days |
| No Session Isolation (D5.1) | High | Medium | P2 - 60 days |
| No SIEM Integration (D7.3) | Medium | Low | P2 - 60 days |
| No Discovery (D1.1) | Medium | Low | P2 - 60 days |
| No RBAC (D4.1) | Medium | Medium | P3 - 90 days |
| No JIT (D4.2) | Medium | High | P3 - 90 days |
| No Analytics (D8.1) | Medium | High | P3 - 90 days |
| No EPM (D9.1) | Medium | High | P4 - 6 months |
| No DevOps (D10.2) | Medium | Medium | P4 - 6 months |

### Quick Wins (< 2 weeks, Low Effort)

1. Enable MFA for PAM admin accounts
2. Run discovery scripts for local admins and service accounts
3. Enable heartbeat/verification for all accounts
4. Forward PAM logs to SIEM
5. Create basic anomaly detection rules
6. Scan code repos for hardcoded secrets

### 90-Day Roadmap

**Month 1**:
- Enable MFA for all PAM users
- Onboard top 50 highest-risk accounts to vault
- Enable rotation for Domain Admin accounts
- Configure SIEM correlation rules

**Month 2**:
- Deploy session isolation for Tier 0 assets
- Enable session recording
- Implement basic RBAC
- Complete service account discovery

**Month 3**:
- Extend rotation to all admin accounts
- Implement checkout/checkin workflows
- Enable behavioral analytics
- Complete access certification review
