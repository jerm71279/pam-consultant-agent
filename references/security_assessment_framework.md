# PAM Security Assessment Framework

## Overview

This framework provides a structured approach to assessing PAM security posture against industry standards and regulatory requirements. Use this for any PAM environment regardless of vendor (CyberArk, Delinea, HashiCorp, BeyondTrust, Azure PIM, AWS IAM, etc.).

## Assessment Domains

### Domain 1: Privileged Account Discovery & Inventory
**Objective**: All privileged accounts are identified, classified, and tracked.

| Control ID | Control | Maturity Levels |
|------------|---------|-----------------|
| D1.1 | Automated discovery of privileged accounts | L1: Manual, L2: Scheduled scans, L3: Continuous |
| D1.2 | Service account inventory | L1: Partial, L2: Complete, L3: Auto-updated |
| D1.3 | NHI (Non-Human Identity) classification | L1: None, L2: Risk-based, L3: Automated |
| D1.4 | Orphaned account detection | L1: None, L2: Periodic, L3: Automated |
| D1.5 | Cloud privileged account coverage | L1: None, L2: Partial, L3: Full |

### Domain 2: Credential Vaulting & Protection
**Objective**: Privileged credentials are securely stored and protected.

| Control ID | Control | Maturity Levels |
|------------|---------|-----------------|
| D2.1 | Centralized credential vault | L1: None, L2: Partial, L3: 100% vaulted |
| D2.2 | Vault encryption (at rest) | L1: None, L2: AES-128, L3: AES-256/HSM |
| D2.3 | Vault encryption (in transit) | L1: None, L2: TLS 1.2, L3: TLS 1.3/mTLS |
| D2.4 | Vault high availability | L1: None, L2: Backup/restore, L3: Active HA |
| D2.5 | Vault access logging | L1: None, L2: Basic, L3: Detailed + SIEM |

### Domain 3: Password Management & Rotation
**Objective**: Privileged passwords are rotated regularly and meet complexity requirements.

| Control ID | Control | Maturity Levels |
|------------|---------|-----------------|
| D3.1 | Automated password rotation | L1: Manual, L2: Scheduled, L3: Event-driven |
| D3.2 | Rotation frequency (human) | L1: >90 days, L2: 30-90 days, L3: <30 days |
| D3.3 | Rotation frequency (service) | L1: Never, L2: Annual, L3: <90 days |
| D3.4 | Password complexity enforcement | L1: Basic, L2: Strong, L3: Maximum entropy |
| D3.5 | Password verification (heartbeat) | L1: None, L2: Daily, L3: Continuous |

### Domain 4: Access Control & Least Privilege
**Objective**: Access to privileged accounts follows least privilege principles.

| Control ID | Control | Maturity Levels |
|------------|---------|-----------------|
| D4.1 | Role-based access control (RBAC) | L1: None, L2: Basic roles, L3: Granular RBAC |
| D4.2 | Just-in-Time (JIT) access | L1: None, L2: Request-based, L3: Automated JIT |
| D4.3 | Approval workflows | L1: None, L2: Single approval, L3: Multi-level |
| D4.4 | Time-limited access | L1: Permanent, L2: Session-based, L3: Auto-expire |
| D4.5 | Access certification/review | L1: None, L2: Annual, L3: Quarterly+ |

### Domain 5: Session Management & Monitoring
**Objective**: Privileged sessions are controlled, isolated, and recorded.

| Control ID | Control | Maturity Levels |
|------------|---------|-----------------|
| D5.1 | Session isolation (jump server) | L1: None, L2: Partial, L3: All sessions |
| D5.2 | Session recording | L1: None, L2: Selective, L3: All sessions |
| D5.3 | Real-time session monitoring | L1: None, L2: Alerts only, L3: Live view |
| D5.4 | Session termination capability | L1: None, L2: Manual, L3: Automated |
| D5.5 | Command filtering/blocking | L1: None, L2: Basic, L3: Context-aware |

### Domain 6: Multi-Factor Authentication
**Objective**: MFA is required for all privileged access.

| Control ID | Control | Maturity Levels |
|------------|---------|-----------------|
| D6.1 | MFA for vault access | L1: None, L2: Optional, L3: Required |
| D6.2 | MFA for privileged sessions | L1: None, L2: Selective, L3: All sessions |
| D6.3 | MFA method strength | L1: SMS/Email, L2: TOTP/Push, L3: FIDO2/Phishing-resistant |
| D6.4 | Step-up authentication | L1: None, L2: High-risk only, L3: Context-aware |
| D6.5 | MFA for service accounts | L1: N/A, L2: Certificate-based, L3: Workload identity |

### Domain 7: Audit & Compliance
**Objective**: All privileged activity is logged and auditable.

| Control ID | Control | Maturity Levels |
|------------|---------|-----------------|
| D7.1 | Comprehensive audit logging | L1: Partial, L2: All access, L3: All activity |
| D7.2 | Log integrity protection | L1: None, L2: Read-only, L3: Immutable/signed |
| D7.3 | SIEM integration | L1: None, L2: Forwarding, L3: Correlation rules |
| D7.4 | Compliance reporting | L1: Manual, L2: Scheduled, L3: Real-time |
| D7.5 | Audit log retention | L1: <90 days, L2: 1 year, L3: 7+ years |

### Domain 8: Threat Detection & Response
**Objective**: Anomalous privileged activity is detected and responded to.

| Control ID | Control | Maturity Levels |
|------------|---------|-----------------|
| D8.1 | Behavioral analytics | L1: None, L2: Basic rules, L3: ML-based |
| D8.2 | Anomaly alerting | L1: None, L2: Email, L3: SOAR integration |
| D8.3 | Credential theft detection | L1: None, L2: Signature-based, L3: Behavioral |
| D8.4 | Incident response integration | L1: Manual, L2: Playbooks, L3: Automated |
| D8.5 | Threat intelligence feeds | L1: None, L2: Vendor feeds, L3: Multi-source |

### Domain 9: Endpoint Privilege Management
**Objective**: Endpoint local admin rights are controlled.

| Control ID | Control | Maturity Levels |
|------------|---------|-----------------|
| D9.1 | Local admin removal | L1: None, L2: Partial, L3: Complete |
| D9.2 | Application elevation | L1: None, L2: Whitelist, L3: Context-aware |
| D9.3 | Application blocking | L1: None, L2: Blacklist, L3: Default-deny |
| D9.4 | Privilege elevation logging | L1: None, L2: Basic, L3: Detailed + SIEM |
| D9.5 | Endpoint agent coverage | L1: None, L2: <50%, L3: >90% |

### Domain 10: Cloud & DevOps Integration
**Objective**: PAM extends to cloud and CI/CD environments.

| Control ID | Control | Maturity Levels |
|------------|---------|-----------------|
| D10.1 | Cloud IAM integration | L1: None, L2: Partial, L3: Full federation |
| D10.2 | Secrets management (DevOps) | L1: Hardcoded, L2: Vault integration, L3: Dynamic secrets |
| D10.3 | CI/CD pipeline credentials | L1: Static, L2: Injected, L3: Just-in-time |
| D10.4 | Container/K8s secrets | L1: ConfigMaps, L2: Sealed secrets, L3: CSI driver |
| D10.5 | Infrastructure as Code scanning | L1: None, L2: Pre-commit, L3: Pipeline + runtime |

## Maturity Scoring

### Level Definitions
- **Level 1 (Initial)**: Ad-hoc, manual, reactive
- **Level 2 (Developing)**: Defined processes, partial coverage
- **Level 3 (Optimized)**: Automated, comprehensive, proactive

### Scoring Calculation
```
Domain Score = (Sum of Control Levels) / (Number of Controls × 3) × 100%

Overall Maturity = Average of Domain Scores

Maturity Rating:
- 0-33%: Level 1 (Initial)
- 34-66%: Level 2 (Developing)  
- 67-100%: Level 3 (Optimized)
```

## Risk Prioritization Matrix

| Domain | Business Impact | Breach Likelihood | Priority |
|--------|----------------|-------------------|----------|
| D2: Credential Vaulting | Critical | High | P1 |
| D6: MFA | Critical | High | P1 |
| D3: Password Rotation | High | High | P1 |
| D5: Session Management | High | Medium | P2 |
| D7: Audit & Compliance | Medium | Low | P2 |
| D4: Access Control | High | Medium | P2 |
| D8: Threat Detection | Medium | Medium | P2 |
| D1: Discovery | Medium | Medium | P3 |
| D9: Endpoint Privilege | Medium | Medium | P3 |
| D10: Cloud/DevOps | High | Medium | P3 |
