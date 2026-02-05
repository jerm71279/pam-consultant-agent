# PAM Security Assessment Questionnaire

**Organization:** _________________________________  
**Assessment Date:** _________________________________  
**Assessor:** _________________________________  
**PAM Platform(s):** _________________________________  

---

## Instructions

For each question, circle or mark the answer (A-D) that best describes your current state:
- **A** = No capability / Not implemented
- **B** = Basic / Manual process  
- **C** = Defined / Partially automated
- **D** = Optimized / Fully automated

---

## Domain 1: Privileged Account Discovery & Inventory

| ID | Question | A | B | C | D |
|----|----------|---|---|---|---|
| **D1.1** | **How are privileged accounts discovered?** | No formal discovery process | Manual inventory (updated periodically) | Automated scans (scheduled) | Continuous automated discovery with auto-onboarding |
| **D1.2** | **Is there a complete inventory of service accounts?** | No inventory exists | Partial inventory (known accounts only) | Complete inventory (manually maintained) | Complete inventory (automatically updated) |
| **D1.3** | **Are non-human identities (NHI) classified by risk?** | No classification | Informal classification | Formal risk-based classification | Automated classification with treatment rules |
| **D1.4** | **How are orphaned/dormant accounts handled?** | Not tracked | Manual periodic review | Automated detection with alerts | Automated detection and remediation |
| **D1.5** | **Are cloud privileged accounts included in PAM?** | No cloud coverage | Partial (some cloud platforms) | Full coverage (all cloud platforms) | Full coverage with federated identity |

**Domain 1 Score:** _____ / 15  **Notes:** _________________________________

---

## Domain 2: Credential Vaulting & Protection

| ID | Question | A | B | C | D |
|----|----------|---|---|---|---|
| **D2.1** | **What percentage of privileged credentials are vaulted?** | <25% | 25-50% | 50-90% | >90% |
| **D2.2** | **How are vaulted credentials encrypted at rest?** | Not encrypted / Unknown | Basic encryption (AES-128) | Strong encryption (AES-256) | HSM-backed encryption |
| **D2.3** | **How are credentials protected in transit?** | Not encrypted / Unknown | TLS 1.0/1.1 | TLS 1.2 | TLS 1.3 or mTLS |
| **D2.4** | **Is the vault highly available?** | Single instance (no HA) | Backup/restore capability | Active-passive failover | Active-active with geo redundancy |
| **D2.5** | **Are vault access events logged?** | No logging | Basic logging (success/failure) | Detailed logging (who, what, when) | Detailed logging integrated with SIEM |

**Domain 2 Score:** _____ / 15  **Notes:** _________________________________

---

## Domain 3: Password Management & Rotation

| ID | Question | A | B | C | D |
|----|----------|---|---|---|---|
| **D3.1** | **How are privileged passwords rotated?** | Manual rotation only | Automated rotation (on-demand) | Automated rotation (scheduled) | Automated rotation (event-driven + scheduled) |
| **D3.2** | **How often are human admin passwords rotated?** | Never / Unknown | >90 days | 30-90 days | <30 days |
| **D3.3** | **How often are service account passwords rotated?** | Never | Annually | Quarterly | Monthly or more frequently |
| **D3.4** | **Are password complexity requirements enforced?** | No requirements | Basic (8+ chars, some complexity) | Strong (12+ chars, full complexity) | Maximum entropy (20+ random chars) |
| **D3.5** | **Are passwords verified against target systems?** | No verification | Manual verification | Automated verification (scheduled) | Continuous verification with alerting |

**Domain 3 Score:** _____ / 15  **Notes:** _________________________________

---

## Domain 4: Access Control & Least Privilege

| ID | Question | A | B | C | D |
|----|----------|---|---|---|---|
| **D4.1** | **Is role-based access control (RBAC) implemented?** | No formal roles | Basic roles (2-3 levels) | Defined roles with segregation | Fine-grained RBAC with attributes |
| **D4.2** | **Is just-in-time (JIT) access available?** | No - permanent access only | Time-limited checkout available | Request-based JIT with approval | Automated JIT based on context |
| **D4.3** | **Are approval workflows used for privileged access?** | No approvals required | Informal approval (email/ticket) | Single-level formal approval | Multi-level approval with escalation |
| **D4.4** | **Do privileged access grants automatically expire?** | No - access is permanent | Access expires after session | Access expires after defined period | Access expires with auto review trigger |
| **D4.5** | **Are access certifications performed regularly?** | Never | Annually | Semi-annually | Quarterly or more frequently |

**Domain 4 Score:** _____ / 15  **Notes:** _________________________________

---

## Domain 5: Session Management & Monitoring

| ID | Question | A | B | C | D |
|----|----------|---|---|---|---|
| **D5.1** | **Are privileged sessions isolated (jump server/proxy)?** | No isolation - direct access | Optional isolation | Isolation for some systems | All privileged sessions isolated |
| **D5.2** | **Are privileged sessions recorded?** | No recording | Recording for some sessions | Recording for high-risk sessions | All sessions recorded |
| **D5.3** | **Can privileged sessions be monitored in real-time?** | No monitoring capability | Alerts only (no live view) | Live monitoring available | Live monitoring with intervention |
| **D5.4** | **Can sessions be terminated remotely?** | No termination capability | Manual termination (kill process) | PAM-based termination | Automated termination on violation |
| **D5.5** | **Is command filtering/blocking in place?** | No filtering | Basic blacklist | Comprehensive blacklist | Context-aware filtering with ML |

**Domain 5 Score:** _____ / 15  **Notes:** _________________________________

---

## Domain 6: Multi-Factor Authentication

| ID | Question | A | B | C | D |
|----|----------|---|---|---|---|
| **D6.1** | **Is MFA required for PAM vault access?** | No MFA | MFA optional | MFA for admins only | MFA for all users |
| **D6.2** | **Is MFA required for privileged sessions?** | No MFA | MFA for some sessions | MFA for high-risk sessions | MFA for all privileged sessions |
| **D6.3** | **What MFA methods are used?** | SMS/Voice only | Email OTP | Authenticator app (TOTP/Push) | FIDO2/Hardware token |
| **D6.4** | **Is step-up authentication used for sensitive actions?** | No step-up auth | Step-up for some actions | Step-up for high-risk actions | Context-aware step-up |
| **D6.5** | **How are service accounts authenticated?** | Password only | IP restrictions | Certificate-based | Workload identity / zero-trust |

**Domain 6 Score:** _____ / 15  **Notes:** _________________________________

---

## Domain 7: Audit & Compliance

| ID | Question | A | B | C | D |
|----|----------|---|---|---|---|
| **D7.1** | **Are all privileged access events logged?** | Partial logging | All access logged | All access + activity logged | Comprehensive logging with context |
| **D7.2** | **Are audit logs protected from tampering?** | No protection | Access controls only | Read-only storage | Immutable/signed logs |
| **D7.3** | **Are PAM logs integrated with SIEM?** | No integration | Manual export | Automated forwarding | Real-time integration with correlation |
| **D7.4** | **Are compliance reports generated?** | No reporting | Manual reports | Scheduled automated reports | Real-time dashboards + auto reports |
| **D7.5** | **How long are audit logs retained?** | <90 days | 90 days - 1 year | 1-3 years | 7+ years |

**Domain 7 Score:** _____ / 15  **Notes:** _________________________________

---

## Domain 8: Threat Detection & Response

| ID | Question | A | B | C | D |
|----|----------|---|---|---|---|
| **D8.1** | **Is behavioral analytics used for privileged access?** | No analytics | Basic rule-based detection | Advanced rule-based detection | ML-based behavioral analytics |
| **D8.2** | **How are anomalies alerted?** | No alerting | Email alerts | SIEM/ticketing integration | SOAR integration with auto-response |
| **D8.3** | **Is credential theft detection in place?** | No detection | Signature-based (known attacks) | Behavioral detection | Advanced detection with deception |
| **D8.4** | **Is PAM integrated with incident response?** | No integration | Manual escalation | Documented playbooks | Automated SOAR integration |
| **D8.5** | **Are threat intelligence feeds used?** | No threat intel | Vendor feeds only | Multiple threat feeds | Comprehensive feeds with automation |

**Domain 8 Score:** _____ / 15  **Notes:** _________________________________

---

## Domain 9: Endpoint Privilege Management

| ID | Question | A | B | C | D |
|----|----------|---|---|---|---|
| **D9.1** | **What percentage of users have local admin rights?** | >50% | 25-50% | 10-25% | <10% |
| **D9.2** | **Is application elevation available without admin rights?** | No - users need admin | Ad-hoc elevation (IT request) | Whitelist-based elevation | Context-aware elevation with logging |
| **D9.3** | **Is application blocking in place?** | No blocking | Basic blacklist | Comprehensive blacklist | Default-deny with whitelist |
| **D9.4** | **Are endpoint privilege events logged?** | No logging | Basic logging | Detailed logging | Detailed logging with SIEM integration |
| **D9.5** | **What percentage of endpoints have EPM agents?** | None | <25% | 25-75% | >75% |

**Domain 9 Score:** _____ / 15  **Notes:** _________________________________

---

## Domain 10: Cloud & DevOps Integration

| ID | Question | A | B | C | D |
|----|----------|---|---|---|---|
| **D10.1** | **Are cloud IAM privileges managed through PAM?** | No integration | Partial (some platforms) | Full integration (all platforms) | Federated identity with JIT |
| **D10.2** | **How are secrets managed in DevOps pipelines?** | Hardcoded in code/config | Environment variables | Vault integration (static secrets) | Dynamic secrets with auto-rotation |
| **D10.3** | **How are CI/CD pipeline credentials managed?** | Static credentials in pipeline | Secrets injected at runtime | Short-lived credentials | Just-in-time credentials per build |
| **D10.4** | **How are container/Kubernetes secrets managed?** | ConfigMaps / plain text | Kubernetes Secrets (base64) | Sealed Secrets / external secrets | CSI driver with vault integration |
| **D10.5** | **Is infrastructure-as-code scanned for secrets?** | No scanning | Manual review | Pre-commit scanning | Pipeline + runtime scanning |

**Domain 10 Score:** _____ / 15  **Notes:** _________________________________

---

## Assessment Summary

| Domain | Score | Max | % | Level |
|--------|-------|-----|---|-------|
| D1: Discovery & Inventory | | 15 | | |
| D2: Credential Vaulting | | 15 | | |
| D3: Password Management | | 15 | | |
| D4: Access Control | | 15 | | |
| D5: Session Management | | 15 | | |
| D6: Multi-Factor Auth | | 15 | | |
| D7: Audit & Compliance | | 15 | | |
| D8: Threat Detection | | 15 | | |
| D9: Endpoint Privilege | | 15 | | |
| D10: Cloud & DevOps | | 15 | | |
| **TOTAL** | | **150** | | |

### Maturity Level Key
- **L1 (0-33%)**: Initial - Ad-hoc processes, significant gaps, high risk
- **L2 (34-66%)**: Developing - Defined processes, partial coverage, moderate risk
- **L3 (67-100%)**: Optimized - Automated, comprehensive, proactive, low risk

---

## Applicable Compliance Frameworks

- [ ] PCI-DSS 4.0
- [ ] NIST 800-53 Rev 5
- [ ] HIPAA Security Rule
- [ ] SOC 2 Type II
- [ ] ISO 27001:2022
- [ ] SOX
- [ ] Other: _________________________________

---

## Key Findings & Observations

### Strengths
1. _________________________________
2. _________________________________
3. _________________________________

### Critical Gaps
1. _________________________________
2. _________________________________
3. _________________________________

### Quick Wins (< 30 days)
1. _________________________________
2. _________________________________
3. _________________________________

---

**Assessor Signature:** _________________________________  **Date:** _____________

*PAM Consultant Agent - Assessment Template v1.0*
