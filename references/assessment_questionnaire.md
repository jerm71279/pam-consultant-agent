# PAM Security Assessment Questionnaire

## Instructions

This questionnaire assesses PAM security posture across 10 domains. For each question:
- Select the response that best describes current state
- Note any exceptions or planned improvements
- Use "Unknown" if unable to determine

Results map to maturity levels and regulatory compliance gaps.

---

## Section 1: Organization Profile

### 1.1 Basic Information
- **Organization Name**: _______________
- **Industry**: _______________
- **Employee Count**: _______________
- **Geographic Presence**: _______________

### 1.2 Regulatory Requirements
Check all that apply:
- [ ] PCI-DSS (payment card data)
- [ ] HIPAA (healthcare data)
- [ ] SOX (financial reporting)
- [ ] SOC 2 (service organization)
- [ ] NIST 800-53 (federal/defense)
- [ ] ISO 27001 (information security)
- [ ] GDPR (EU personal data)
- [ ] State privacy laws (CCPA, etc.)
- [ ] Other: _______________

### 1.3 Current PAM Platform(s)
Check all that apply:
- [ ] CyberArk
- [ ] Delinea (Secret Server / Privilege Manager)
- [ ] BeyondTrust
- [ ] HashiCorp Vault
- [ ] Azure PIM / Entra
- [ ] AWS IAM / Secrets Manager
- [ ] Manual / Spreadsheet-based
- [ ] None
- [ ] Other: _______________

---

## Section 2: Privileged Account Discovery (Domain 1)

### Q2.1 How are privileged accounts discovered?
- [ ] A. No formal discovery process
- [ ] B. Manual inventory (updated periodically)
- [ ] C. Automated scans (scheduled)
- [ ] D. Continuous automated discovery with auto-onboarding

### Q2.2 Is there a complete inventory of service accounts?
- [ ] A. No inventory exists
- [ ] B. Partial inventory (known accounts only)
- [ ] C. Complete inventory (manually maintained)
- [ ] D. Complete inventory (automatically updated)

### Q2.3 Are non-human identities (NHI) classified by risk?
- [ ] A. No classification
- [ ] B. Informal classification
- [ ] C. Formal risk-based classification
- [ ] D. Automated classification with treatment rules

### Q2.4 How are orphaned/dormant accounts handled?
- [ ] A. Not tracked
- [ ] B. Manual periodic review
- [ ] C. Automated detection with alerts
- [ ] D. Automated detection and remediation

### Q2.5 Are cloud privileged accounts included in PAM?
- [ ] A. No cloud coverage
- [ ] B. Partial (some cloud platforms)
- [ ] C. Full coverage (all cloud platforms)
- [ ] D. Full coverage with federated identity

---

## Section 3: Credential Vaulting (Domain 2)

### Q3.1 What percentage of privileged credentials are vaulted?
- [ ] A. <25%
- [ ] B. 25-50%
- [ ] C. 50-90%
- [ ] D. >90%

### Q3.2 How are vaulted credentials encrypted at rest?
- [ ] A. Not encrypted / Unknown
- [ ] B. Basic encryption (AES-128 or equivalent)
- [ ] C. Strong encryption (AES-256)
- [ ] D. HSM-backed encryption

### Q3.3 How are credentials protected in transit?
- [ ] A. Not encrypted / Unknown
- [ ] B. TLS 1.0/1.1
- [ ] C. TLS 1.2
- [ ] D. TLS 1.3 or mTLS

### Q3.4 Is the vault highly available?
- [ ] A. Single instance (no HA)
- [ ] B. Backup/restore capability
- [ ] C. Active-passive failover
- [ ] D. Active-active with geographic redundancy

### Q3.5 Are vault access events logged?
- [ ] A. No logging
- [ ] B. Basic logging (success/failure)
- [ ] C. Detailed logging (who, what, when)
- [ ] D. Detailed logging integrated with SIEM

---

## Section 4: Password Management (Domain 3)

### Q4.1 How are privileged passwords rotated?
- [ ] A. Manual rotation only
- [ ] B. Automated rotation (on-demand)
- [ ] C. Automated rotation (scheduled)
- [ ] D. Automated rotation (event-driven + scheduled)

### Q4.2 How often are human admin passwords rotated?
- [ ] A. Never / Unknown
- [ ] B. >90 days
- [ ] C. 30-90 days
- [ ] D. <30 days

### Q4.3 How often are service account passwords rotated?
- [ ] A. Never
- [ ] B. Annually
- [ ] C. Quarterly
- [ ] D. Monthly or more frequently

### Q4.4 Are password complexity requirements enforced?
- [ ] A. No requirements
- [ ] B. Basic (8+ chars, some complexity)
- [ ] C. Strong (12+ chars, full complexity)
- [ ] D. Maximum entropy (20+ random chars)

### Q4.5 Are passwords verified against target systems?
- [ ] A. No verification
- [ ] B. Manual verification
- [ ] C. Automated verification (scheduled)
- [ ] D. Continuous verification with alerting

---

## Section 5: Access Control (Domain 4)

### Q5.1 Is role-based access control (RBAC) implemented?
- [ ] A. No formal roles
- [ ] B. Basic roles (2-3 levels)
- [ ] C. Defined roles with segregation
- [ ] D. Fine-grained RBAC with attributes

### Q5.2 Is just-in-time (JIT) access available?
- [ ] A. No - permanent access only
- [ ] B. Time-limited checkout available
- [ ] C. Request-based JIT with approval
- [ ] D. Automated JIT based on context

### Q5.3 Are approval workflows used for privileged access?
- [ ] A. No approvals required
- [ ] B. Informal approval (email/ticket)
- [ ] C. Single-level formal approval
- [ ] D. Multi-level approval with escalation

### Q5.4 Do privileged access grants automatically expire?
- [ ] A. No - access is permanent
- [ ] B. Access expires after session
- [ ] C. Access expires after defined period
- [ ] D. Access expires with automatic review trigger

### Q5.5 Are access certifications performed regularly?
- [ ] A. Never
- [ ] B. Annually
- [ ] C. Semi-annually
- [ ] D. Quarterly or more frequently

---

## Section 6: Session Management (Domain 5)

### Q6.1 Are privileged sessions isolated (jump server/proxy)?
- [ ] A. No isolation - direct access
- [ ] B. Optional isolation
- [ ] C. Isolation for some systems
- [ ] D. All privileged sessions isolated

### Q6.2 Are privileged sessions recorded?
- [ ] A. No recording
- [ ] B. Recording for some sessions
- [ ] C. Recording for high-risk sessions
- [ ] D. All sessions recorded

### Q6.3 Can privileged sessions be monitored in real-time?
- [ ] A. No monitoring capability
- [ ] B. Alerts only (no live view)
- [ ] C. Live monitoring available
- [ ] D. Live monitoring with intervention capability

### Q6.4 Can sessions be terminated remotely?
- [ ] A. No termination capability
- [ ] B. Manual termination (kill process)
- [ ] C. PAM-based termination
- [ ] D. Automated termination on policy violation

### Q6.5 Is command filtering/blocking in place?
- [ ] A. No filtering
- [ ] B. Basic blacklist
- [ ] C. Comprehensive blacklist
- [ ] D. Context-aware filtering with ML

---

## Section 7: Multi-Factor Authentication (Domain 6)

### Q7.1 Is MFA required for PAM vault access?
- [ ] A. No MFA
- [ ] B. MFA optional
- [ ] C. MFA for admins only
- [ ] D. MFA for all users

### Q7.2 Is MFA required for privileged sessions?
- [ ] A. No MFA
- [ ] B. MFA for some sessions
- [ ] C. MFA for high-risk sessions
- [ ] D. MFA for all privileged sessions

### Q7.3 What MFA methods are used?
- [ ] A. SMS/Voice only
- [ ] B. Email OTP
- [ ] C. Authenticator app (TOTP/Push)
- [ ] D. FIDO2/Hardware token (phishing-resistant)

### Q7.4 Is step-up authentication used for sensitive actions?
- [ ] A. No step-up auth
- [ ] B. Step-up for some actions
- [ ] C. Step-up for high-risk actions
- [ ] D. Context-aware step-up

### Q7.5 How are service accounts authenticated?
- [ ] A. Password only
- [ ] B. IP restrictions
- [ ] C. Certificate-based
- [ ] D. Workload identity / zero-trust

---

## Section 8: Audit & Compliance (Domain 7)

### Q8.1 Are all privileged access events logged?
- [ ] A. Partial logging
- [ ] B. All access logged
- [ ] C. All access + activity logged
- [ ] D. Comprehensive logging with context

### Q8.2 Are audit logs protected from tampering?
- [ ] A. No protection
- [ ] B. Access controls only
- [ ] C. Read-only storage
- [ ] D. Immutable/signed logs

### Q8.3 Are PAM logs integrated with SIEM?
- [ ] A. No integration
- [ ] B. Manual export
- [ ] C. Automated forwarding
- [ ] D. Real-time integration with correlation

### Q8.4 Are compliance reports generated?
- [ ] A. No reporting
- [ ] B. Manual reports
- [ ] C. Scheduled automated reports
- [ ] D. Real-time dashboards + automated reports

### Q8.5 How long are audit logs retained?
- [ ] A. <90 days
- [ ] B. 90 days - 1 year
- [ ] C. 1-3 years
- [ ] D. 7+ years

---

## Section 9: Threat Detection (Domain 8)

### Q9.1 Is behavioral analytics used for privileged access?
- [ ] A. No analytics
- [ ] B. Basic rule-based detection
- [ ] C. Advanced rule-based detection
- [ ] D. ML-based behavioral analytics

### Q9.2 How are anomalies alerted?
- [ ] A. No alerting
- [ ] B. Email alerts
- [ ] C. SIEM/ticketing integration
- [ ] D. SOAR integration with auto-response

### Q9.3 Is credential theft detection in place?
- [ ] A. No detection
- [ ] B. Signature-based (known attacks)
- [ ] C. Behavioral detection
- [ ] D. Advanced detection with deception

### Q9.4 Is PAM integrated with incident response?
- [ ] A. No integration
- [ ] B. Manual escalation
- [ ] C. Documented playbooks
- [ ] D. Automated SOAR integration

### Q9.5 Are threat intelligence feeds used?
- [ ] A. No threat intel
- [ ] B. Vendor feeds only
- [ ] C. Multiple threat feeds
- [ ] D. Comprehensive feeds with automation

---

## Section 10: Endpoint Privilege (Domain 9)

### Q10.1 What percentage of users have local admin rights?
- [ ] A. >50%
- [ ] B. 25-50%
- [ ] C. 10-25%
- [ ] D. <10%

### Q10.2 Is application elevation available without admin rights?
- [ ] A. No - users need admin
- [ ] B. Ad-hoc elevation (IT request)
- [ ] C. Whitelist-based elevation
- [ ] D. Context-aware elevation with logging

### Q10.3 Is application blocking in place?
- [ ] A. No blocking
- [ ] B. Basic blacklist
- [ ] C. Comprehensive blacklist
- [ ] D. Default-deny with whitelist

### Q10.4 Are endpoint privilege events logged?
- [ ] A. No logging
- [ ] B. Basic logging
- [ ] C. Detailed logging
- [ ] D. Detailed logging with SIEM integration

### Q10.5 What percentage of endpoints have EPM agents?
- [ ] A. None
- [ ] B. <25%
- [ ] C. 25-75%
- [ ] D. >75%

---

## Section 11: Cloud & DevOps (Domain 10)

### Q11.1 Are cloud IAM privileges managed through PAM?
- [ ] A. No integration
- [ ] B. Partial (some platforms)
- [ ] C. Full integration (all platforms)
- [ ] D. Federated identity with JIT

### Q11.2 How are secrets managed in DevOps pipelines?
- [ ] A. Hardcoded in code/config
- [ ] B. Environment variables
- [ ] C. Vault integration (static secrets)
- [ ] D. Dynamic secrets with auto-rotation

### Q11.3 How are CI/CD pipeline credentials managed?
- [ ] A. Static credentials in pipeline
- [ ] B. Secrets injected at runtime
- [ ] C. Short-lived credentials
- [ ] D. Just-in-time credentials per build

### Q11.4 How are container/Kubernetes secrets managed?
- [ ] A. ConfigMaps / plain text
- [ ] B. Kubernetes Secrets (base64)
- [ ] C. Sealed Secrets / external secrets
- [ ] D. CSI driver with vault integration

### Q11.5 Is infrastructure-as-code scanned for secrets?
- [ ] A. No scanning
- [ ] B. Manual review
- [ ] C. Pre-commit scanning
- [ ] D. Pipeline + runtime scanning

---

## Section 12: Additional Context

### Q12.1 What are the top 3 PAM-related concerns?
1. _______________
2. _______________
3. _______________

### Q12.2 Are there any recent security incidents related to privileged access?
- [ ] Yes (describe): _______________
- [ ] No
- [ ] Unknown

### Q12.3 What PAM improvements are currently planned?
_______________

### Q12.4 What is the budget/timeline for PAM improvements?
- Budget: _______________
- Timeline: _______________

### Q12.5 Who are the key stakeholders for PAM decisions?
- Security: _______________
- IT Operations: _______________
- Compliance: _______________
- Executive Sponsor: _______________

---

## Scoring Guide

### Per-Question Scoring
- A = 0 points (Level 1 - Initial)
- B = 1 point (Level 1-2 - Initial/Developing)
- C = 2 points (Level 2 - Developing)
- D = 3 points (Level 3 - Optimized)

### Domain Scoring
```
Domain Score = (Sum of Q points) / 15 × 100%
```

### Overall Maturity
```
Overall = Average of 10 Domain Scores

0-33%  = Level 1 (Initial) - Significant gaps, high risk
34-66% = Level 2 (Developing) - Partial controls, moderate risk
67-100% = Level 3 (Optimized) - Mature controls, managed risk
```

### Risk Prioritization
Domains with score <50% require immediate attention, prioritized by:
1. D6: MFA (highest breach impact)
2. D2: Vaulting (credential exposure)
3. D3: Rotation (standing privilege)
4. D5: Sessions (lateral movement)
5. D7: Audit (compliance/forensics)
