# PAM Regulatory Compliance Mapping

## Overview

This document maps PAM controls to major regulatory frameworks. Use this to:
1. Assess compliance gaps
2. Justify PAM investments
3. Generate audit-ready documentation
4. Prioritize remediation by regulatory requirement

---

## NIST 800-53 Rev 5 (Federal / Best Practice)

### Access Control (AC) Family

| NIST Control | Description | PAM Domain | PAM Controls |
|--------------|-------------|------------|--------------|
| AC-2 | Account Management | D1, D4 | D1.1, D1.2, D1.4, D4.5 |
| AC-2(1) | Automated Account Management | D1 | D1.1, D1.3 |
| AC-2(4) | Automated Audit Actions | D7 | D7.1, D7.3 |
| AC-2(11) | Usage Conditions | D4 | D4.2, D4.4 |
| AC-2(12) | Account Monitoring | D8 | D8.1, D8.2 |
| AC-3 | Access Enforcement | D4 | D4.1, D4.3 |
| AC-5 | Separation of Duties | D4 | D4.1, D4.3 |
| AC-6 | Least Privilege | D4, D9 | D4.1, D4.2, D9.1, D9.2 |
| AC-6(1) | Authorize Access to Security Functions | D4 | D4.1, D4.3 |
| AC-6(2) | Non-Privileged Access for Non-Security | D9 | D9.1, D9.2 |
| AC-6(5) | Privileged Accounts | D1, D2 | D1.1, D1.2, D2.1 |
| AC-6(9) | Log Privileged Functions | D7 | D7.1, D7.2 |
| AC-6(10) | Prohibit Non-Privileged Users | D4, D9 | D4.1, D9.1 |
| AC-7 | Unsuccessful Logon Attempts | D8 | D8.1, D8.2 |
| AC-11 | Session Lock | D5 | D5.4 |
| AC-12 | Session Termination | D5 | D5.1, D5.4 |
| AC-17 | Remote Access | D5, D6 | D5.1, D6.1, D6.2 |

### Identification & Authentication (IA) Family

| NIST Control | Description | PAM Domain | PAM Controls |
|--------------|-------------|------------|--------------|
| IA-2 | Identification and Authentication | D6 | D6.1, D6.2 |
| IA-2(1) | MFA to Privileged Accounts | D6 | D6.1, D6.2, D6.3 |
| IA-2(2) | MFA to Non-Privileged Accounts | D6 | D6.1 |
| IA-2(6) | Access to Accounts - Separate Device | D6 | D6.3 |
| IA-4 | Identifier Management | D1 | D1.1, D1.2 |
| IA-5 | Authenticator Management | D2, D3 | D2.1, D3.1, D3.4 |
| IA-5(1) | Password-Based Authentication | D3 | D3.2, D3.3, D3.4 |

### Audit & Accountability (AU) Family

| NIST Control | Description | PAM Domain | PAM Controls |
|--------------|-------------|------------|--------------|
| AU-2 | Event Logging | D7 | D7.1 |
| AU-3 | Content of Audit Records | D7 | D7.1 |
| AU-6 | Audit Record Review | D7, D8 | D7.3, D8.1 |
| AU-9 | Protection of Audit Information | D7 | D7.2 |
| AU-10 | Non-Repudiation | D5, D7 | D5.2, D7.2 |
| AU-12 | Audit Record Generation | D7 | D7.1, D7.5 |

---

## CIS Controls v8

### Control 5: Account Management

| Sub-Control | Description | PAM Domain | PAM Controls |
|-------------|-------------|------------|--------------|
| 5.1 | Establish and Maintain Inventory of Accounts | D1 | D1.1, D1.2 |
| 5.2 | Use Unique Passwords | D3 | D3.4 |
| 5.3 | Disable Dormant Accounts | D1 | D1.4 |
| 5.4 | Restrict Admin Privileges to Dedicated Admin Accounts | D4 | D4.1 |
| 5.5 | Establish and Maintain Inventory of Service Accounts | D1 | D1.2, D1.3 |
| 5.6 | Centralize Account Management | D2, D4 | D2.1, D4.1 |

### Control 6: Access Control Management

| Sub-Control | Description | PAM Domain | PAM Controls |
|-------------|-------------|------------|--------------|
| 6.1 | Establish Access Granting Process | D4 | D4.3 |
| 6.2 | Establish Access Revoking Process | D4 | D4.4, D4.5 |
| 6.3 | Require MFA for Externally-Exposed Apps | D6 | D6.1, D6.2 |
| 6.4 | Require MFA for Remote Network Access | D6 | D6.2 |
| 6.5 | Require MFA for Administrative Access | D6 | D6.1, D6.2 |
| 6.6 | Establish and Maintain Inventory of Authentication Systems | D2 | D2.1 |
| 6.7 | Centralize Access Control | D4 | D4.1 |
| 6.8 | Define and Maintain Role-Based Access Control | D4 | D4.1 |

### Control 8: Audit Log Management

| Sub-Control | Description | PAM Domain | PAM Controls |
|-------------|-------------|------------|--------------|
| 8.1 | Establish and Maintain Audit Log Management Process | D7 | D7.1 |
| 8.2 | Collect Audit Logs | D7 | D7.1, D7.3 |
| 8.5 | Collect Detailed Audit Logs | D7 | D7.1 |
| 8.9 | Centralize Audit Logs | D7 | D7.3 |
| 8.11 | Conduct Audit Log Reviews | D7, D8 | D7.4, D8.1 |

---

## PCI-DSS 4.0

### Requirement 7: Restrict Access

| Control | Description | PAM Domain | PAM Controls |
|---------|-------------|------------|--------------|
| 7.1 | Processes to restrict access | D4 | D4.1, D4.3 |
| 7.2 | Access based on job function | D4 | D4.1 |
| 7.2.1 | Access control model defined | D4 | D4.1 |
| 7.2.2 | Access assigned based on classification | D4 | D4.1, D4.3 |
| 7.2.4 | Privileged user IDs managed | D1, D4 | D1.1, D4.1 |
| 7.2.5 | Access assigned per least privilege | D4 | D4.1, D4.2 |
| 7.2.5.1 | Access reviews for privileged accounts | D4 | D4.5 |
| 7.2.6 | Service account access limited | D1 | D1.2, D1.3 |
| 7.3 | Access to systems managed via access control | D4 | D4.1 |

### Requirement 8: Identify Users

| Control | Description | PAM Domain | PAM Controls |
|---------|-------------|------------|--------------|
| 8.2 | User identification managed | D1 | D1.1 |
| 8.2.1 | Unique IDs assigned | D1 | D1.1 |
| 8.2.2 | Group/shared accounts managed | D1, D2 | D1.2, D2.1 |
| 8.2.4 | Invalid authentication attempts limited | D8 | D8.1, D8.2 |
| 8.2.6 | Inactive accounts disabled | D1 | D1.4 |
| 8.3 | Strong authentication established | D3, D6 | D3.4, D6.1 |
| 8.3.1 | MFA for all access to CDE | D6 | D6.1, D6.2 |
| 8.3.2 | Strong cryptography for authentication | D2, D6 | D2.2, D6.3 |
| 8.3.4 | MFA for remote access | D6 | D6.2 |
| 8.3.5 | Passwords meet complexity | D3 | D3.4 |
| 8.3.6 | Passwords changed if compromised | D3 | D3.1 |
| 8.3.9 | Passwords changed every 90 days | D3 | D3.2 |
| 8.4 | MFA for admin access | D6 | D6.1, D6.2 |
| 8.5 | MFA systems configured properly | D6 | D6.3 |
| 8.6 | Application/system accounts managed | D1, D3 | D1.2, D3.3 |

### Requirement 10: Track Access

| Control | Description | PAM Domain | PAM Controls |
|---------|-------------|------------|--------------|
| 10.1 | Audit logs enabled | D7 | D7.1 |
| 10.2 | Audit logs capture actions | D7 | D7.1 |
| 10.2.1 | Log individual user access | D7 | D7.1 |
| 10.2.1.1 | Log admin actions | D7 | D7.1 |
| 10.3 | Audit logs protected | D7 | D7.2 |
| 10.4 | Audit logs reviewed | D7, D8 | D7.4, D8.1 |
| 10.5 | Audit log history retained | D7 | D7.5 |
| 10.7 | Failures detected and responded to | D8 | D8.2, D8.4 |

---

## HIPAA Security Rule

### 164.312 Technical Safeguards

| Control | Description | PAM Domain | PAM Controls |
|---------|-------------|------------|--------------|
| 164.312(a)(1) | Access Control | D4 | D4.1, D4.2, D4.3 |
| 164.312(a)(2)(i) | Unique User Identification | D1 | D1.1 |
| 164.312(a)(2)(ii) | Emergency Access Procedure | D4 | D4.2 (break-glass) |
| 164.312(a)(2)(iii) | Automatic Logoff | D5 | D5.4 |
| 164.312(a)(2)(iv) | Encryption and Decryption | D2 | D2.2, D2.3 |
| 164.312(b) | Audit Controls | D7 | D7.1, D7.3 |
| 164.312(c)(1) | Integrity | D7 | D7.2 |
| 164.312(d) | Person or Entity Authentication | D6 | D6.1, D6.2 |
| 164.312(e)(1) | Transmission Security | D2 | D2.3 |

### 164.308 Administrative Safeguards

| Control | Description | PAM Domain | PAM Controls |
|---------|-------------|------------|--------------|
| 164.308(a)(1)(ii)(D) | Information System Activity Review | D7, D8 | D7.4, D8.1 |
| 164.308(a)(3)(ii)(A) | Authorization and/or Supervision | D4 | D4.3 |
| 164.308(a)(3)(ii)(B) | Workforce Clearance Procedure | D4 | D4.5 |
| 164.308(a)(3)(ii)(C) | Termination Procedures | D1, D4 | D1.4, D4.4 |
| 164.308(a)(4)(ii)(B) | Access Authorization | D4 | D4.1, D4.3 |
| 164.308(a)(4)(ii)(C) | Access Establishment and Modification | D4 | D4.1, D4.3 |
| 164.308(a)(5)(ii)(C) | Log-in Monitoring | D8 | D8.1, D8.2 |
| 164.308(a)(5)(ii)(D) | Password Management | D3 | D3.1, D3.4 |

---

## SOC 2 Trust Services Criteria

### CC6: Logical and Physical Access Controls

| Criteria | Description | PAM Domain | PAM Controls |
|----------|-------------|------------|--------------|
| CC6.1 | Logical access security software | D2, D4 | D2.1, D4.1 |
| CC6.2 | Prior to issuing credentials | D4 | D4.3, D4.5 |
| CC6.3 | Credentials management | D3 | D3.1, D3.4 |
| CC6.4 | Access revoked when no longer needed | D4 | D4.4, D4.5 |
| CC6.5 | Access changes authorized | D4 | D4.3 |
| CC6.6 | Access to data protected | D2 | D2.1, D2.2 |
| CC6.7 | Transmission integrity | D2 | D2.3 |
| CC6.8 | Malicious software prevented | D8, D9 | D8.3, D9.3 |

### CC7: System Operations

| Criteria | Description | PAM Domain | PAM Controls |
|----------|-------------|------------|--------------|
| CC7.1 | Detect and monitor security events | D7, D8 | D7.3, D8.1 |
| CC7.2 | Monitor system components | D5, D7 | D5.3, D7.1 |
| CC7.3 | Evaluate security events | D8 | D8.1, D8.4 |
| CC7.4 | Respond to security incidents | D8 | D8.4 |

---

## ISO 27001:2022

### Annex A.9: Access Control

| Control | Description | PAM Domain | PAM Controls |
|---------|-------------|------------|--------------|
| A.9.1.1 | Access control policy | D4 | D4.1 |
| A.9.1.2 | Access to networks and services | D4, D5 | D4.1, D5.1 |
| A.9.2.1 | User registration and de-registration | D1 | D1.1, D1.4 |
| A.9.2.2 | User access provisioning | D4 | D4.1, D4.3 |
| A.9.2.3 | Management of privileged access rights | D4 | D4.1, D4.2, D4.5 |
| A.9.2.4 | Management of secret authentication | D2, D3 | D2.1, D3.1 |
| A.9.2.5 | Review of user access rights | D4 | D4.5 |
| A.9.2.6 | Removal of access rights | D4 | D4.4 |
| A.9.3.1 | Use of secret authentication info | D3 | D3.4 |
| A.9.4.1 | Information access restriction | D4 | D4.1 |
| A.9.4.2 | Secure log-on procedures | D6 | D6.1, D6.2 |
| A.9.4.3 | Password management system | D3 | D3.1, D3.4 |
| A.9.4.4 | Use of privileged utility programs | D9 | D9.2, D9.3 |
| A.9.4.5 | Access control to program source code | D10 | D10.2 |

### Annex A.12: Operations Security

| Control | Description | PAM Domain | PAM Controls |
|---------|-------------|------------|--------------|
| A.12.4.1 | Event logging | D7 | D7.1 |
| A.12.4.2 | Protection of log information | D7 | D7.2 |
| A.12.4.3 | Admin and operator logs | D7 | D7.1 |
| A.12.4.4 | Clock synchronization | D7 | D7.1 |

---

## Quick Reference: Control to Framework Mapping

Use this to quickly identify which frameworks a PAM control satisfies:

| PAM Control | NIST | CIS | PCI | HIPAA | SOC2 | ISO |
|-------------|------|-----|-----|-------|------|-----|
| D1.1 Discovery | AC-2, IA-4 | 5.1 | 8.2.1 | 312(a)(2)(i) | CC6.1 | A.9.2.1 |
| D2.1 Vaulting | AC-6(5) | 5.6 | 8.2.2 | 312(a)(2)(iv) | CC6.1, CC6.6 | A.9.2.4 |
| D3.1 Rotation | IA-5 | 5.2 | 8.3.6 | 308(a)(5)(ii)(D) | CC6.3 | A.9.4.3 |
| D4.1 RBAC | AC-3, AC-6 | 6.7, 6.8 | 7.2.1 | 312(a)(1) | CC6.1 | A.9.2.3 |
| D5.1 Session Isolation | AC-12, AC-17 | - | - | 312(a)(2)(iii) | CC7.2 | A.9.1.2 |
| D6.1 MFA Vault | IA-2(1) | 6.5 | 8.3.1 | 312(d) | CC6.1 | A.9.4.2 |
| D7.1 Audit Logging | AU-2, AU-12 | 8.2 | 10.2 | 312(b) | CC7.1 | A.12.4.1 |
| D8.1 Analytics | AC-2(12), AU-6 | 8.11 | 10.4 | 308(a)(1)(ii)(D) | CC7.3 | - |
| D9.1 Local Admin | AC-6(2) | - | - | - | - | A.9.4.4 |
| D10.2 Secrets Mgmt | - | - | - | - | - | A.9.4.5 |
