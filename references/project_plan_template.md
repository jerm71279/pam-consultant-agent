# Project Plan Template

## Document Structure

When generating a PAM migration project plan, include these sections:

## 1. Executive Summary
- Project scope (which CyberArk components)
- Target platform (Secret Server Cloud or On-Prem)
- Timeline overview (12-18 months)
- Key stakeholders

## 2. Environment Assessment
- Current state inventory:
  - Number of Safes
  - Number of Accounts
  - Number of Platforms
  - CCP/AAM integrations count
  - EPM deployment (yes/no, endpoint count)
- Compliance requirements (HIPAA, SOX, PCI-DSS)
- Regional/geographic distribution

## 3. Timeline Overview

### Core PAM Only (12 Months)
| Phase | Months | Focus | Deliverables |
|-------|--------|-------|--------------|
| Pre-Migration | 1-2 | RFP, Assessment, Setup | Secret Server deployed |
| Migration | 3-6 | ETL Execution | Credentials migrated |
| Stabilization | 7-8 | Cutover, SIEM | CyberArk decommissioned |
| Operations | 9-12 | Steady-state | Runbooks, training |

### Full Stack with EPM (15-18 Months)
| Phase | Months | Focus | Deliverables |
|-------|--------|-------|--------------|
| Pre-Migration | 1-2 | RFP, Assessment, Setup | Secret Server deployed |
| PAM Migration | 3-6 | ETL Execution | Credentials migrated |
| PAM Cutover | 7-8 | Cutover, SIEM | CyberArk PAM decommissioned |
| EPM Discovery | 9 | Inventory, tokens | EPM scope documented |
| EPM Migration | 10-14 | Agent removal/replace | Endpoints migrated |
| Steady State | 15-18 | Operations | Full stack complete |

## 4. Phase Details

### Phase 1: Pre-Migration (Months 1-2)
**Objectives:**
- Complete RFP/vendor selection (if not already done)
- Conduct CyberArk environment assessment
- Deploy Secret Server infrastructure
- Configure AD integration

**Deliverables:**
- [ ] CyberArk Inventory Report
- [ ] Integration Map (CCP/AAM applications)
- [ ] Risk Assessment
- [ ] Migration Complexity Score
- [ ] Secret Server infrastructure deployed
- [ ] AD integration configured
- [ ] Backup strategy validated

**Key Activities:**
- Week 1-2: RFP participation, vendor evaluation
- Week 3-4: CyberArk assessment, inventory export
- Week 5-6: Secret Server deployment
- Week 7-8: AD integration, backup configuration

### Phase 2: ETL Migration (Months 3-6)
**Objectives:**
- Extract all data from CyberArk
- Transform to Secret Server format
- Load credentials into Secret Server
- Validate migration accuracy

**Deliverables:**
- [ ] Safes.csv, Accounts.csv, SafeMembers.csv, Platforms.csv
- [ ] FolderMapping.json, TemplateMapping.json
- [ ] TransformedSecrets.csv
- [ ] LoadResults.csv
- [ ] HeartbeatResults.csv

**Key Activities:**
- Month 3: EXTRACT phase
- Month 3-4: TRANSFORM phase
- Month 5: LOAD phase (with change freeze)
- Month 5-6: VALIDATE phase

**Critical Milestone:** Change freeze before password extraction

### Phase 3: Cutover & Stabilization (Months 7-8)
**Objectives:**
- Run parallel period (2-4 weeks)
- Archive CyberArk data (recordings, audit logs)
- Decommission CyberArk PAM
- Configure SIEM integration

**Deliverables:**
- [ ] Parallel running report
- [ ] PSM recordings archived
- [ ] Audit logs exported
- [ ] SIEM integration configured
- [ ] Alerting rules active
- [ ] DNS/URL cutover complete

**Key Activities:**
- Week 1-2: Parallel running, daily monitoring
- Week 3: Archive PSM recordings, export audit logs
- Week 4: CyberArk access disabled, DNS cutover
- Week 5-8: SIEM integration, alerting configuration

### Phase 4: EPM Migration (Months 9-14, If In Scope)
**Objectives:**
- Inventory EPM deployment
- Generate secure tokens
- Remove/replace EPM agents
- Decommission EPM console

**Deliverables:**
- [ ] EPM endpoint inventory
- [ ] Secure token inventory
- [ ] Removal/replacement status by endpoint
- [ ] EPM console decommissioned

**Key Activities:**
- Month 9: Discovery, token generation
- Month 10: Pilot removal (50-100 endpoints)
- Month 11-13: Staged removal by department
- Month 14: Validation, console decommission

### Phase 5: Steady-State Operations (Months 9-12 or 15-18)
**Objectives:**
- Create operational runbooks
- Train NOC team
- Optimize policies
- Establish ongoing operations

**Deliverables:**
- [ ] 9 operational runbooks
- [ ] NOC training complete
- [ ] Monthly reporting established
- [ ] DR test completed
- [ ] Knowledge transfer complete

**Required Runbooks:**
1. Account Onboarding
2. Account Offboarding
3. Password Rotation Troubleshooting
4. Heartbeat Failure Triage
5. Emergency Break-Glass Access
6. User Access Request
7. Incident Response - Compromised Credential
8. Disaster Recovery
9. Version Upgrade

## 5. Risk Assessment

| Risk | Likelihood | Impact | Mitigation |
|------|------------|--------|------------|
| CCP/AAM conversion failures | High | Critical | Code scanner, dedicated wave, application owner involvement |
| NHI discovery incomplete | Medium | High | Multiple discovery methods, extended discovery phase |
| Permission translation disputes | Medium | Medium | Stakeholder approval matrix, document lost granularity |
| Change freeze extension | Low | High | Clear communication, executive sponsorship |
| EPM token expiration | Medium | High | Generate 90-day tokens, batch removals |

## 6. Success Criteria

| Metric | Target | Measurement |
|--------|--------|-------------|
| Credentials migrated | 100% | Count comparison |
| Heartbeat success rate | >95% | Heartbeat validation |
| RPC success rate | >95% | RPC testing |
| SIEM integration | Complete | Alert testing |
| Runbooks created | All 9 | Document review |
| NOC training | 100% | Training completion |
| CyberArk decommissioned | Complete | Access disabled |

## 7. Resource Requirements

| Role | Responsibility | Duration |
|------|----------------|----------|
| PAM Engineer | Design, implement, migrate | 12-18 months |
| NOC Team | Operational support, monitoring | Ongoing |
| Customer IT | Approvals, UAT, integrations | As needed |
| Vendor (Delinea) | Support, professional services | As needed |
| Application Owners | CCP/AAM conversion testing | Wave 5 |

## 8. Communication Plan

| Audience | Frequency | Content |
|----------|-----------|---------|
| Executive Sponsors | Monthly | Status, risks, decisions |
| Project Team | Weekly | Progress, blockers |
| End Users | Pre-cutover | Training, timeline |
| NOC Team | Pre-operations | Runbook walkthroughs |
