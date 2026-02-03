# PAM Consultant Agent

AI-powered PAM (Privileged Access Management) Security Consultant for enterprise security assessments, compliance gap analysis, remediation planning, and migrations.

## Overview

This toolkit encodes 10+ years of PAM security consulting expertise into reusable automation. Built using the Dan Martell AI Company Operating System framework with RCCF prompts.

### Key Capabilities

| Capability | Description |
|------------|-------------|
| **Security Assessment** | 10 domains, 50 controls, maturity scoring (L1-L3) |
| **Compliance Mapping** | NIST 800-53, PCI-DSS 4.0, HIPAA, SOC2 |
| **NHI Discovery** | Non-human identity detection, risk scoring, wave assignment |
| **Migration Validation** | 10 validation checks for CyberArk to Secret Server migrations |
| **Code Conversion** | CyberArk CCP/AAM to Secret Server SDK conversion |
| **Web Interface** | Streamlit app for remote consultants |

### Vendor Support

- CyberArk PAS
- Delinea Secret Server
- BeyondTrust
- HashiCorp Vault
- Azure PIM / Entra
- AWS IAM / Secrets Manager

## Quick Start

### Installation

```bash
git clone https://github.com/jerm71279/pam-consultant-agent.git
cd pam-consultant-agent
pip install -r requirements.txt
```

### Run Security Assessment

```bash
# Interactive assessment
python scripts/pam_assessor.py --interactive

# With compliance mapping
python scripts/pam_assessor.py --interactive --compliance pci_dss,nist_800_53

# Generate report
python scripts/pam_assessor.py --input answers.json --report assessment.md
```

### Run NHI Discovery

```bash
# Discover non-human identities from audit logs
python scripts/nhi_discovery.py --audit-file audit.csv --output nhis.json

# With AD correlation and markdown output
python scripts/nhi_discovery.py --audit-file audit.csv --ad-export ad.csv --format markdown
```

### Run Migration Validation

```bash
# Validate migration completeness
python scripts/migration_validator.py \
  --source-export cyberark.csv \
  --target-export secretserver.csv \
  --output validation_report.json
```

### Run Web Interface

```bash
cd scripts/
streamlit run web_app.py --server.port 8501
```

## Project Structure

```
pam-consultant-agent/
├── SKILL.md                    # Agent capabilities definition
├── CLAUDE.md                   # Master prompt (Martell style)
├── LIMITATIONS.md              # PowerShell script limitations
├── requirements.txt            # Python dependencies
│
├── scripts/
│   ├── pam_assessor.py         # Security assessment CLI
│   ├── nhi_discovery.py        # NHI discovery and risk scoring
│   ├── migration_validator.py  # Migration validation (10 checks)
│   ├── web_app.py              # Streamlit web interface
│   ├── ccp_code_scanner.py     # CyberArk CCP pattern scanner
│   ├── code_converter.py       # Secret Server code generator
│   ├── generate_wrapper.py     # PAM abstraction layer generator
│   │
│   ├── assessment/             # Assessment module
│   │   ├── questionnaire.py    # Domain questionnaire engine
│   │   ├── scoring.py          # Maturity scoring
│   │   ├── compliance.py       # Compliance gap mapping
│   │   └── reporter.py         # Report generation
│   │
│   ├── utils/                  # Utility modules
│   │   ├── audit_logger.py     # Audit logging
│   │   ├── input_validator.py  # Input validation
│   │   └── progress.py         # Progress tracking
│   │
│   └── *.ps1                   # PowerShell migration pipeline
│
├── config/
│   ├── settings.yaml           # Application settings
│   ├── logging.yaml            # Logging configuration
│   └── compliance_profiles/    # Framework-specific profiles
│
└── references/                 # Knowledge base (12 docs)
    ├── security_assessment_framework.md
    ├── compliance_mapping.md
    ├── automation_quickref.md
    └── ...
```

## Assessment Domains

| Domain | Focus Area | Key Controls |
|--------|-----------|--------------|
| D1 | Discovery & Inventory | Automated discovery, NHI classification |
| D2 | Credential Vaulting | Centralized vault, encryption, HA |
| D3 | Password Management | Rotation, complexity, verification |
| D4 | Access Control | RBAC, JIT, approvals, certification |
| D5 | Session Management | Isolation, recording, monitoring |
| D6 | Multi-Factor Auth | Vault MFA, session MFA |
| D7 | Audit & Compliance | Logging, SIEM, retention |
| D8 | Threat Detection | Behavioral analytics, alerting |
| D9 | Endpoint Privilege | Local admin removal, elevation |
| D10 | Cloud & DevOps | IAM integration, secrets management |

## Maturity Levels

- **L1 (Initial)**: Ad-hoc, manual, reactive — Score 0-33%
- **L2 (Developing)**: Defined processes, partial coverage — Score 34-66%
- **L3 (Optimized)**: Automated, comprehensive, proactive — Score 67-100%

## PowerShell Migration Pipeline

For CyberArk to Secret Server migrations (Windows):

```powershell
# Initialize project
./scripts/migration_orchestrator.ps1 -Mode Init

# Run full pipeline
./scripts/migration_orchestrator.ps1 -Mode Discovery -ConfigFile ./migration_config.json
./scripts/migration_orchestrator.ps1 -Mode Transform -ConfigFile ./migration_config.json
./scripts/migration_orchestrator.ps1 -Mode Load -ConfigFile ./migration_config.json -Wave 1
./scripts/migration_orchestrator.ps1 -Mode Validate -ConfigFile ./migration_config.json
```

**Important:** See `LIMITATIONS.md` for known issues with PowerShell scripts.

## Human Review Gates

Critical decisions require human approval:

| Gate | Trigger | Review Required |
|------|---------|-----------------|
| NHI Classification | Risk >= High | SME validates owner/dependency |
| Code Conversion | CCP code generated | Developer reviews code |
| Migration Wave | Before execution | Change board approval |
| Assessment Findings | Before delivery | Consultant review |

## Author

**Jeremy Smith, CISSP**
- 10+ years Network/Security Engineering
- Elevance Health: Illumio Zero Trust, CyberArk integration
- TruBridge: 600+ hospitals, HIPAA/PCI compliance
- Certifications: CISSP, Security+, Network+, AZ-900

## License

MIT License - See LICENSE file for details.
