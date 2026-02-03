# CyberArk Architecture Reference

## Component Overview

### Vault (Digital Vault)
- **Purpose**: Encrypted credential storage, master encryption key management
- **Architecture**: Requires dedicated physical server (not virtual) for on-premises
- **OS**: Windows Server 2019/2022, hardened configuration
- **Resources**: 32-256 GB RAM depending on scale
- **Network**: Must be in segmented secure zone
- **HA Options**: Digital Cluster Vault (active-passive with shared SAN)

### PVWA (Password Vault Web Access)
- **Purpose**: Web interface for users and administrators
- **Architecture**: Can be virtualized, load-balanced
- **Ports**: 443 (HTTPS)
- **HA Options**: Multiple instances behind load balancer

### CPM (Central Policy Manager)
- **Purpose**: Automated password rotation
- **Architecture**: Agentless - uses native protocols to connect to targets
- **Protocols**: 
  - Windows/AD: SMB, IPC$, LDAP
  - Unix/Linux: SSH
  - Databases: ODBC, native drivers
  - Network devices: SSH, Telnet
  - Cloud: REST APIs
- **Plugin Types**: C++ plugins, .NET SDK plugins, Terminal Plugin Controller

### PSM (Privileged Session Manager)
- **Purpose**: Session proxy, recording, and isolation
- **Architecture**: Jump server model - users connect to PSM, PSM connects to target
- **Key Benefit**: Credentials never reach end-user workstation
- **Ports**: 
  - 3389 (RDP direct)
  - 443 (HTML5 Gateway)
  - HTTPS tunneling (RD Gateway)
- **PSMP**: PSM for SSH (Unix/Linux sessions)

### PTA (Privileged Threat Analytics)
- **Purpose**: Behavioral analysis, anomaly detection
- **Architecture**: Collects logs from Vault, analyzes patterns
- **Integration**: SIEM, SOAR platforms
- **Alerts**: Unusual access times, failed attempts, credential theft indicators

### EPM (Endpoint Privilege Manager)
- **Purpose**: Endpoint least-privilege enforcement, application control
- **Architecture**: Agent on every managed endpoint
- **Components**:
  - vf_agent.exe: Main service
  - vfdrv.sys: Kernel driver (application interception)
  - vfnet.sys: Network driver
  - vfpd.sys: Self-defense protection
  - CybKernelTracker.sys: Threat detection
- **Resources**: <1% CPU, 20-50MB RAM, ~100MB disk
- **Self-Defense**: Requires secure token for removal when enabled

### CCP/AAM (Central Credential Provider / Application Access Manager)
- **Purpose**: Application credential retrieval
- **CCP (Agentless)**:
  - REST API endpoint on IIS server
  - Applications call: GET /AIMWebService/api/Accounts
  - Authentication: AppID + IP allowlist
- **AAM/CP (Agent-Based)**:
  - Agent on application server
  - Local credential caching
  - Higher security for mission-critical apps

## Deployment Patterns

### On-Premises (Self-Hosted)
- Customer owns all infrastructure
- Vault requires physical server
- Other components can be virtualized
- Full control, full responsibility

### Privilege Cloud (SaaS)
- CyberArk hosts Vault in their cloud
- Customer deploys connectors:
  - CPM (password rotation)
  - PSM (session management)
  - Identity Connector
  - Secure Tunnel (outbound-only SSH tunneling)
- Benefits: Automatic updates, 99% SLA, no physical server

### Hybrid
- Mix of on-premises and cloud components
- Satellite Vaults for geographic distribution
- Up to 5 read-only replicas

## Key Terminology

| Term | Definition |
|------|------------|
| Safe | Container for related credentials (like a folder) |
| Account | Individual credential (username + password + metadata) |
| Platform | Credential type definition (rotation rules, connection method) |
| Policy | Access rules (who can retrieve, when, dual control) |
| Reconcile Account | Privileged account used when CPM rotation fails |
| Logon Account | Account used to authenticate before rotating target |
| Object | Account property name used in CCP queries |

## CCP API Reference

### Retrieve Password
```
GET /AIMWebService/api/Accounts?AppID=<appid>&Safe=<safe>&Object=<object>
```

### Response
```json
{
  "Content": "<password>",
  "UserName": "<username>",
  "Address": "<target>",
  "Safe": "<safe>",
  "Folder": "Root",
  "Name": "<account_name>"
}
```

### Error Codes
| Code | Meaning |
|------|---------|
| APPAP004E | Authentication failed (bad AppID) |
| APPAP005E | Access denied (no permission) |
| APPAP006E | Account not found |
| APPAP007E | Multiple matches (ambiguous query) |

## PowerShell Module: psPAS

```powershell
# Connect
New-PASSession -BaseURI https://pvwa.domain.com -Credential $cred -Type LDAP

# List Safes
Get-PASSafe

# List Accounts
Get-PASAccount

# Get Password
Get-PASAccountPassword -AccountID <id> -Reason "Migration"

# Get Safe Members
Get-PASSafeMember -SafeName <safe>

# Export Platform
Export-PASPlatform -PlatformID <id> -Path platform.zip

# Close Session
Close-PASSession
```
