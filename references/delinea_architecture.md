# Delinea Secret Server Architecture Reference

## Component Overview

### Secret Server (Core)
- **Purpose**: Credential vault and web interface
- **Architecture**: Windows Server + SQL Server (or SaaS)
- **Equivalent**: CyberArk Vault + PVWA combined
- **Deployment Options**:
  - On-Premises: Windows Server 2019/2022, SQL Server 2019/2022
  - Cloud: Secret Server Cloud (SaaS)
  - Hybrid: On-prem with cloud management

### Distributed Engine
- **Purpose**: Remote password changing in segmented networks
- **Equivalent**: CyberArk CPM
- **Architecture**: Windows service that extends Secret Server reach
- **Communication**: 
  - RabbitMQ (recommended): Ports 5671/5672
  - MemoryMQ: Ports 8671/8672
- **Required For**: Secret Server Cloud customers reaching internal resources

### Remote Password Changing (RPC)
- **Purpose**: Automated password rotation
- **Architecture**: Agentless - uses native protocols
- **Protocols**:
  - Windows/AD: WMI, LDAP, Net API, PowerShell (WinRM)
  - Unix/Linux: SSH, Telnet
  - Databases: Native drivers (Oracle, SQL Server, MySQL, PostgreSQL)
  - Cloud: AWS IAM, Azure AD, Google Cloud APIs
- **50+ Built-in Password Changers**

### Session Recording
- **Purpose**: Session proxy and capture
- **Options**:
  - Protocol Handler: Installed on end-user workstations
  - SSH Proxy: Routes through Secret Server
  - RDP Proxy: Routes through Secret Server or Distributed Engine
  - Advanced Session Recording Agent (ASRA): Optional agent on target servers
  - Session Connector: CyberArk PSM-like functionality on RDS hosts
- **Formats**: WebM or H.264/MP4

### Privilege Manager (Separate Product)
- **Purpose**: Endpoint privilege management
- **Equivalent**: CyberArk EPM
- **Architecture**: Agent on every endpoint
- **Windows Agents**:
  - Core Thycotic Agent
  - Application Control Agent
  - Local Security Agent
- **Sold Separately**: Not included with Secret Server

### REST API
- **Purpose**: Application credential retrieval
- **Equivalent**: CyberArk CCP/AAM
- **Authentication**: OAuth2 client credentials
- **Endpoint**: /api/v1/secrets/{id}/fields/password

### Iris AI (Launched Aug 2025)
- **Purpose**: Anomaly detection
- **Equivalent**: CyberArk PTA
- **Features**: Behavioral analysis, risk scoring

## Key Terminology Mapping

| CyberArk | Secret Server | Notes |
|----------|---------------|-------|
| Safe | Folder | SS folders can nest deeper |
| Platform | Secret Template | May need custom templates |
| Account | Secret | Core credential object |
| Safe Member | Permission | SS has simpler 4-role model |
| CPM | RPC | Remote Password Changing |
| Verify | Heartbeat | Test credential validity |
| Change | Password Change | Rotate password |
| Reconcile | Privileged Change | With elevated account |
| Logon Account | Associated Secret | Auth helper |
| Reconcile Account | Privileged Account | For RPC retry |

## Permission Model

Secret Server uses 4 roles vs CyberArk's 15 granular permissions:

| Secret Server Role | Capabilities |
|-------------------|--------------|
| List | See secret exists |
| View | Read secret values |
| Edit | Modify secret values |
| Owner | Full control including permissions |

### CyberArk → Secret Server Permission Translation

```
ManageSafe + ManageSafeMembers → Owner
AddAccounts / UpdateAccountContent / DeleteAccounts → Edit
RetrieveAccounts / UseAccounts → View
ListAccounts → List
```

**Lost Granularity**:
- UseAccounts vs RetrieveAccounts separation (connect-only vs view password)
- Add vs Delete separation
- CPM trigger permission (handled via RPC settings)
- Dual control/approval workflows (configure in Secret Policy)

## REST API Reference

### Authentication (OAuth2)
```
POST /oauth2/token
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&client_id=<id>&client_secret=<secret>
```

### Get Secret
```
GET /api/v1/secrets/{id}
Authorization: Bearer <token>
```

### Get Password Field
```
GET /api/v1/secrets/{id}/fields/password
Authorization: Bearer <token>
```

### Search Secrets
```
GET /api/v1/secrets?filter.searchText=<query>
Authorization: Bearer <token>
```

### Trigger Heartbeat
```
POST /api/v1/secrets/{id}/heartbeat
Authorization: Bearer <token>
```

## PowerShell Module: Thycotic.SecretServer

```powershell
# Connect
$session = New-TssSession -SecretServer https://ss.domain.com -Credential $cred

# Get Folder
Get-TssFolder -TssSession $session -Id <id>

# Create Folder
New-TssFolder -TssSession $session -FolderName "Name" -ParentFolderId <id>

# Get Secret Template
Get-TssSecretTemplate -TssSession $session -Id <id>

# Create Secret
$stub = Get-TssSecretStub -TssSession $session -SecretTemplateId <id> -FolderId <id>
$stub.Name = "SecretName"
$stub.SetFieldValue('Machine', 'server.domain.com')
$stub.SetFieldValue('Username', 'admin')
$stub.SetFieldValue('Password', 'password')
New-TssSecret -TssSession $session -SecretStub $stub

# Get Secret
Get-TssSecret -TssSession $session -Id <id>

# Trigger Heartbeat
Start-TssSecretHeartbeat -TssSession $session -Id <id>

# Search Secrets
Search-TssSecret -TssSession $session -SearchText "pattern"

# Close Session
Close-TssSession -TssSession $session
```

## Infrastructure Requirements

### On-Premises

| Component | Specification |
|-----------|--------------|
| Secret Server | Windows Server 2022, 8 CPU, 32GB RAM |
| SQL Server | SQL Server 2019/2022, 16GB RAM |
| Distributed Engine | Windows Server, per remote site |
| Load Balancer | F5 / Azure LB / HAProxy |

### Secret Server Cloud
- No infrastructure required
- Distributed Engines for internal network access
- Outbound connectivity only (no inbound firewall rules)
