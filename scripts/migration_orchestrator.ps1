<#
.SYNOPSIS
    PAM Migration Orchestrator - End-to-end migration automation
.DESCRIPTION
    Orchestrates the complete PAM migration pipeline from discovery through validation.
    Provides checkpoints for human approval between phases.
.PARAMETER Mode
    Pipeline mode: Full, Discovery, Transform, Load, Validate, Status, Init
.PARAMETER ConfigFile
    Path to migration configuration JSON file
.PARAMETER Wave
    Wave number for Load phase (1-5)
.PARAMETER SkipCheckpoints
    Skip human approval checkpoints (use for automation)
.EXAMPLE
    ./migration_orchestrator.ps1 -Mode Init
    ./migration_orchestrator.ps1 -Mode Full -ConfigFile "./migration_config.json"
    ./migration_orchestrator.ps1 -Mode Load -ConfigFile "./migration_config.json" -Wave 1
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [ValidateSet("Full", "Discovery", "Transform", "Load", "Validate", "Status", "Init")]
    [string]$Mode,
    
    [Parameter(Mandatory=$false)]
    [string]$ConfigFile = "./migration_config.json",
    
    [Parameter(Mandatory=$false)]
    [string]$Wave = "1",
    
    [Parameter(Mandatory=$false)]
    [switch]$SkipCheckpoints
)

$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

# ============================================
# BANNER
# ============================================

$banner = @"

  ╔═══════════════════════════════════════════════════════════════╗
  ║       PAM MIGRATION ORCHESTRATOR v1.0                         ║
  ║       CyberArk --> Secret Server                              ║
  ╚═══════════════════════════════════════════════════════════════╝

"@
Write-Host $banner -ForegroundColor Cyan

# ============================================
# HELPER FUNCTIONS
# ============================================

function Initialize-Config {
    return @{
        ProjectName = "PAM_Migration"
        WorkingDirectory = "./pam_migration"
        CyberArk = @{ PVWAUrl = ""; AuthType = "LDAP" }
        SecretServer = @{ Url = "" }
        Options = @{ IncludeNHIAnalysis = $true; BatchSize = 100 }
        State = @{
            CurrentPhase = "NotStarted"
            DiscoveryPath = ""
            TransformPath = ""
            LoadPath = ""
            ValidationPath = ""
            CompletedWaves = @()
            LastUpdated = ""
        }
    }
}

function Get-Checkpoint {
    param([string]$Message)
    
    if ($SkipCheckpoints) {
        Write-Host "[AUTO-APPROVED] $Message" -ForegroundColor Yellow
        return $true
    }
    
    Write-Host ""
    Write-Host ("=" * 60) -ForegroundColor Yellow
    Write-Host "CHECKPOINT: $Message" -ForegroundColor Yellow
    Write-Host ("=" * 60) -ForegroundColor Yellow
    $response = Read-Host "Continue? (Y/N)"
    return ($response -match '^[Yy]')
}

function Update-State {
    param($Config, [string]$Phase, [string]$Path)
    
    $Config.State.CurrentPhase = $Phase
    $Config.State.LastUpdated = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    
    switch ($Phase) {
        "Discovery" { $Config.State.DiscoveryPath = $Path }
        "Transform" { $Config.State.TransformPath = $Path }
        "Load"      { $Config.State.LoadPath = $Path }
        "Validate"  { $Config.State.ValidationPath = $Path }
    }
    
    $Config | ConvertTo-Json -Depth 10 | Out-File $script:ConfigFile -Force
    Write-Host "State saved: Phase=$Phase" -ForegroundColor Gray
}

function Show-Status {
    param($Config)
    
    Write-Host ""
    Write-Host "MIGRATION STATUS" -ForegroundColor Cyan
    Write-Host ("-" * 50)
    Write-Host "  Project:        $($Config.ProjectName)"
    Write-Host "  Current Phase:  $($Config.State.CurrentPhase)"
    Write-Host "  Last Updated:   $($Config.State.LastUpdated)"
    Write-Host ""
    Write-Host "  Phase Outputs:"
    Write-Host "    Discovery:    $(if ($Config.State.DiscoveryPath) { $Config.State.DiscoveryPath } else { '(not run)' })"
    Write-Host "    Transform:    $(if ($Config.State.TransformPath) { $Config.State.TransformPath } else { '(not run)' })"
    Write-Host "    Load:         $(if ($Config.State.LoadPath) { $Config.State.LoadPath } else { '(not run)' })"
    Write-Host "    Validation:   $(if ($Config.State.ValidationPath) { $Config.State.ValidationPath } else { '(not run)' })"
    Write-Host ""
    
    if ($Config.State.CompletedWaves) {
        Write-Host "  Completed Waves: $($Config.State.CompletedWaves -join ', ')"
    }
    Write-Host ""
}

# ============================================
# INIT MODE
# ============================================

if ($Mode -eq "Init") {
    Write-Host "Initializing new migration project..." -ForegroundColor Cyan
    Write-Host ""
    
    $config = Initialize-Config
    
    $config.ProjectName = Read-Host "Project Name [PAM_Migration]"
    if ([string]::IsNullOrEmpty($config.ProjectName)) { $config.ProjectName = "PAM_Migration" }
    
    $config.CyberArk.PVWAUrl = Read-Host "CyberArk PVWA URL"
    $config.SecretServer.Url = Read-Host "Secret Server URL"
    
    $config.WorkingDirectory = Read-Host "Working Directory [./pam_migration]"
    if ([string]::IsNullOrEmpty($config.WorkingDirectory)) { $config.WorkingDirectory = "./pam_migration" }
    
    New-Item -Path $config.WorkingDirectory -ItemType Directory -Force | Out-Null
    $config | ConvertTo-Json -Depth 10 | Out-File $ConfigFile -Force
    
    Write-Host ""
    Write-Host "Configuration saved: $ConfigFile" -ForegroundColor Green
    Write-Host ""
    Write-Host "Next: ./migration_orchestrator.ps1 -Mode Discovery -ConfigFile $ConfigFile" -ForegroundColor Cyan
    exit 0
}

# ============================================
# LOAD CONFIG
# ============================================

if (-not (Test-Path $ConfigFile)) {
    Write-Host "Config not found: $ConfigFile" -ForegroundColor Red
    Write-Host "Run: ./migration_orchestrator.ps1 -Mode Init" -ForegroundColor Yellow
    exit 1
}

$config = Get-Content $ConfigFile | ConvertFrom-Json -AsHashtable

# ============================================
# STATUS MODE
# ============================================

if ($Mode -eq "Status") {
    Show-Status -Config $config
    exit 0
}

# ============================================
# DISCOVERY PHASE
# ============================================

function Invoke-Discovery {
    param($Config)
    
    Write-Host ""
    Write-Host "PHASE 1: DISCOVERY" -ForegroundColor Green
    Write-Host ("=" * 50)
    
    $discoveryScript = Join-Path $scriptDir "discovery_pipeline.ps1"
    
    $params = @{
        PVWAUrl = $Config.CyberArk.PVWAUrl
        AuthType = $Config.CyberArk.AuthType
        OutputPath = Join-Path $Config.WorkingDirectory "exports"
        IncludeNHIAnalysis = $Config.Options.IncludeNHIAnalysis
    }
    
    Write-Host "Running discovery against: $($Config.CyberArk.PVWAUrl)"
    
    $exportPath = & $discoveryScript @params
    
    Update-State -Config $Config -Phase "Discovery" -Path $exportPath
    
    Write-Host ""
    Write-Host "Discovery complete: $exportPath" -ForegroundColor Green
    return $exportPath
}

# ============================================
# TRANSFORM PHASE
# ============================================

function Invoke-Transform {
    param($Config)
    
    Write-Host ""
    Write-Host "PHASE 2: TRANSFORM" -ForegroundColor Green
    Write-Host ("=" * 50)
    
    if (-not $Config.State.DiscoveryPath) {
        Write-Host "ERROR: Discovery must be run first" -ForegroundColor Red
        exit 1
    }
    
    $transformScript = Join-Path $scriptDir "transform_pipeline.ps1"
    
    $params = @{
        InputPath = $Config.State.DiscoveryPath
        OutputPath = Join-Path $Config.WorkingDirectory "transformed"
    }
    
    Write-Host "Transforming data from: $($Config.State.DiscoveryPath)"
    
    $transformPath = & $transformScript @params
    
    Update-State -Config $Config -Phase "Transform" -Path $transformPath
    
    Write-Host ""
    Write-Host "Transform complete: $transformPath" -ForegroundColor Green
    return $transformPath
}

# ============================================
# LOAD PHASE
# ============================================

function Invoke-Load {
    param($Config, [string]$WaveNum)
    
    Write-Host ""
    Write-Host "PHASE 3: LOAD (Wave $WaveNum)" -ForegroundColor Green
    Write-Host ("=" * 50)
    
    if (-not $Config.State.TransformPath) {
        Write-Host "ERROR: Transform must be run first" -ForegroundColor Red
        exit 1
    }
    
    # Change freeze warning
    Write-Host ""
    Write-Host ("!" * 60) -ForegroundColor Red
    Write-Host "  CHANGE FREEZE REQUIRED" -ForegroundColor Red
    Write-Host "  No password changes should occur in CyberArk during load" -ForegroundColor Red
    Write-Host ("!" * 60) -ForegroundColor Red
    Write-Host ""
    
    if (-not (Get-Checkpoint "Confirm change freeze is in effect")) {
        Write-Host "Load cancelled" -ForegroundColor Yellow
        return $null
    }
    
    $loadScript = Join-Path $scriptDir "load_pipeline.ps1"
    
    $params = @{
        TransformPath = $Config.State.TransformPath
        CyberArkUrl = $Config.CyberArk.PVWAUrl
        SecretServerUrl = $Config.SecretServer.Url
        Wave = $WaveNum
        BatchSize = $Config.Options.BatchSize
    }
    
    Write-Host "Loading Wave $WaveNum to: $($Config.SecretServer.Url)"
    
    $loadPath = & $loadScript @params
    
    # Track completed wave
    if (-not $Config.State.CompletedWaves) { $Config.State.CompletedWaves = @() }
    $Config.State.CompletedWaves += $WaveNum
    
    Update-State -Config $Config -Phase "Load" -Path $loadPath
    
    Write-Host ""
    Write-Host "Load complete: $loadPath" -ForegroundColor Green
    return $loadPath
}

# ============================================
# VALIDATE PHASE
# ============================================

function Invoke-Validate {
    param($Config)
    
    Write-Host ""
    Write-Host "PHASE 4: VALIDATE" -ForegroundColor Green
    Write-Host ("=" * 50)
    
    if (-not $Config.State.LoadPath) {
        Write-Host "ERROR: Load must be run first" -ForegroundColor Red
        exit 1
    }
    
    $validateScript = Join-Path $scriptDir "validation_pipeline.ps1"
    
    $params = @{
        LoadPath = $Config.State.LoadPath
        SecretServerUrl = $Config.SecretServer.Url
        RunHeartbeat = $true
    }
    
    Write-Host "Validating migration..."
    
    $result = & $validateScript @params
    
    Update-State -Config $Config -Phase "Validate" -Path $result.ReportPath
    
    Write-Host ""
    Write-Host "Validation complete: $($result.OverallStatus)" -ForegroundColor $(if ($result.OverallStatus -eq "PASS") { "Green" } else { "Yellow" })
    return $result
}

# ============================================
# EXECUTE REQUESTED MODE
# ============================================

switch ($Mode) {
    "Discovery" {
        Invoke-Discovery -Config $config
    }
    
    "Transform" {
        Invoke-Transform -Config $config
    }
    
    "Load" {
        Invoke-Load -Config $config -WaveNum $Wave
    }
    
    "Validate" {
        Invoke-Validate -Config $config
    }
    
    "Full" {
        Write-Host "FULL MIGRATION PIPELINE" -ForegroundColor Cyan
        Write-Host ("=" * 50)
        
        # Discovery
        $discoveryPath = Invoke-Discovery -Config $config
        
        if (-not (Get-Checkpoint "Review discovery results before transform")) {
            Write-Host "Pipeline paused after Discovery" -ForegroundColor Yellow
            exit 0
        }
        
        # Transform
        $transformPath = Invoke-Transform -Config $config
        
        if (-not (Get-Checkpoint "Review transform results before load")) {
            Write-Host "Pipeline paused after Transform" -ForegroundColor Yellow
            exit 0
        }
        
        # Load Wave 1
        $loadPath = Invoke-Load -Config $config -WaveNum "1"
        
        if ($loadPath) {
            # Validate
            $validationResult = Invoke-Validate -Config $config
            
            Write-Host ""
            Write-Host ("=" * 60) -ForegroundColor Green
            Write-Host "  MIGRATION PIPELINE COMPLETE" -ForegroundColor Green
            Write-Host ("=" * 60) -ForegroundColor Green
            Write-Host ""
            Write-Host "  Overall Status: $($validationResult.OverallStatus)"
            Write-Host ""
            Write-Host "  Next Steps:"
            Write-Host "    1. Review validation report"
            Write-Host "    2. Run additional waves: -Mode Load -Wave 2"
            Write-Host "    3. Begin parallel running period"
            Write-Host ""
        }
    }
}

Write-Host ""
Write-Host "Done." -ForegroundColor Gray
