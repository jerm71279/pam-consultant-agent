#!/usr/bin/env python3
"""
Non-Human Identity (NHI) Discovery Tool

Discovers and classifies Non-Human Identities from CyberArk audit logs,
correlates with owner information, maps dependencies, and assigns migration waves.

Usage:
    python nhi_discovery.py --audit-file audit.csv --output nhis.json
    python nhi_discovery.py --audit-file audit.csv --ad-export ad.csv --output nhis.json
    python nhi_discovery.py --audit-file audit.csv --ccp-scan scan.json --format markdown
"""

import argparse
import csv
import json
import re
import sys
import os
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from collections import defaultdict

# Add parent directory for imports
sys.path.insert(0, str(Path(__file__).parent))

try:
    from utils.audit_logger import AuditLogger
    from utils.progress import ProgressTracker
except ImportError:
    AuditLogger = None
    ProgressTracker = None


@dataclass
class NHI:
    """Non-Human Identity discovered from audit logs."""
    account_id: str
    account_name: str
    safe_name: str
    platform: str
    target_address: str

    # Usage profile
    access_count: int = 0
    access_frequency: str = "unknown"  # daily average
    access_pattern: str = "unknown"    # CCP/Service/Task/etc
    last_accessed: Optional[str] = None
    first_accessed: Optional[str] = None
    accessed_by: List[str] = field(default_factory=list)  # Applications/services using this

    # Classification
    category: str = "unknown"  # service_account, scheduled_task, application, api_key
    risk_level: str = "medium"  # low, medium, high, critical
    risk_score: int = 0
    migration_wave: int = 3  # Default wave

    # Owner information
    owner_name: Optional[str] = None
    owner_email: Optional[str] = None
    owner_team: Optional[str] = None
    owner_status: str = "unknown"  # available, busy, unknown, departed

    # Dependencies
    dependencies: List[str] = field(default_factory=list)
    code_locations: List[str] = field(default_factory=list)
    services: List[str] = field(default_factory=list)

    # Risk factors
    risk_factors: Dict[str, int] = field(default_factory=dict)

    # Migration
    requires_maintenance_window: bool = False
    notes: Optional[str] = None


@dataclass
class DiscoveryResult:
    """Results from NHI discovery process."""
    total_accounts_analyzed: int
    total_nhis_found: int
    nhis: List[NHI]

    # By category
    by_category: Dict[str, int] = field(default_factory=dict)
    by_risk_level: Dict[str, int] = field(default_factory=dict)
    by_migration_wave: Dict[int, int] = field(default_factory=dict)

    # Summary
    critical_nhis: int = 0
    high_risk_nhis: int = 0
    requires_human_review: List[str] = field(default_factory=list)

    # Metadata
    discovery_date: str = field(default_factory=lambda: datetime.now().isoformat())
    environment: str = "production"


class NHIDiscovery:
    """
    Discovers and classifies Non-Human Identities.

    NHI Categories:
    - Service Accounts: Windows services, Linux daemons
    - Application Credentials: CCP/AAM integrations
    - Scheduled Tasks: Batch jobs, cron jobs
    - API Keys: REST API authentication
    - DevOps Credentials: CI/CD pipelines
    """

    # Risk scoring factors
    RISK_FACTORS = {
        "access_frequency": {
            "low": 1,      # <10/day
            "medium": 2,   # 10-100/day
            "high": 3      # >100/day
        },
        "business_criticality": {
            "dev": 1,
            "internal": 2,
            "customer-facing": 3
        },
        "documentation": {
            "documented": 1,
            "partial": 2,
            "unknown": 3
        },
        "owner_status": {
            "available": 1,
            "busy": 2,
            "unknown": 3
        },
        "code_changes_required": {
            "none": 1,
            "config": 2,
            "code": 3
        }
    }

    # Classification patterns
    NHI_PATTERNS = {
        "service_account": [
            r"svc[-_]",
            r"[-_]svc$",
            r"^sa[-_]",
            r"service[-_]",
            r"daemon[-_]",
        ],
        "scheduled_task": [
            r"[-_]task$",
            r"^batch[-_]",
            r"^job[-_]",
            r"cron[-_]",
            r"scheduled[-_]",
        ],
        "application": [
            r"^app[-_]",
            r"[-_]app$",
            r"^ccp[-_]",
            r"^aam[-_]",
            r"api[-_]",
        ],
        "devops": [
            r"^jenkins[-_]",
            r"^azure[-_]devops",
            r"^github[-_]",
            r"^gitlab[-_]",
            r"^terraform[-_]",
            r"cicd[-_]",
        ]
    }

    # CCP/AAM access patterns indicating programmatic access
    PROGRAMMATIC_PATTERNS = [
        r"CCP",
        r"AAM",
        r"Central Credential Provider",
        r"Application Identity Manager",
        r"SDK",
        r"REST API",
        r"PACLI",
    ]

    def __init__(self, environment: str = "production"):
        """
        Initialize NHI discovery.

        Args:
            environment: Environment context (dev/staging/production)
        """
        self.environment = environment
        self.audit_logger = AuditLogger("nhi_discovery") if AuditLogger else None
        self.accounts: Dict[str, Dict] = {}  # account_id -> account info
        self.access_patterns: Dict[str, List[Dict]] = defaultdict(list)  # account_id -> access records
        self.ad_users: Dict[str, Dict] = {}  # username -> AD info
        self.ccp_scan_results: Dict[str, List] = {}  # account_name -> code locations

    def parse_audit_logs(self, audit_file: str, progress: Optional[ProgressTracker] = None) -> int:
        """
        Parse CyberArk audit log CSV file.

        Expected columns:
        - AccountID or id
        - AccountName or name
        - SafeName or safe
        - Action or activity
        - PerformedBy or user
        - Timestamp or date
        - ClientApp or client (optional)
        - Address or target (optional)

        Args:
            audit_file: Path to audit log CSV
            progress: Optional progress tracker

        Returns:
            Number of records processed
        """
        records_processed = 0

        with open(audit_file, 'r', newline='', encoding='utf-8-sig') as f:
            reader = csv.DictReader(f)

            # Normalize column names
            fieldnames = [fn.lower().strip() for fn in reader.fieldnames]

            for row in reader:
                # Normalize keys
                row = {k.lower().strip(): v for k, v in row.items()}

                account_id = row.get('accountid') or row.get('id') or row.get('account_id', '')
                account_name = row.get('accountname') or row.get('name') or row.get('account_name', '')
                safe_name = row.get('safename') or row.get('safe') or row.get('safe_name', '')

                if not account_id and not account_name:
                    continue

                # Generate ID if missing
                if not account_id:
                    account_id = f"{safe_name}_{account_name}"

                # Store account info
                if account_id not in self.accounts:
                    self.accounts[account_id] = {
                        'account_id': account_id,
                        'account_name': account_name,
                        'safe_name': safe_name,
                        'platform': row.get('platform') or row.get('platformid', 'Unknown'),
                        'target_address': row.get('address') or row.get('target', ''),
                    }

                # Store access record
                access_record = {
                    'action': row.get('action') or row.get('activity', ''),
                    'performed_by': row.get('performedby') or row.get('user', ''),
                    'timestamp': row.get('timestamp') or row.get('date', ''),
                    'client_app': row.get('clientapp') or row.get('client', 'Unknown'),
                    'source_ip': row.get('sourceip') or row.get('ip', ''),
                }
                self.access_patterns[account_id].append(access_record)

                records_processed += 1
                if progress:
                    progress.update(1)

        return records_processed

    def load_ad_export(self, ad_file: str) -> int:
        """
        Load Active Directory export for owner correlation.

        Expected columns:
        - samaccountname or username
        - displayname or name
        - mail or email
        - department or team
        - manager
        - enabled or status

        Args:
            ad_file: Path to AD export CSV

        Returns:
            Number of users loaded
        """
        users_loaded = 0

        with open(ad_file, 'r', newline='', encoding='utf-8-sig') as f:
            reader = csv.DictReader(f)

            for row in reader:
                row = {k.lower().strip(): v for k, v in row.items()}

                username = row.get('samaccountname') or row.get('username', '')
                if not username:
                    continue

                self.ad_users[username.lower()] = {
                    'username': username,
                    'display_name': row.get('displayname') or row.get('name', ''),
                    'email': row.get('mail') or row.get('email', ''),
                    'department': row.get('department') or row.get('team', ''),
                    'manager': row.get('manager', ''),
                    'enabled': row.get('enabled') or row.get('status', 'True'),
                }
                users_loaded += 1

        return users_loaded

    def load_ccp_scan(self, scan_file: str) -> int:
        """
        Load CCP code scanner results for dependency mapping.

        Args:
            scan_file: Path to CCP scan JSON file (from ccp_code_scanner.py)

        Returns:
            Number of matches loaded
        """
        with open(scan_file, 'r') as f:
            data = json.load(f)

        matches_loaded = 0

        # Handle different output formats from ccp_code_scanner.py
        matches = data.get('matches', data.get('results', []))
        if isinstance(matches, dict):
            matches = matches.get('matches', [])

        for match in matches:
            account_ref = match.get('account_name') or match.get('account', '')
            safe_ref = match.get('safe_name') or match.get('safe', '')
            file_path = match.get('file_path') or match.get('file', '')

            # Try to map to known accounts
            for account_id, account in self.accounts.items():
                if (account['account_name'] == account_ref or
                    account['safe_name'] == safe_ref or
                    account_ref in account['account_name']):

                    if account['account_name'] not in self.ccp_scan_results:
                        self.ccp_scan_results[account['account_name']] = []
                    self.ccp_scan_results[account['account_name']].append(file_path)
                    matches_loaded += 1

        return matches_loaded

    def _classify_account(self, account_name: str) -> str:
        """Classify account by name pattern."""
        name_lower = account_name.lower()

        for category, patterns in self.NHI_PATTERNS.items():
            for pattern in patterns:
                if re.search(pattern, name_lower, re.IGNORECASE):
                    return category

        return "unknown"

    def _is_programmatic_access(self, access_records: List[Dict]) -> Tuple[bool, List[str]]:
        """
        Determine if access pattern indicates programmatic (NHI) usage.

        Returns:
            Tuple of (is_programmatic, list of accessor names)
        """
        programmatic_accessors = set()

        for record in access_records:
            performed_by = record.get('performed_by', '')
            client_app = record.get('client_app', '')
            action = record.get('action', '')

            # Check for programmatic patterns
            for pattern in self.PROGRAMMATIC_PATTERNS:
                if re.search(pattern, performed_by, re.IGNORECASE):
                    programmatic_accessors.add(performed_by)
                if re.search(pattern, client_app, re.IGNORECASE):
                    programmatic_accessors.add(f"{client_app}")

            # Non-PVWA access is likely programmatic
            if client_app and client_app.upper() != "PVWA":
                programmatic_accessors.add(f"{client_app}:{performed_by}")

            # High-frequency password retrieval
            if "retrieve" in action.lower() or "get password" in action.lower():
                programmatic_accessors.add(performed_by)

        is_programmatic = len(programmatic_accessors) > 0
        return is_programmatic, list(programmatic_accessors)

    def _calculate_access_frequency(self, access_records: List[Dict]) -> Tuple[str, float]:
        """
        Calculate daily access frequency.

        Returns:
            Tuple of (frequency_level, daily_average)
        """
        if not access_records:
            return "unknown", 0

        # Parse timestamps
        timestamps = []
        for record in access_records:
            ts = record.get('timestamp', '')
            if ts:
                try:
                    # Try common formats
                    for fmt in ["%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%m/%d/%Y %H:%M:%S"]:
                        try:
                            dt = datetime.strptime(ts.split('.')[0], fmt)
                            timestamps.append(dt)
                            break
                        except ValueError:
                            continue
                except Exception:
                    pass

        if not timestamps:
            return "unknown", 0

        timestamps.sort()
        date_range = (timestamps[-1] - timestamps[0]).days + 1
        daily_average = len(timestamps) / max(date_range, 1)

        if daily_average < 10:
            return "low", daily_average
        elif daily_average < 100:
            return "medium", daily_average
        else:
            return "high", daily_average

    def _calculate_risk_score(self, nhi: NHI) -> int:
        """Calculate risk score based on factors."""
        score = 0
        factors = {}

        # Access frequency
        freq_score = self.RISK_FACTORS["access_frequency"].get(nhi.access_frequency, 2)
        factors["access_frequency"] = freq_score
        score += freq_score

        # Documentation (assume unknown if no notes)
        doc_score = 3 if nhi.owner_name is None else 1
        factors["documentation"] = doc_score
        score += doc_score

        # Owner status
        owner_score = self.RISK_FACTORS["owner_status"].get(nhi.owner_status, 3)
        factors["owner_status"] = owner_score
        score += owner_score

        # Code changes required (CCP/AAM needs code changes)
        if nhi.code_locations:
            code_score = 3
        elif nhi.category == "application":
            code_score = 3
        elif nhi.category in ["service_account", "scheduled_task"]:
            code_score = 2
        else:
            code_score = 1
        factors["code_changes_required"] = code_score
        score += code_score

        # Business criticality (assume internal unless patterns indicate otherwise)
        crit_score = 2  # Default to internal
        if any(x in nhi.safe_name.lower() for x in ['prod', 'production', 'prd']):
            crit_score = 3
        elif any(x in nhi.safe_name.lower() for x in ['dev', 'test', 'sandbox']):
            crit_score = 1
        factors["business_criticality"] = crit_score
        score += crit_score

        nhi.risk_factors = factors
        return score

    def _determine_risk_level(self, score: int) -> str:
        """Determine risk level from score."""
        if score <= 8:
            return "low"
        elif score <= 12:
            return "medium"
        elif score <= 14:
            return "high"
        else:
            return "critical"

    def _assign_migration_wave(self, nhi: NHI) -> int:
        """
        Assign migration wave based on NHI characteristics.

        Wave assignments:
        - Wave 1: Test accounts, low risk
        - Wave 2: Dormant accounts (no recent access)
        - Wave 3: Low-frequency service accounts
        - Wave 4: High-frequency services, scheduled tasks
        - Wave 5: Critical CCP/AAM integrations (last)
        """
        # Critical CCP always last
        if nhi.category == "application" and nhi.code_locations:
            return 5

        # High frequency or critical risk
        if nhi.risk_level == "critical" or nhi.access_frequency == "high":
            nhi.requires_maintenance_window = True
            return 4

        # High risk
        if nhi.risk_level == "high":
            return 4

        # Dormant (no access in analyzed period)
        if nhi.access_count == 0:
            return 2

        # Low frequency
        if nhi.access_frequency == "low":
            return 3

        # Default
        return 3

    def _correlate_owner(self, nhi: NHI) -> None:
        """Correlate NHI with owner from AD export."""
        if not self.ad_users:
            return

        # Try to find owner by account name patterns
        account_lower = nhi.account_name.lower()

        # Look for owner patterns: owner-accountname, accountname.owner, etc.
        for username, user_info in self.ad_users.items():
            if (username in account_lower or
                account_lower in username or
                user_info.get('display_name', '').lower() in account_lower):

                nhi.owner_name = user_info.get('display_name', username)
                nhi.owner_email = user_info.get('email', '')
                nhi.owner_team = user_info.get('department', '')
                nhi.owner_status = "available" if user_info.get('enabled', 'True').lower() == 'true' else "departed"
                break

    def discover_nhis(self) -> DiscoveryResult:
        """
        Discover and classify all NHIs from loaded data.

        Returns:
            DiscoveryResult with all discovered NHIs
        """
        nhis = []

        for account_id, account_info in self.accounts.items():
            access_records = self.access_patterns.get(account_id, [])

            # Check if this looks like programmatic access
            is_programmatic, accessors = self._is_programmatic_access(access_records)

            # Also classify by name patterns
            category = self._classify_account(account_info['account_name'])

            # Skip if clearly human and no programmatic access
            if not is_programmatic and category == "unknown":
                continue

            # Calculate access frequency
            freq_level, freq_avg = self._calculate_access_frequency(access_records)

            # Get timestamps
            timestamps = [r.get('timestamp', '') for r in access_records if r.get('timestamp')]
            timestamps.sort()

            # Create NHI object
            nhi = NHI(
                account_id=account_id,
                account_name=account_info['account_name'],
                safe_name=account_info['safe_name'],
                platform=account_info['platform'],
                target_address=account_info['target_address'],
                access_count=len(access_records),
                access_frequency=freq_level,
                access_pattern="CCP/AAM" if is_programmatic else "Direct",
                last_accessed=timestamps[-1] if timestamps else None,
                first_accessed=timestamps[0] if timestamps else None,
                accessed_by=accessors,
                category=category if category != "unknown" else ("application" if is_programmatic else "service_account"),
                code_locations=self.ccp_scan_results.get(account_info['account_name'], [])
            )

            # Correlate owner
            self._correlate_owner(nhi)

            # Calculate risk
            nhi.risk_score = self._calculate_risk_score(nhi)
            nhi.risk_level = self._determine_risk_level(nhi.risk_score)

            # Assign migration wave
            nhi.migration_wave = self._assign_migration_wave(nhi)

            nhis.append(nhi)

        # Build result
        by_category = defaultdict(int)
        by_risk_level = defaultdict(int)
        by_migration_wave = defaultdict(int)
        requires_review = []

        for nhi in nhis:
            by_category[nhi.category] += 1
            by_risk_level[nhi.risk_level] += 1
            by_migration_wave[nhi.migration_wave] += 1

            if nhi.risk_level in ["high", "critical"]:
                requires_review.append(nhi.account_name)

        result = DiscoveryResult(
            total_accounts_analyzed=len(self.accounts),
            total_nhis_found=len(nhis),
            nhis=sorted(nhis, key=lambda x: (-x.risk_score, x.account_name)),
            by_category=dict(by_category),
            by_risk_level=dict(by_risk_level),
            by_migration_wave=dict(by_migration_wave),
            critical_nhis=by_risk_level.get("critical", 0),
            high_risk_nhis=by_risk_level.get("high", 0),
            requires_human_review=requires_review,
            environment=self.environment
        )

        return result


def format_csv(result: DiscoveryResult) -> str:
    """Format discovery results as CSV."""
    lines = []
    headers = [
        "Account ID", "Account Name", "Safe", "Platform", "Target",
        "Category", "Risk Level", "Risk Score", "Migration Wave",
        "Access Count", "Access Frequency", "Accessors",
        "Owner", "Owner Email", "Owner Team", "Owner Status",
        "Maintenance Window", "Code Locations"
    ]
    lines.append(",".join(headers))

    for nhi in result.nhis:
        row = [
            nhi.account_id,
            nhi.account_name,
            nhi.safe_name,
            nhi.platform,
            nhi.target_address,
            nhi.category,
            nhi.risk_level,
            str(nhi.risk_score),
            str(nhi.migration_wave),
            str(nhi.access_count),
            nhi.access_frequency,
            "; ".join(nhi.accessed_by[:5]),  # Limit accessors
            nhi.owner_name or "",
            nhi.owner_email or "",
            nhi.owner_team or "",
            nhi.owner_status,
            "Yes" if nhi.requires_maintenance_window else "No",
            "; ".join(nhi.code_locations[:3])  # Limit code locations
        ]
        # Escape commas and quotes
        row = [f'"{v.replace(chr(34), chr(34)+chr(34))}"' if ',' in v or '"' in v else v for v in row]
        lines.append(",".join(row))

    return "\n".join(lines)


def format_json(result: DiscoveryResult) -> str:
    """Format discovery results as JSON."""
    data = {
        "summary": {
            "total_accounts_analyzed": result.total_accounts_analyzed,
            "total_nhis_found": result.total_nhis_found,
            "by_category": result.by_category,
            "by_risk_level": result.by_risk_level,
            "by_migration_wave": result.by_migration_wave,
            "critical_nhis": result.critical_nhis,
            "high_risk_nhis": result.high_risk_nhis,
            "requires_human_review": result.requires_human_review,
            "discovery_date": result.discovery_date,
            "environment": result.environment
        },
        "nhis": [asdict(nhi) for nhi in result.nhis]
    }
    return json.dumps(data, indent=2)


def format_markdown(result: DiscoveryResult) -> str:
    """Format discovery results as Markdown report."""
    lines = []

    lines.append("# Non-Human Identity (NHI) Discovery Report")
    lines.append("")
    lines.append(f"**Discovery Date:** {result.discovery_date}")
    lines.append(f"**Environment:** {result.environment}")
    lines.append("")
    lines.append("---")
    lines.append("")

    # Summary
    lines.append("## Summary")
    lines.append("")
    lines.append(f"| Metric | Value |")
    lines.append("|--------|-------|")
    lines.append(f"| Accounts Analyzed | {result.total_accounts_analyzed} |")
    lines.append(f"| NHIs Discovered | {result.total_nhis_found} |")
    lines.append(f"| Critical Risk NHIs | {result.critical_nhis} |")
    lines.append(f"| High Risk NHIs | {result.high_risk_nhis} |")
    lines.append(f"| Requires Human Review | {len(result.requires_human_review)} |")
    lines.append("")

    # By Category
    lines.append("### By Category")
    lines.append("")
    lines.append("| Category | Count |")
    lines.append("|----------|-------|")
    for cat, count in sorted(result.by_category.items()):
        lines.append(f"| {cat} | {count} |")
    lines.append("")

    # By Risk Level
    lines.append("### By Risk Level")
    lines.append("")
    lines.append("| Risk Level | Count |")
    lines.append("|------------|-------|")
    for level in ["critical", "high", "medium", "low"]:
        count = result.by_risk_level.get(level, 0)
        lines.append(f"| {level.upper()} | {count} |")
    lines.append("")

    # By Migration Wave
    lines.append("### By Migration Wave")
    lines.append("")
    lines.append("| Wave | Count | Description |")
    lines.append("|------|-------|-------------|")
    wave_desc = {
        1: "Test/Low risk",
        2: "Dormant accounts",
        3: "Low-frequency services",
        4: "High-frequency/High-risk",
        5: "Critical CCP/AAM"
    }
    for wave in range(1, 6):
        count = result.by_migration_wave.get(wave, 0)
        lines.append(f"| Wave {wave} | {count} | {wave_desc.get(wave, '')} |")
    lines.append("")

    # Human Review Required
    if result.requires_human_review:
        lines.append("## Accounts Requiring Human Review")
        lines.append("")
        lines.append("The following accounts have HIGH or CRITICAL risk scores:")
        lines.append("")
        for account in result.requires_human_review:
            lines.append(f"- {account}")
        lines.append("")

    # Detailed NHI List
    lines.append("## Detailed NHI List")
    lines.append("")
    lines.append("| Account | Safe | Category | Risk | Wave | Access/Day | Owner |")
    lines.append("|---------|------|----------|------|------|------------|-------|")

    for nhi in result.nhis[:50]:  # Limit to top 50
        owner = nhi.owner_name or "Unknown"
        lines.append(f"| {nhi.account_name} | {nhi.safe_name} | {nhi.category} | {nhi.risk_level.upper()} | {nhi.migration_wave} | {nhi.access_frequency} | {owner} |")

    if len(result.nhis) > 50:
        lines.append("")
        lines.append(f"*... and {len(result.nhis) - 50} more NHIs*")

    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("*Report generated by PAM Consultant Agent NHI Discovery Tool*")

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Non-Human Identity (NHI) Discovery Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --audit-file audit.csv --output nhis.json
  %(prog)s --audit-file audit.csv --ad-export ad.csv --format csv
  %(prog)s --audit-file audit.csv --ccp-scan scan.json --format markdown
        """
    )

    # Input options
    input_group = parser.add_argument_group("Input Options")
    input_group.add_argument(
        "--audit-file",
        type=str,
        required=True,
        metavar="FILE",
        help="CyberArk audit log CSV file (required)"
    )
    input_group.add_argument(
        "--accounts-file",
        type=str,
        metavar="FILE",
        help="CyberArk account export CSV (optional, supplements audit data)"
    )
    input_group.add_argument(
        "--ad-export",
        type=str,
        metavar="FILE",
        help="Active Directory export CSV for owner correlation"
    )
    input_group.add_argument(
        "--ccp-scan",
        type=str,
        metavar="FILE",
        help="CCP code scanner JSON output for dependency mapping"
    )

    # Output options
    output_group = parser.add_argument_group("Output Options")
    output_group.add_argument(
        "--output", "-o",
        type=str,
        metavar="FILE",
        help="Output file path"
    )
    output_group.add_argument(
        "--format", "-f",
        type=str,
        choices=["json", "csv", "markdown"],
        default="json",
        help="Output format (default: json)"
    )

    # Filter options
    filter_group = parser.add_argument_group("Filter Options")
    filter_group.add_argument(
        "--risk-threshold",
        type=str,
        choices=["low", "medium", "high", "critical"],
        default="low",
        help="Minimum risk level to include (default: low)"
    )
    filter_group.add_argument(
        "--wave",
        type=int,
        choices=[1, 2, 3, 4, 5],
        help="Filter to specific migration wave"
    )

    # Environment options
    env_group = parser.add_argument_group("Environment Options")
    env_group.add_argument(
        "--environment", "-e",
        type=str,
        choices=["development", "staging", "production"],
        default="production",
        help="Environment context (default: production)"
    )

    args = parser.parse_args()

    # Validate inputs
    if not os.path.exists(args.audit_file):
        print(f"Error: Audit file not found: {args.audit_file}")
        sys.exit(1)

    # Initialize discovery
    discovery = NHIDiscovery(environment=args.environment)

    print(f"NHI Discovery Tool - Environment: {args.environment}")
    print("-" * 50)

    # Parse audit logs
    print(f"Parsing audit logs: {args.audit_file}")
    records = discovery.parse_audit_logs(args.audit_file)
    print(f"  Processed {records} audit records")
    print(f"  Found {len(discovery.accounts)} unique accounts")

    # Load AD export if provided
    if args.ad_export:
        if os.path.exists(args.ad_export):
            print(f"Loading AD export: {args.ad_export}")
            users = discovery.load_ad_export(args.ad_export)
            print(f"  Loaded {users} AD users")
        else:
            print(f"Warning: AD export not found: {args.ad_export}")

    # Load CCP scan if provided
    if args.ccp_scan:
        if os.path.exists(args.ccp_scan):
            print(f"Loading CCP scan: {args.ccp_scan}")
            matches = discovery.load_ccp_scan(args.ccp_scan)
            print(f"  Loaded {matches} code references")
        else:
            print(f"Warning: CCP scan not found: {args.ccp_scan}")

    # Discover NHIs
    print("\nDiscovering NHIs...")
    result = discovery.discover_nhis()

    # Apply filters
    risk_order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    threshold = risk_order.get(args.risk_threshold, 1)

    filtered_nhis = [
        nhi for nhi in result.nhis
        if risk_order.get(nhi.risk_level, 0) >= threshold
    ]

    if args.wave:
        filtered_nhis = [nhi for nhi in filtered_nhis if nhi.migration_wave == args.wave]

    result.nhis = filtered_nhis
    result.total_nhis_found = len(filtered_nhis)

    # Display summary
    print(f"\nDiscovery Complete:")
    print(f"  Total NHIs found: {result.total_nhis_found}")
    print(f"  Critical: {result.critical_nhis}")
    print(f"  High Risk: {result.high_risk_nhis}")
    print(f"  Requires Human Review: {len(result.requires_human_review)}")

    # Format output
    if args.format == "json":
        output = format_json(result)
    elif args.format == "csv":
        output = format_csv(result)
    else:
        output = format_markdown(result)

    # Write output
    if args.output:
        with open(args.output, 'w') as f:
            f.write(output)
        print(f"\nResults saved to: {args.output}")
    else:
        print("\n" + output)


if __name__ == "__main__":
    main()
