#!/usr/bin/env python3
"""
PAM Migration Validator

Validates migration completeness from CyberArk to Secret Server.

Validation Checks:
- Count comparison (source vs target totals)
- Heartbeat status (all secrets have valid credentials)
- Permission mapping (permission translations applied)
- Folder structure (Safe hierarchy preserved)
- Metadata integrity (descriptions, custom fields intact)
- Group assignments (group/role memberships correct)
- Password policies (complexity/rotation policies applied)
- Access patterns (no unexpected permission escalations)
- Audit continuity (audit trail preserved)
- Recording preservation (PSM recordings archived)

Usage:
    python migration_validator.py --source cyberark.csv --target secretserver.csv
    python migration_validator.py --source cyberark.csv --target secretserver.csv --mapping mapping.csv
    python migration_validator.py --validate-all --output report.json
"""

import argparse
import csv
import json
import sys
import os
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from collections import defaultdict
from enum import Enum

# Add parent directory for imports
sys.path.insert(0, str(Path(__file__).parent))

try:
    from utils.audit_logger import AuditLogger
    from utils.progress import ProgressTracker
except ImportError:
    AuditLogger = None
    ProgressTracker = None


class ValidationStatus(Enum):
    """Validation check status."""
    PASSED = "PASSED"
    FAILED = "FAILED"
    WARNING = "WARNING"
    SKIPPED = "SKIPPED"
    NOT_RUN = "NOT_RUN"


@dataclass
class ValidationCheck:
    """Result of a single validation check."""
    name: str
    description: str
    status: ValidationStatus
    details: str
    metrics: Dict = field(default_factory=dict)
    issues: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)


@dataclass
class ValidationReport:
    """Complete validation report."""
    validation_date: str
    environment: str
    source_system: str = "CyberArk"
    target_system: str = "Secret Server"

    # Overall status
    overall_status: ValidationStatus = ValidationStatus.NOT_RUN
    checks_passed: int = 0
    checks_failed: int = 0
    checks_warning: int = 0
    checks_skipped: int = 0

    # Individual check results
    checks: List[ValidationCheck] = field(default_factory=list)

    # Summary metrics
    source_account_count: int = 0
    target_secret_count: int = 0
    mapped_count: int = 0
    unmapped_source: int = 0
    unmapped_target: int = 0

    # Critical issues
    critical_issues: List[str] = field(default_factory=list)
    requires_human_review: bool = False

    def add_check(self, check: ValidationCheck):
        """Add a validation check result."""
        self.checks.append(check)
        if check.status == ValidationStatus.PASSED:
            self.checks_passed += 1
        elif check.status == ValidationStatus.FAILED:
            self.checks_failed += 1
            if check.issues:
                self.critical_issues.extend(check.issues[:3])  # Top 3 issues
        elif check.status == ValidationStatus.WARNING:
            self.checks_warning += 1
        elif check.status == ValidationStatus.SKIPPED:
            self.checks_skipped += 1

    def calculate_overall_status(self):
        """Calculate overall validation status."""
        if self.checks_failed > 0:
            self.overall_status = ValidationStatus.FAILED
            self.requires_human_review = True
        elif self.checks_warning > 0:
            self.overall_status = ValidationStatus.WARNING
        elif self.checks_passed > 0:
            self.overall_status = ValidationStatus.PASSED
        else:
            self.overall_status = ValidationStatus.NOT_RUN


class MigrationValidator:
    """
    Validates PAM migration from CyberArk to Secret Server.

    Performs comprehensive validation across 10 check categories.
    """

    # Permission translation mapping (CyberArk → Secret Server)
    PERMISSION_MAP = {
        # Owner level
        "ManageSafe": "Owner",
        "ManageSafeMembers": "Owner",
        "BackupSafe": "Owner",
        # Edit level
        "AddAccounts": "Edit",
        "UpdateAccountContent": "Edit",
        "UpdateAccountProperties": "Edit",
        "DeleteAccounts": "Edit",
        "RenameAccounts": "Edit",
        "UnlockAccounts": "Edit",
        "CreateFolders": "Edit",
        "DeleteFolders": "Edit",
        "MoveAccountsAndFolders": "Edit",
        # View level
        "RetrieveAccounts": "View",
        "UseAccounts": "View",
        # List level
        "ListAccounts": "List",
        "ViewSafeMembers": "List",
        "ViewAuditLog": "List",
    }

    ROLE_HIERARCHY = {"Owner": 4, "Edit": 3, "View": 2, "List": 1, "None": 0}

    def __init__(self, environment: str = "production"):
        """
        Initialize migration validator.

        Args:
            environment: Environment context (dev/staging/production)
        """
        self.environment = environment
        self.audit_logger = AuditLogger("migration_validator") if AuditLogger else None

        # Data storage
        self.source_accounts: Dict[str, Dict] = {}  # CyberArk accounts
        self.target_secrets: Dict[str, Dict] = {}   # Secret Server secrets
        self.id_mapping: Dict[str, str] = {}        # CyberArk ID → SS ID
        self.source_permissions: Dict[str, List[Dict]] = {}  # Safe → members
        self.target_permissions: Dict[str, List[Dict]] = {}  # Folder → members
        self.source_audit: List[Dict] = []
        self.target_audit: List[Dict] = []

    def load_source_export(self, filepath: str) -> int:
        """
        Load CyberArk account export.

        Expected columns: AccountID, AccountName, SafeName, Platform, Address,
                         UserName, Description, CreatedDate, LastModifiedDate
        """
        with open(filepath, 'r', newline='', encoding='utf-8-sig') as f:
            reader = csv.DictReader(f)
            for row in reader:
                row = {k.lower().strip(): v for k, v in row.items()}
                account_id = row.get('accountid') or row.get('id', '')
                if account_id:
                    self.source_accounts[account_id] = {
                        'id': account_id,
                        'name': row.get('accountname') or row.get('name', ''),
                        'safe': row.get('safename') or row.get('safe', ''),
                        'platform': row.get('platform') or row.get('platformid', ''),
                        'address': row.get('address') or row.get('target', ''),
                        'username': row.get('username', ''),
                        'description': row.get('description', ''),
                        'created': row.get('createddate') or row.get('created', ''),
                        'modified': row.get('lastmodifieddate') or row.get('modified', ''),
                    }
        return len(self.source_accounts)

    def load_target_export(self, filepath: str) -> int:
        """
        Load Secret Server secret export.

        Expected columns: SecretId, SecretName, FolderPath, Template, Machine,
                         Username, Notes, Created, LastModified
        """
        with open(filepath, 'r', newline='', encoding='utf-8-sig') as f:
            reader = csv.DictReader(f)
            for row in reader:
                row = {k.lower().strip(): v for k, v in row.items()}
                secret_id = row.get('secretid') or row.get('id', '')
                if secret_id:
                    self.target_secrets[secret_id] = {
                        'id': secret_id,
                        'name': row.get('secretname') or row.get('name', ''),
                        'folder': row.get('folderpath') or row.get('folder', ''),
                        'template': row.get('template') or row.get('secrettemplate', ''),
                        'machine': row.get('machine') or row.get('address', ''),
                        'username': row.get('username', ''),
                        'notes': row.get('notes') or row.get('description', ''),
                        'created': row.get('created', ''),
                        'modified': row.get('lastmodified') or row.get('modified', ''),
                        'heartbeat': row.get('heartbeatstatus') or row.get('heartbeat', ''),
                    }
        return len(self.target_secrets)

    def load_id_mapping(self, filepath: str) -> int:
        """
        Load ID mapping file from migration.

        Expected columns: CyberArkID (or SourceID), SecretServerID (or TargetID)
        """
        with open(filepath, 'r', newline='', encoding='utf-8-sig') as f:
            reader = csv.DictReader(f)
            for row in reader:
                row = {k.lower().strip(): v for k, v in row.items()}
                source_id = row.get('cyberarkid') or row.get('sourceid') or row.get('source_id', '')
                target_id = row.get('secretserverid') or row.get('targetid') or row.get('target_id', '')
                if source_id and target_id:
                    self.id_mapping[source_id] = target_id
        return len(self.id_mapping)

    def load_source_permissions(self, filepath: str) -> int:
        """Load CyberArk Safe permissions."""
        with open(filepath, 'r', newline='', encoding='utf-8-sig') as f:
            reader = csv.DictReader(f)
            for row in reader:
                row = {k.lower().strip(): v for k, v in row.items()}
                safe = row.get('safename') or row.get('safe', '')
                if safe:
                    if safe not in self.source_permissions:
                        self.source_permissions[safe] = []
                    self.source_permissions[safe].append({
                        'member': row.get('membername') or row.get('member', ''),
                        'member_type': row.get('membertype') or row.get('type', 'User'),
                        'permissions': {k: v for k, v in row.items()
                                       if k in [p.lower() for p in self.PERMISSION_MAP.keys()]}
                    })
        return sum(len(v) for v in self.source_permissions.values())

    def load_target_permissions(self, filepath: str) -> int:
        """Load Secret Server folder permissions."""
        with open(filepath, 'r', newline='', encoding='utf-8-sig') as f:
            reader = csv.DictReader(f)
            for row in reader:
                row = {k.lower().strip(): v for k, v in row.items()}
                folder = row.get('folderpath') or row.get('folder', '')
                if folder:
                    if folder not in self.target_permissions:
                        self.target_permissions[folder] = []
                    self.target_permissions[folder].append({
                        'user': row.get('username') or row.get('user', ''),
                        'group': row.get('groupname') or row.get('group', ''),
                        'role': row.get('role') or row.get('permission', ''),
                    })
        return sum(len(v) for v in self.target_permissions.values())

    def load_source_audit(self, filepath: str) -> int:
        """Load CyberArk audit logs for continuity validation."""
        with open(filepath, 'r', newline='', encoding='utf-8-sig') as f:
            reader = csv.DictReader(f)
            for row in reader:
                self.source_audit.append({k.lower().strip(): v for k, v in row.items()})
        return len(self.source_audit)

    def load_target_audit(self, filepath: str) -> int:
        """Load Secret Server audit logs for continuity validation."""
        with open(filepath, 'r', newline='', encoding='utf-8-sig') as f:
            reader = csv.DictReader(f)
            for row in reader:
                self.target_audit.append({k.lower().strip(): v for k, v in row.items()})
        return len(self.target_audit)

    def validate_count_comparison(self) -> ValidationCheck:
        """
        Validate account counts match between source and target.
        """
        source_count = len(self.source_accounts)
        target_count = len(self.target_secrets)
        mapped_count = len(self.id_mapping)

        variance = abs(source_count - target_count)
        variance_pct = (variance / max(source_count, 1)) * 100

        issues = []
        recommendations = []

        if variance_pct > 5:
            status = ValidationStatus.FAILED
            issues.append(f"Account count variance exceeds 5%: {variance} accounts difference")
        elif variance_pct > 1:
            status = ValidationStatus.WARNING
            issues.append(f"Account count variance is {variance_pct:.1f}%")
        else:
            status = ValidationStatus.PASSED

        # Check for unmapped accounts
        if self.id_mapping:
            mapped_sources = set(self.id_mapping.keys())
            unmapped = set(self.source_accounts.keys()) - mapped_sources
            if unmapped:
                issues.append(f"{len(unmapped)} source accounts not mapped")
                recommendations.append("Review unmapped accounts for exclusion or retry")

        return ValidationCheck(
            name="count_comparison",
            description="Validates account counts match between source and target",
            status=status,
            details=f"Source: {source_count}, Target: {target_count}, Variance: {variance_pct:.1f}%",
            metrics={
                "source_count": source_count,
                "target_count": target_count,
                "mapped_count": mapped_count,
                "variance_percent": round(variance_pct, 2)
            },
            issues=issues,
            recommendations=recommendations
        )

    def validate_heartbeat_status(self) -> ValidationCheck:
        """
        Validate all migrated secrets have successful heartbeat (credential validation).
        """
        if not self.target_secrets:
            return ValidationCheck(
                name="heartbeat_status",
                description="Validates all secrets have valid credentials",
                status=ValidationStatus.SKIPPED,
                details="No target secrets loaded"
            )

        total = len(self.target_secrets)
        passed = 0
        failed = 0
        pending = 0
        failed_secrets = []

        for secret_id, secret in self.target_secrets.items():
            heartbeat = secret.get('heartbeat', '').lower()
            if heartbeat in ['success', 'passed', 'ok', 'true']:
                passed += 1
            elif heartbeat in ['failed', 'error', 'false']:
                failed += 1
                failed_secrets.append(secret.get('name', secret_id))
            else:
                pending += 1

        issues = []
        recommendations = []

        if failed > 0:
            status = ValidationStatus.FAILED
            issues.append(f"{failed} secrets have failed heartbeat")
            issues.extend([f"Failed: {s}" for s in failed_secrets[:5]])
            recommendations.append("Investigate credential sync issues")
            recommendations.append("Run heartbeat verification for failed secrets")
        elif pending > total * 0.1:  # More than 10% pending
            status = ValidationStatus.WARNING
            issues.append(f"{pending} secrets have pending heartbeat status")
        else:
            status = ValidationStatus.PASSED

        return ValidationCheck(
            name="heartbeat_status",
            description="Validates all secrets have valid credentials (heartbeat)",
            status=status,
            details=f"Passed: {passed}, Failed: {failed}, Pending: {pending}",
            metrics={
                "total": total,
                "passed": passed,
                "failed": failed,
                "pending": pending,
                "pass_rate": round((passed / max(total, 1)) * 100, 1)
            },
            issues=issues,
            recommendations=recommendations
        )

    def validate_permission_mapping(self) -> ValidationCheck:
        """
        Validate permission translations are correctly applied.
        """
        if not self.source_permissions:
            return ValidationCheck(
                name="permission_mapping",
                description="Validates permission translations are applied",
                status=ValidationStatus.SKIPPED,
                details="No source permissions loaded"
            )

        issues = []
        recommendations = []
        escalations = []
        demotions = []

        total_members = 0
        correctly_mapped = 0

        for safe, members in self.source_permissions.items():
            # Find corresponding SS folder
            folder = safe  # Assume safe name → folder path for simplicity
            target_members = self.target_permissions.get(folder, [])
            target_by_user = {m.get('user') or m.get('group'): m for m in target_members}

            for member in members:
                total_members += 1
                member_name = member.get('member', '')
                perms = member.get('permissions', {})

                # Calculate expected SS role from CyberArk permissions
                expected_role = self._calculate_expected_role(perms)

                # Check target
                target_member = target_by_user.get(member_name)
                if target_member:
                    actual_role = target_member.get('role', 'None')

                    if self.ROLE_HIERARCHY.get(actual_role, 0) > self.ROLE_HIERARCHY.get(expected_role, 0):
                        escalations.append(f"{member_name}: {expected_role} → {actual_role}")
                    elif self.ROLE_HIERARCHY.get(actual_role, 0) < self.ROLE_HIERARCHY.get(expected_role, 0):
                        demotions.append(f"{member_name}: {expected_role} → {actual_role}")
                    else:
                        correctly_mapped += 1
                else:
                    issues.append(f"{member_name} not found in target folder {folder}")

        if escalations:
            issues.append(f"{len(escalations)} permission escalations detected")
            recommendations.append("Review and remediate permission escalations")

        if demotions:
            issues.append(f"{len(demotions)} permission demotions (may be intentional)")

        if len(issues) > 2 or escalations:
            status = ValidationStatus.FAILED
        elif demotions or (correctly_mapped < total_members * 0.9):
            status = ValidationStatus.WARNING
        else:
            status = ValidationStatus.PASSED

        return ValidationCheck(
            name="permission_mapping",
            description="Validates permission translations are correctly applied",
            status=status,
            details=f"Mapped: {correctly_mapped}/{total_members}, Escalations: {len(escalations)}, Demotions: {len(demotions)}",
            metrics={
                "total_members": total_members,
                "correctly_mapped": correctly_mapped,
                "escalations": len(escalations),
                "demotions": len(demotions)
            },
            issues=issues,
            recommendations=recommendations
        )

    def _calculate_expected_role(self, permissions: Dict) -> str:
        """Calculate expected SS role from CyberArk permissions."""
        # Check for Owner level
        if permissions.get('managesafe', '').lower() == 'true':
            return 'Owner'
        # Check for Edit level
        edit_perms = ['addaccounts', 'updateaccountcontent', 'deleteaccounts']
        if any(permissions.get(p, '').lower() == 'true' for p in edit_perms):
            return 'Edit'
        # Check for View level
        view_perms = ['retrieveaccounts', 'useaccounts']
        if any(permissions.get(p, '').lower() == 'true' for p in view_perms):
            return 'View'
        # Check for List level
        if permissions.get('listaccounts', '').lower() == 'true':
            return 'List'
        return 'None'

    def validate_folder_structure(self) -> ValidationCheck:
        """
        Validate Safe → Folder hierarchy is preserved.
        """
        if not self.source_accounts or not self.target_secrets:
            return ValidationCheck(
                name="folder_structure",
                description="Validates Safe hierarchy is preserved as folders",
                status=ValidationStatus.SKIPPED,
                details="Source or target data not loaded"
            )

        # Extract unique safes and folders
        source_safes = set(acc.get('safe', '') for acc in self.source_accounts.values())
        target_folders = set(sec.get('folder', '') for sec in self.target_secrets.values())

        # Check if safes have corresponding folders
        missing_folders = []
        for safe in source_safes:
            if safe and not any(safe.lower() in folder.lower() for folder in target_folders):
                missing_folders.append(safe)

        issues = []
        if missing_folders:
            issues.append(f"{len(missing_folders)} safes have no corresponding folder")
            issues.extend([f"Missing: {s}" for s in missing_folders[:5]])

        status = ValidationStatus.PASSED if not missing_folders else ValidationStatus.WARNING

        return ValidationCheck(
            name="folder_structure",
            description="Validates Safe hierarchy is preserved as folders",
            status=status,
            details=f"Safes: {len(source_safes)}, Folders: {len(target_folders)}",
            metrics={
                "source_safes": len(source_safes),
                "target_folders": len(target_folders),
                "missing_folders": len(missing_folders)
            },
            issues=issues,
            recommendations=["Create missing folders for organizational consistency"] if missing_folders else []
        )

    def validate_metadata_integrity(self) -> ValidationCheck:
        """
        Validate descriptions, custom fields are preserved.
        """
        if not self.id_mapping:
            return ValidationCheck(
                name="metadata_integrity",
                description="Validates metadata is preserved during migration",
                status=ValidationStatus.SKIPPED,
                details="No ID mapping loaded"
            )

        issues = []
        matched = 0
        mismatched = 0

        for source_id, target_id in self.id_mapping.items():
            source = self.source_accounts.get(source_id, {})
            target = self.target_secrets.get(target_id, {})

            if not source or not target:
                continue

            source_desc = (source.get('description') or '').strip()
            target_notes = (target.get('notes') or '').strip()

            # Check if description was preserved (exact or partial match)
            if source_desc and target_notes:
                if source_desc.lower() in target_notes.lower() or target_notes.lower() in source_desc.lower():
                    matched += 1
                else:
                    mismatched += 1
                    if mismatched <= 3:
                        issues.append(f"Description mismatch for {source.get('name', source_id)}")
            elif source_desc and not target_notes:
                mismatched += 1
            else:
                matched += 1

        total = matched + mismatched
        match_rate = (matched / max(total, 1)) * 100

        if match_rate < 80:
            status = ValidationStatus.FAILED
            issues.append(f"Only {match_rate:.1f}% metadata match rate")
        elif match_rate < 95:
            status = ValidationStatus.WARNING
        else:
            status = ValidationStatus.PASSED

        return ValidationCheck(
            name="metadata_integrity",
            description="Validates descriptions and metadata are preserved",
            status=status,
            details=f"Match rate: {match_rate:.1f}%",
            metrics={
                "total_compared": total,
                "matched": matched,
                "mismatched": mismatched,
                "match_rate": round(match_rate, 1)
            },
            issues=issues,
            recommendations=["Review and update metadata for mismatched secrets"] if issues else []
        )

    def validate_group_assignments(self) -> ValidationCheck:
        """
        Validate group/role memberships are correctly mapped.
        """
        if not self.source_permissions or not self.target_permissions:
            return ValidationCheck(
                name="group_assignments",
                description="Validates group memberships are preserved",
                status=ValidationStatus.SKIPPED,
                details="Permission data not loaded"
            )

        # Extract groups from source
        source_groups = set()
        for members in self.source_permissions.values():
            for member in members:
                if member.get('member_type', '').lower() == 'group':
                    source_groups.add(member.get('member', ''))

        # Extract groups from target
        target_groups = set()
        for members in self.target_permissions.values():
            for member in members:
                if member.get('group'):
                    target_groups.add(member.get('group'))

        # Find missing groups
        missing_groups = source_groups - target_groups

        issues = []
        if missing_groups:
            issues.append(f"{len(missing_groups)} groups not found in target")
            issues.extend([f"Missing: {g}" for g in list(missing_groups)[:5]])

        status = ValidationStatus.PASSED if not missing_groups else ValidationStatus.WARNING

        return ValidationCheck(
            name="group_assignments",
            description="Validates group memberships are preserved",
            status=status,
            details=f"Source groups: {len(source_groups)}, Target groups: {len(target_groups)}",
            metrics={
                "source_groups": len(source_groups),
                "target_groups": len(target_groups),
                "missing_groups": len(missing_groups)
            },
            issues=issues,
            recommendations=["Create missing groups in Secret Server"] if missing_groups else []
        )

    def validate_password_policies(self) -> ValidationCheck:
        """
        Validate password policies are applied to migrated secrets.
        """
        # This check typically requires API access - for file-based validation
        # we can only check if template assignment is correct
        if not self.target_secrets:
            return ValidationCheck(
                name="password_policies",
                description="Validates password policies are applied",
                status=ValidationStatus.SKIPPED,
                details="No target secrets loaded"
            )

        # Check template distribution
        templates = defaultdict(int)
        for secret in self.target_secrets.values():
            template = secret.get('template', 'Unknown')
            templates[template] += 1

        issues = []
        if 'Unknown' in templates and templates['Unknown'] > len(self.target_secrets) * 0.1:
            issues.append(f"{templates['Unknown']} secrets have unknown template")

        return ValidationCheck(
            name="password_policies",
            description="Validates password policies via template assignment",
            status=ValidationStatus.PASSED if not issues else ValidationStatus.WARNING,
            details=f"Templates used: {len(templates)}",
            metrics={
                "template_distribution": dict(templates)
            },
            issues=issues,
            recommendations=["Review secrets with unknown templates"] if issues else []
        )

    def validate_access_patterns(self) -> ValidationCheck:
        """
        Validate no unexpected permission escalations occurred.
        """
        # This is primarily covered by permission_mapping check
        # Here we look for patterns that indicate security issues
        if not self.target_permissions:
            return ValidationCheck(
                name="access_patterns",
                description="Validates no unauthorized access patterns",
                status=ValidationStatus.SKIPPED,
                details="No target permissions loaded"
            )

        issues = []
        owner_count = 0
        edit_count = 0

        for folder, members in self.target_permissions.items():
            for member in members:
                role = member.get('role', '')
                if role == 'Owner':
                    owner_count += 1
                elif role == 'Edit':
                    edit_count += 1

        # Check for excessive owners
        total_members = sum(len(m) for m in self.target_permissions.values())
        if total_members > 0 and owner_count > total_members * 0.2:
            issues.append(f"High ratio of Owner permissions ({owner_count}/{total_members})")

        return ValidationCheck(
            name="access_patterns",
            description="Validates no unexpected access patterns",
            status=ValidationStatus.PASSED if not issues else ValidationStatus.WARNING,
            details=f"Owners: {owner_count}, Editors: {edit_count}",
            metrics={
                "owner_count": owner_count,
                "edit_count": edit_count,
                "total_members": total_members
            },
            issues=issues,
            recommendations=["Review high-privilege assignments"] if issues else []
        )

    def validate_audit_continuity(self) -> ValidationCheck:
        """
        Validate audit trail is preserved across migration.
        """
        if not self.source_audit and not self.target_audit:
            return ValidationCheck(
                name="audit_continuity",
                description="Validates audit trail preservation",
                status=ValidationStatus.SKIPPED,
                details="No audit logs loaded. This is a critical compliance check."
            )

        issues = []
        recommendations = []

        # Check for audit archive reference
        if self.source_audit:
            # Audit logs should be preserved/archived
            issues.append("Source audit logs need to be archived for compliance")
            recommendations.append("Export and archive CyberArk audit logs before decommission")
            recommendations.append("Document audit archive location and retention period")

        return ValidationCheck(
            name="audit_continuity",
            description="Validates audit trail preservation for compliance",
            status=ValidationStatus.WARNING,
            details="Audit continuity requires manual verification",
            metrics={
                "source_audit_records": len(self.source_audit),
                "target_audit_records": len(self.target_audit)
            },
            issues=issues,
            recommendations=recommendations
        )

    def validate_recording_preservation(self) -> ValidationCheck:
        """
        Validate PSM recordings are archived and accessible.
        """
        return ValidationCheck(
            name="recording_preservation",
            description="Validates PSM session recordings are preserved",
            status=ValidationStatus.WARNING,
            details="Recording preservation requires manual verification",
            metrics={},
            issues=["PSM recording archive status not automatically verifiable"],
            recommendations=[
                "Verify PSM recording archive is accessible",
                "Document recording retention policy",
                "Test recording playback for compliance readiness"
            ]
        )

    def run_all_validations(self) -> ValidationReport:
        """
        Run all validation checks and generate report.
        """
        report = ValidationReport(
            validation_date=datetime.now().isoformat(),
            environment=self.environment
        )

        # Run all checks
        report.add_check(self.validate_count_comparison())
        report.add_check(self.validate_heartbeat_status())
        report.add_check(self.validate_permission_mapping())
        report.add_check(self.validate_folder_structure())
        report.add_check(self.validate_metadata_integrity())
        report.add_check(self.validate_group_assignments())
        report.add_check(self.validate_password_policies())
        report.add_check(self.validate_access_patterns())
        report.add_check(self.validate_audit_continuity())
        report.add_check(self.validate_recording_preservation())

        # Calculate overall status
        report.calculate_overall_status()

        # Set summary metrics
        report.source_account_count = len(self.source_accounts)
        report.target_secret_count = len(self.target_secrets)
        report.mapped_count = len(self.id_mapping)
        report.unmapped_source = len(self.source_accounts) - len(self.id_mapping)
        report.unmapped_target = len(self.target_secrets) - len(self.id_mapping)

        return report


def format_json(report: ValidationReport) -> str:
    """Format report as JSON."""
    data = {
        "metadata": {
            "validation_date": report.validation_date,
            "environment": report.environment,
            "source_system": report.source_system,
            "target_system": report.target_system
        },
        "summary": {
            "overall_status": report.overall_status.value,
            "checks_passed": report.checks_passed,
            "checks_failed": report.checks_failed,
            "checks_warning": report.checks_warning,
            "checks_skipped": report.checks_skipped,
            "source_account_count": report.source_account_count,
            "target_secret_count": report.target_secret_count,
            "mapped_count": report.mapped_count,
            "requires_human_review": report.requires_human_review,
            "critical_issues": report.critical_issues
        },
        "checks": [
            {
                "name": check.name,
                "description": check.description,
                "status": check.status.value,
                "details": check.details,
                "metrics": check.metrics,
                "issues": check.issues,
                "recommendations": check.recommendations
            }
            for check in report.checks
        ]
    }
    return json.dumps(data, indent=2)


def format_markdown(report: ValidationReport) -> str:
    """Format report as Markdown."""
    lines = []

    # Header
    lines.append("# PAM Migration Validation Report")
    lines.append("")
    lines.append(f"**Validation Date:** {report.validation_date}")
    lines.append(f"**Environment:** {report.environment}")
    lines.append(f"**Source:** {report.source_system} → **Target:** {report.target_system}")
    lines.append("")

    # Overall Status
    status_emoji = {
        ValidationStatus.PASSED: "PASSED",
        ValidationStatus.FAILED: "FAILED",
        ValidationStatus.WARNING: "WARNING",
        ValidationStatus.SKIPPED: "SKIPPED",
        ValidationStatus.NOT_RUN: "NOT RUN"
    }

    lines.append(f"## Overall Status: {status_emoji.get(report.overall_status, 'UNKNOWN')}")
    lines.append("")

    # Summary Table
    lines.append("### Summary")
    lines.append("")
    lines.append("| Metric | Value |")
    lines.append("|--------|-------|")
    lines.append(f"| Checks Passed | {report.checks_passed} |")
    lines.append(f"| Checks Failed | {report.checks_failed} |")
    lines.append(f"| Checks Warning | {report.checks_warning} |")
    lines.append(f"| Checks Skipped | {report.checks_skipped} |")
    lines.append(f"| Source Accounts | {report.source_account_count} |")
    lines.append(f"| Target Secrets | {report.target_secret_count} |")
    lines.append(f"| Mapped | {report.mapped_count} |")
    lines.append("")

    if report.requires_human_review:
        lines.append("**HUMAN REVIEW REQUIRED**")
        lines.append("")

    # Critical Issues
    if report.critical_issues:
        lines.append("### Critical Issues")
        lines.append("")
        for issue in report.critical_issues:
            lines.append(f"- {issue}")
        lines.append("")

    # Detailed Checks
    lines.append("## Validation Checks")
    lines.append("")

    for check in report.checks:
        status_icon = status_emoji.get(check.status, 'UNKNOWN')
        lines.append(f"### {check.name.replace('_', ' ').title()} - {status_icon}")
        lines.append("")
        lines.append(f"*{check.description}*")
        lines.append("")
        lines.append(f"**Result:** {check.details}")
        lines.append("")

        if check.metrics:
            lines.append("**Metrics:**")
            for k, v in check.metrics.items():
                if not isinstance(v, dict):
                    lines.append(f"- {k}: {v}")
            lines.append("")

        if check.issues:
            lines.append("**Issues:**")
            for issue in check.issues:
                lines.append(f"- {issue}")
            lines.append("")

        if check.recommendations:
            lines.append("**Recommendations:**")
            for rec in check.recommendations:
                lines.append(f"- {rec}")
            lines.append("")

    lines.append("---")
    lines.append("*Report generated by PAM Consultant Agent Migration Validator*")

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="PAM Migration Validator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --source cyberark.csv --target secretserver.csv
  %(prog)s --source cyberark.csv --target secretserver.csv --mapping mapping.csv
  %(prog)s --source cyberark.csv --target secretserver.csv --format markdown
        """
    )

    # Input options
    input_group = parser.add_argument_group("Input Options")
    input_group.add_argument(
        "--source-export",
        type=str,
        metavar="FILE",
        help="CyberArk account export CSV"
    )
    input_group.add_argument(
        "--target-export",
        type=str,
        metavar="FILE",
        help="Secret Server secret export CSV"
    )
    input_group.add_argument(
        "--mapping-file",
        type=str,
        metavar="FILE",
        help="ID mapping file from migration"
    )
    input_group.add_argument(
        "--source-permissions",
        type=str,
        metavar="FILE",
        help="CyberArk Safe permissions CSV"
    )
    input_group.add_argument(
        "--target-permissions",
        type=str,
        metavar="FILE",
        help="Secret Server folder permissions CSV"
    )
    input_group.add_argument(
        "--audit-source",
        type=str,
        metavar="FILE",
        help="CyberArk audit logs CSV"
    )
    input_group.add_argument(
        "--audit-target",
        type=str,
        metavar="FILE",
        help="Secret Server audit logs CSV"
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
        choices=["json", "markdown"],
        default="markdown",
        help="Output format (default: markdown)"
    )

    # Validation options
    val_group = parser.add_argument_group("Validation Options")
    val_group.add_argument(
        "--dry-run",
        action="store_true",
        help="Show what would be validated without running"
    )
    val_group.add_argument(
        "--checks",
        type=str,
        metavar="CHECKS",
        help="Comma-separated list of specific checks to run"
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

    # Validate at least source or target provided
    if not args.source_export and not args.target_export:
        parser.error("At least --source-export or --target-export is required")

    # Initialize validator
    validator = MigrationValidator(environment=args.environment)

    print(f"Migration Validator - Environment: {args.environment}")
    print("-" * 50)

    # Load data
    if args.source_export and os.path.exists(args.source_export):
        count = validator.load_source_export(args.source_export)
        print(f"Loaded {count} source accounts from {args.source_export}")

    if args.target_export and os.path.exists(args.target_export):
        count = validator.load_target_export(args.target_export)
        print(f"Loaded {count} target secrets from {args.target_export}")

    if args.mapping_file and os.path.exists(args.mapping_file):
        count = validator.load_id_mapping(args.mapping_file)
        print(f"Loaded {count} ID mappings from {args.mapping_file}")

    if args.source_permissions and os.path.exists(args.source_permissions):
        count = validator.load_source_permissions(args.source_permissions)
        print(f"Loaded {count} source permission entries")

    if args.target_permissions and os.path.exists(args.target_permissions):
        count = validator.load_target_permissions(args.target_permissions)
        print(f"Loaded {count} target permission entries")

    if args.audit_source and os.path.exists(args.audit_source):
        count = validator.load_source_audit(args.audit_source)
        print(f"Loaded {count} source audit records")

    if args.audit_target and os.path.exists(args.audit_target):
        count = validator.load_target_audit(args.audit_target)
        print(f"Loaded {count} target audit records")

    if args.dry_run:
        print("\nDry run - would validate:")
        print("  - Count comparison")
        print("  - Heartbeat status")
        print("  - Permission mapping")
        print("  - Folder structure")
        print("  - Metadata integrity")
        print("  - Group assignments")
        print("  - Password policies")
        print("  - Access patterns")
        print("  - Audit continuity")
        print("  - Recording preservation")
        return

    # Run validation
    print("\nRunning validations...")
    report = validator.run_all_validations()

    # Format output
    if args.format == "json":
        output = format_json(report)
    else:
        output = format_markdown(report)

    # Write output
    if args.output:
        with open(args.output, 'w') as f:
            f.write(output)
        print(f"\nReport saved to: {args.output}")
    else:
        print("\n" + output)

    # Print summary
    print(f"\nValidation Complete: {report.overall_status.value}")
    print(f"  Passed: {report.checks_passed}")
    print(f"  Failed: {report.checks_failed}")
    print(f"  Warnings: {report.checks_warning}")
    print(f"  Skipped: {report.checks_skipped}")

    if report.requires_human_review:
        print("\n** HUMAN REVIEW REQUIRED **")

    # Exit code based on status
    if report.overall_status == ValidationStatus.FAILED:
        sys.exit(2)
    elif report.overall_status == ValidationStatus.WARNING:
        sys.exit(1)
    else:
        sys.exit(0)


if __name__ == "__main__":
    main()
