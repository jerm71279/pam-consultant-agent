#!/usr/bin/env python3
"""
PAM Consultant Agent - Input Validator

Validates input files before processing to ensure data quality
and prevent errors during analysis.
"""

import csv
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Set


@dataclass
class ValidationResult:
    """Result of input file validation."""
    valid: bool
    file_path: str
    file_type: str
    record_count: int = 0
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    columns_found: List[str] = field(default_factory=list)
    columns_missing: List[str] = field(default_factory=list)

    def __str__(self) -> str:
        status = "VALID" if self.valid else "INVALID"
        result = f"{status}: {self.file_path} ({self.file_type})"
        if self.record_count:
            result += f" - {self.record_count} records"
        if self.errors:
            result += f"\n  Errors: {', '.join(self.errors)}"
        if self.warnings:
            result += f"\n  Warnings: {', '.join(self.warnings)}"
        if self.columns_missing:
            result += f"\n  Missing columns: {', '.join(self.columns_missing)}"
        return result


def validate_csv(
    file_path: Path,
    required_columns: Optional[Set[str]] = None,
    optional_columns: Optional[Set[str]] = None,
    min_records: int = 0,
    max_records: Optional[int] = None
) -> ValidationResult:
    """
    Validate a CSV file.

    Args:
        file_path: Path to CSV file
        required_columns: Set of column names that must be present
        optional_columns: Set of column names that are optional but recognized
        min_records: Minimum number of records required
        max_records: Maximum number of records allowed (None = unlimited)

    Returns:
        ValidationResult object
    """
    result = ValidationResult(
        valid=True,
        file_path=str(file_path),
        file_type="csv"
    )

    # Check file exists
    if not file_path.exists():
        result.valid = False
        result.errors.append(f"File not found: {file_path}")
        return result

    # Check file is readable
    if not file_path.is_file():
        result.valid = False
        result.errors.append(f"Not a file: {file_path}")
        return result

    # Check file size
    file_size = file_path.stat().st_size
    if file_size == 0:
        result.valid = False
        result.errors.append("File is empty")
        return result

    if file_size > 1_000_000_000:  # 1GB
        result.warnings.append("File is very large (>1GB), processing may be slow")

    try:
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            reader = csv.DictReader(f)

            # Check columns
            if reader.fieldnames:
                result.columns_found = list(reader.fieldnames)

                if required_columns:
                    missing = required_columns - set(reader.fieldnames)
                    if missing:
                        result.valid = False
                        result.columns_missing = list(missing)
                        result.errors.append(f"Missing required columns: {missing}")

            # Count records
            record_count = 0
            for row in reader:
                record_count += 1
                if max_records and record_count > max_records:
                    result.valid = False
                    result.errors.append(f"Exceeds maximum records ({max_records})")
                    break

            result.record_count = record_count

            if record_count < min_records:
                result.valid = False
                result.errors.append(f"Insufficient records: {record_count} < {min_records}")

    except csv.Error as e:
        result.valid = False
        result.errors.append(f"CSV parsing error: {e}")
    except UnicodeDecodeError as e:
        result.valid = False
        result.errors.append(f"Encoding error: {e}")
    except Exception as e:
        result.valid = False
        result.errors.append(f"Unexpected error: {e}")

    return result


def validate_json(
    file_path: Path,
    required_keys: Optional[Set[str]] = None,
    expected_type: Optional[str] = None
) -> ValidationResult:
    """
    Validate a JSON file.

    Args:
        file_path: Path to JSON file
        required_keys: Set of top-level keys that must be present
        expected_type: Expected type of root element ("object", "array")

    Returns:
        ValidationResult object
    """
    result = ValidationResult(
        valid=True,
        file_path=str(file_path),
        file_type="json"
    )

    # Check file exists
    if not file_path.exists():
        result.valid = False
        result.errors.append(f"File not found: {file_path}")
        return result

    # Check file is readable
    if not file_path.is_file():
        result.valid = False
        result.errors.append(f"Not a file: {file_path}")
        return result

    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            data = json.load(f)

        # Check type
        if expected_type == "object" and not isinstance(data, dict):
            result.valid = False
            result.errors.append(f"Expected object, got {type(data).__name__}")
            return result

        if expected_type == "array" and not isinstance(data, list):
            result.valid = False
            result.errors.append(f"Expected array, got {type(data).__name__}")
            return result

        # Check required keys (for objects)
        if required_keys and isinstance(data, dict):
            missing = required_keys - set(data.keys())
            if missing:
                result.valid = False
                result.columns_missing = list(missing)
                result.errors.append(f"Missing required keys: {missing}")
            result.columns_found = list(data.keys())

        # Count records
        if isinstance(data, list):
            result.record_count = len(data)
        elif isinstance(data, dict):
            # Check for common list keys
            for key in ["matches", "records", "items", "data", "results"]:
                if key in data and isinstance(data[key], list):
                    result.record_count = len(data[key])
                    break

    except json.JSONDecodeError as e:
        result.valid = False
        result.errors.append(f"JSON parsing error: {e}")
    except UnicodeDecodeError as e:
        result.valid = False
        result.errors.append(f"Encoding error: {e}")
    except Exception as e:
        result.valid = False
        result.errors.append(f"Unexpected error: {e}")

    return result


# Predefined column sets for common file types
CYBERARK_AUDIT_COLUMNS = {
    "timestamp", "user", "action", "target", "result"
}

CYBERARK_ACCOUNT_COLUMNS = {
    "id", "name", "safeName", "platformId", "address", "userName"
}

SECRET_SERVER_SECRET_COLUMNS = {
    "SecretId", "SecretName", "FolderId", "SecretTemplateName"
}

CCP_SCAN_COLUMNS = {
    "file_path", "line_number", "pattern_name", "risk_level"
}


def validate_audit_log(file_path: Path) -> ValidationResult:
    """Validate a CyberArk audit log file."""
    return validate_csv(
        file_path,
        required_columns=CYBERARK_AUDIT_COLUMNS,
        min_records=1
    )


def validate_account_export(file_path: Path) -> ValidationResult:
    """Validate a CyberArk account export file."""
    return validate_csv(
        file_path,
        required_columns=CYBERARK_ACCOUNT_COLUMNS,
        min_records=1
    )


def validate_ccp_scan_results(file_path: Path) -> ValidationResult:
    """Validate CCP scanner output file."""
    return validate_json(
        file_path,
        required_keys={"summary", "matches"},
        expected_type="object"
    )
