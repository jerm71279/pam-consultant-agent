#!/usr/bin/env python3
"""
PAM Consultant Agent - Audit Logger

Provides structured audit logging for all agent actions.
Logs are JSON-formatted for SIEM integration.
"""

import json
import logging
import os
from dataclasses import dataclass, asdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional


@dataclass
class AuditEvent:
    """Represents a single audit event."""
    timestamp: str
    agent_id: str
    environment: str
    action: str
    details: Dict[str, Any]
    user: Optional[str] = None
    customer_id: Optional[str] = None
    session_id: Optional[str] = None
    result: str = "success"
    error: Optional[str] = None


class AuditLogger:
    """
    Structured audit logger for PAM Consultant Agent.

    All significant actions are logged with:
    - Timestamp
    - Agent/script identifier
    - Environment (dev/staging/prod)
    - Action performed
    - Relevant details
    - Result (success/failure)

    Usage:
        audit = AuditLogger(
            agent_id="nhi_discovery",
            environment="prod",
            customer_id="acme_corp"
        )

        audit.log("discovery_started", {"source": "audit_logs.csv", "records": 5000})
        audit.log("nhi_identified", {"account": "svc_backup", "risk": "high"})
        audit.log_error("api_failure", {"endpoint": "/api/accounts"}, "Connection timeout")
    """

    def __init__(
        self,
        agent_id: str,
        environment: str = "dev",
        customer_id: Optional[str] = None,
        output_path: Optional[Path] = None,
        session_id: Optional[str] = None
    ):
        self.agent_id = agent_id
        self.environment = environment
        self.customer_id = customer_id
        self.session_id = session_id or self._generate_session_id()

        # Set up logging
        self.logger = logging.getLogger(f"pam_consultant.audit.{agent_id}")

        # Optional file output
        self.output_path = output_path
        if output_path:
            output_path.parent.mkdir(parents=True, exist_ok=True)

    def _generate_session_id(self) -> str:
        """Generate a unique session ID."""
        import uuid
        return str(uuid.uuid4())[:8]

    def _get_user(self) -> str:
        """Get current user from environment."""
        return os.environ.get("USER", os.environ.get("USERNAME", "unknown"))

    def log(
        self,
        action: str,
        details: Optional[Dict[str, Any]] = None,
        result: str = "success"
    ) -> AuditEvent:
        """
        Log an audit event.

        Args:
            action: Action identifier (e.g., "discovery_started", "nhi_identified")
            details: Dictionary of action-specific details
            result: "success" or "failure"

        Returns:
            AuditEvent object
        """
        event = AuditEvent(
            timestamp=datetime.utcnow().isoformat() + "Z",
            agent_id=self.agent_id,
            environment=self.environment,
            action=action,
            details=details or {},
            user=self._get_user(),
            customer_id=self.customer_id,
            session_id=self.session_id,
            result=result
        )

        # Log to Python logger
        log_message = json.dumps(asdict(event))
        self.logger.info(log_message)

        # Write to file if configured
        if self.output_path:
            with open(self.output_path, 'a') as f:
                f.write(log_message + '\n')

        return event

    def log_error(
        self,
        action: str,
        details: Optional[Dict[str, Any]] = None,
        error: str = ""
    ) -> AuditEvent:
        """
        Log an error audit event.

        Args:
            action: Action identifier
            details: Dictionary of action-specific details
            error: Error message

        Returns:
            AuditEvent object
        """
        event = AuditEvent(
            timestamp=datetime.utcnow().isoformat() + "Z",
            agent_id=self.agent_id,
            environment=self.environment,
            action=action,
            details=details or {},
            user=self._get_user(),
            customer_id=self.customer_id,
            session_id=self.session_id,
            result="failure",
            error=error
        )

        # Log to Python logger
        log_message = json.dumps(asdict(event))
        self.logger.error(log_message)

        # Write to file if configured
        if self.output_path:
            with open(self.output_path, 'a') as f:
                f.write(log_message + '\n')

        return event

    def log_human_review(
        self,
        gate: str,
        details: Dict[str, Any],
        approved: bool,
        reviewer: Optional[str] = None
    ) -> AuditEvent:
        """
        Log a human review gate decision.

        Args:
            gate: Gate identifier (e.g., "nhi_classification", "migration_wave")
            details: Details of what was reviewed
            approved: Whether the review was approved
            reviewer: Name/ID of reviewer (if known)

        Returns:
            AuditEvent object
        """
        return self.log(
            action=f"human_review_{gate}",
            details={
                **details,
                "approved": approved,
                "reviewer": reviewer or self._get_user()
            },
            result="success" if approved else "blocked"
        )


# Convenience functions
_default_logger: Optional[AuditLogger] = None


def get_audit_logger(
    agent_id: str = "pam_consultant",
    environment: str = "dev"
) -> AuditLogger:
    """Get or create the default audit logger."""
    global _default_logger
    if _default_logger is None:
        _default_logger = AuditLogger(agent_id=agent_id, environment=environment)
    return _default_logger


def audit_log(action: str, details: Optional[Dict[str, Any]] = None) -> AuditEvent:
    """Convenience function to log an audit event using default logger."""
    logger = get_audit_logger()
    return logger.log(action, details)
