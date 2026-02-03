#!/usr/bin/env python3
"""
PAM Security Assessment Questionnaire

Implements the 10-domain, 50-control assessment questionnaire
from the security_assessment_framework.md reference.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional
import json


class MaturityLevel(Enum):
    """Maturity level for each control."""
    L1 = 1  # Initial - Ad-hoc, manual, reactive
    L2 = 2  # Developing - Defined processes, partial coverage
    L3 = 3  # Optimized - Automated, comprehensive, proactive
    NA = 0  # Not Applicable


@dataclass
class Question:
    """A single assessment question."""
    id: str
    domain: str
    domain_id: int
    text: str
    options: Dict[str, str]  # {A: description, B: description, ...}
    scoring: Dict[str, int] = field(default_factory=dict)  # {A: 0, B: 1, C: 2, D: 3}

    def get_score(self, answer: str) -> int:
        """Get score for an answer."""
        return self.scoring.get(answer.upper(), 0)


@dataclass
class Answer:
    """An answer to a question."""
    question_id: str
    selected: str  # A, B, C, D, or NA
    score: int
    notes: Optional[str] = None


@dataclass
class DomainQuestions:
    """Questions for a single domain."""
    domain_id: int
    domain_name: str
    objective: str
    questions: List[Question]


class Questionnaire:
    """
    PAM Security Assessment Questionnaire.

    10 Domains, 5 questions each = 50 total controls.
    """

    def __init__(self):
        self.domains = self._build_questionnaire()
        self.answers: Dict[str, Answer] = {}

    def _build_questionnaire(self) -> List[DomainQuestions]:
        """Build the complete questionnaire from reference data."""
        return [
            self._domain_1_discovery(),
            self._domain_2_vaulting(),
            self._domain_3_password(),
            self._domain_4_access(),
            self._domain_5_session(),
            self._domain_6_mfa(),
            self._domain_7_audit(),
            self._domain_8_threat(),
            self._domain_9_endpoint(),
            self._domain_10_cloud(),
        ]

    def _domain_1_discovery(self) -> DomainQuestions:
        """Domain 1: Privileged Account Discovery & Inventory"""
        return DomainQuestions(
            domain_id=1,
            domain_name="Privileged Account Discovery & Inventory",
            objective="All privileged accounts are identified, classified, and tracked.",
            questions=[
                Question(
                    id="D1.1", domain="Discovery", domain_id=1,
                    text="How are privileged accounts discovered?",
                    options={
                        "A": "No formal discovery process",
                        "B": "Manual inventory (updated periodically)",
                        "C": "Automated scans (scheduled)",
                        "D": "Continuous automated discovery with auto-onboarding"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D1.2", domain="Discovery", domain_id=1,
                    text="Is there a complete inventory of service accounts?",
                    options={
                        "A": "No inventory exists",
                        "B": "Partial inventory (known accounts only)",
                        "C": "Complete inventory (manually maintained)",
                        "D": "Complete inventory (automatically updated)"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D1.3", domain="Discovery", domain_id=1,
                    text="Are non-human identities (NHI) classified by risk?",
                    options={
                        "A": "No classification",
                        "B": "Informal classification",
                        "C": "Formal risk-based classification",
                        "D": "Automated classification with treatment rules"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D1.4", domain="Discovery", domain_id=1,
                    text="How are orphaned/dormant accounts handled?",
                    options={
                        "A": "Not tracked",
                        "B": "Manual periodic review",
                        "C": "Automated detection with alerts",
                        "D": "Automated detection and remediation"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D1.5", domain="Discovery", domain_id=1,
                    text="Are cloud privileged accounts included in PAM?",
                    options={
                        "A": "No cloud coverage",
                        "B": "Partial (some cloud platforms)",
                        "C": "Full coverage (all cloud platforms)",
                        "D": "Full coverage with federated identity"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
            ]
        )

    def _domain_2_vaulting(self) -> DomainQuestions:
        """Domain 2: Credential Vaulting & Protection"""
        return DomainQuestions(
            domain_id=2,
            domain_name="Credential Vaulting & Protection",
            objective="Privileged credentials are securely stored and protected.",
            questions=[
                Question(
                    id="D2.1", domain="Vaulting", domain_id=2,
                    text="What percentage of privileged credentials are vaulted?",
                    options={
                        "A": "<25%",
                        "B": "25-50%",
                        "C": "50-90%",
                        "D": ">90%"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D2.2", domain="Vaulting", domain_id=2,
                    text="How are vaulted credentials encrypted at rest?",
                    options={
                        "A": "Not encrypted / Unknown",
                        "B": "Basic encryption (AES-128 or equivalent)",
                        "C": "Strong encryption (AES-256)",
                        "D": "HSM-backed encryption"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D2.3", domain="Vaulting", domain_id=2,
                    text="How are credentials protected in transit?",
                    options={
                        "A": "Not encrypted / Unknown",
                        "B": "TLS 1.0/1.1",
                        "C": "TLS 1.2",
                        "D": "TLS 1.3 or mTLS"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D2.4", domain="Vaulting", domain_id=2,
                    text="Is the vault highly available?",
                    options={
                        "A": "Single instance (no HA)",
                        "B": "Backup/restore capability",
                        "C": "Active-passive failover",
                        "D": "Active-active with geographic redundancy"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D2.5", domain="Vaulting", domain_id=2,
                    text="Are vault access events logged?",
                    options={
                        "A": "No logging",
                        "B": "Basic logging (success/failure)",
                        "C": "Detailed logging (who, what, when)",
                        "D": "Detailed logging integrated with SIEM"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
            ]
        )

    def _domain_3_password(self) -> DomainQuestions:
        """Domain 3: Password Management & Rotation"""
        return DomainQuestions(
            domain_id=3,
            domain_name="Password Management & Rotation",
            objective="Privileged passwords are rotated regularly and meet complexity requirements.",
            questions=[
                Question(
                    id="D3.1", domain="Password", domain_id=3,
                    text="How are privileged passwords rotated?",
                    options={
                        "A": "Manual rotation only",
                        "B": "Automated rotation (on-demand)",
                        "C": "Automated rotation (scheduled)",
                        "D": "Automated rotation (event-driven + scheduled)"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D3.2", domain="Password", domain_id=3,
                    text="How often are human admin passwords rotated?",
                    options={
                        "A": "Never / Unknown",
                        "B": ">90 days",
                        "C": "30-90 days",
                        "D": "<30 days"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D3.3", domain="Password", domain_id=3,
                    text="How often are service account passwords rotated?",
                    options={
                        "A": "Never",
                        "B": "Annually",
                        "C": "Quarterly",
                        "D": "Monthly or more frequently"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D3.4", domain="Password", domain_id=3,
                    text="Are password complexity requirements enforced?",
                    options={
                        "A": "No requirements",
                        "B": "Basic (8+ chars, some complexity)",
                        "C": "Strong (12+ chars, full complexity)",
                        "D": "Maximum entropy (20+ random chars)"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D3.5", domain="Password", domain_id=3,
                    text="Are passwords verified against target systems?",
                    options={
                        "A": "No verification",
                        "B": "Manual verification",
                        "C": "Automated verification (scheduled)",
                        "D": "Continuous verification with alerting"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
            ]
        )

    def _domain_4_access(self) -> DomainQuestions:
        """Domain 4: Access Control & Least Privilege"""
        return DomainQuestions(
            domain_id=4,
            domain_name="Access Control & Least Privilege",
            objective="Access to privileged accounts follows least privilege principles.",
            questions=[
                Question(
                    id="D4.1", domain="Access", domain_id=4,
                    text="Is role-based access control (RBAC) implemented?",
                    options={
                        "A": "No formal roles",
                        "B": "Basic roles (2-3 levels)",
                        "C": "Defined roles with segregation",
                        "D": "Fine-grained RBAC with attributes"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D4.2", domain="Access", domain_id=4,
                    text="Is just-in-time (JIT) access available?",
                    options={
                        "A": "No - permanent access only",
                        "B": "Time-limited checkout available",
                        "C": "Request-based JIT with approval",
                        "D": "Automated JIT based on context"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D4.3", domain="Access", domain_id=4,
                    text="Are approval workflows used for privileged access?",
                    options={
                        "A": "No approvals required",
                        "B": "Informal approval (email/ticket)",
                        "C": "Single-level formal approval",
                        "D": "Multi-level approval with escalation"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D4.4", domain="Access", domain_id=4,
                    text="Do privileged access grants automatically expire?",
                    options={
                        "A": "No - access is permanent",
                        "B": "Access expires after session",
                        "C": "Access expires after defined period",
                        "D": "Access expires with automatic review trigger"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D4.5", domain="Access", domain_id=4,
                    text="Are access certifications performed regularly?",
                    options={
                        "A": "Never",
                        "B": "Annually",
                        "C": "Semi-annually",
                        "D": "Quarterly or more frequently"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
            ]
        )

    def _domain_5_session(self) -> DomainQuestions:
        """Domain 5: Session Management & Monitoring"""
        return DomainQuestions(
            domain_id=5,
            domain_name="Session Management & Monitoring",
            objective="Privileged sessions are controlled, isolated, and recorded.",
            questions=[
                Question(
                    id="D5.1", domain="Session", domain_id=5,
                    text="Are privileged sessions isolated (jump server/proxy)?",
                    options={
                        "A": "No isolation - direct access",
                        "B": "Optional isolation",
                        "C": "Isolation for some systems",
                        "D": "All privileged sessions isolated"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D5.2", domain="Session", domain_id=5,
                    text="Are privileged sessions recorded?",
                    options={
                        "A": "No recording",
                        "B": "Recording for some sessions",
                        "C": "Recording for high-risk sessions",
                        "D": "All sessions recorded"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D5.3", domain="Session", domain_id=5,
                    text="Can privileged sessions be monitored in real-time?",
                    options={
                        "A": "No monitoring capability",
                        "B": "Alerts only (no live view)",
                        "C": "Live monitoring available",
                        "D": "Live monitoring with intervention capability"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D5.4", domain="Session", domain_id=5,
                    text="Can sessions be terminated remotely?",
                    options={
                        "A": "No termination capability",
                        "B": "Manual termination (kill process)",
                        "C": "PAM-based termination",
                        "D": "Automated termination on policy violation"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D5.5", domain="Session", domain_id=5,
                    text="Is command filtering/blocking in place?",
                    options={
                        "A": "No filtering",
                        "B": "Basic blacklist",
                        "C": "Comprehensive blacklist",
                        "D": "Context-aware filtering with ML"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
            ]
        )

    def _domain_6_mfa(self) -> DomainQuestions:
        """Domain 6: Multi-Factor Authentication"""
        return DomainQuestions(
            domain_id=6,
            domain_name="Multi-Factor Authentication",
            objective="MFA is required for all privileged access.",
            questions=[
                Question(
                    id="D6.1", domain="MFA", domain_id=6,
                    text="Is MFA required for PAM vault access?",
                    options={
                        "A": "No MFA",
                        "B": "MFA optional",
                        "C": "MFA for admins only",
                        "D": "MFA for all users"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D6.2", domain="MFA", domain_id=6,
                    text="Is MFA required for privileged sessions?",
                    options={
                        "A": "No MFA",
                        "B": "MFA for some sessions",
                        "C": "MFA for high-risk sessions",
                        "D": "MFA for all privileged sessions"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D6.3", domain="MFA", domain_id=6,
                    text="What MFA methods are used?",
                    options={
                        "A": "SMS/Voice only",
                        "B": "Email OTP",
                        "C": "Authenticator app (TOTP/Push)",
                        "D": "FIDO2/Hardware token (phishing-resistant)"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D6.4", domain="MFA", domain_id=6,
                    text="Is step-up authentication used for sensitive actions?",
                    options={
                        "A": "No step-up auth",
                        "B": "Step-up for some actions",
                        "C": "Step-up for high-risk actions",
                        "D": "Context-aware step-up"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D6.5", domain="MFA", domain_id=6,
                    text="How are service accounts authenticated?",
                    options={
                        "A": "Password only",
                        "B": "IP restrictions",
                        "C": "Certificate-based",
                        "D": "Workload identity / zero-trust"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
            ]
        )

    def _domain_7_audit(self) -> DomainQuestions:
        """Domain 7: Audit & Compliance"""
        return DomainQuestions(
            domain_id=7,
            domain_name="Audit & Compliance",
            objective="All privileged activity is logged and auditable.",
            questions=[
                Question(
                    id="D7.1", domain="Audit", domain_id=7,
                    text="Are all privileged access events logged?",
                    options={
                        "A": "Partial logging",
                        "B": "All access logged",
                        "C": "All access + activity logged",
                        "D": "Comprehensive logging with context"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D7.2", domain="Audit", domain_id=7,
                    text="Are audit logs protected from tampering?",
                    options={
                        "A": "No protection",
                        "B": "Access controls only",
                        "C": "Read-only storage",
                        "D": "Immutable/signed logs"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D7.3", domain="Audit", domain_id=7,
                    text="Are PAM logs integrated with SIEM?",
                    options={
                        "A": "No integration",
                        "B": "Manual export",
                        "C": "Automated forwarding",
                        "D": "Real-time integration with correlation"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D7.4", domain="Audit", domain_id=7,
                    text="Are compliance reports generated?",
                    options={
                        "A": "No reporting",
                        "B": "Manual reports",
                        "C": "Scheduled automated reports",
                        "D": "Real-time dashboards + automated reports"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D7.5", domain="Audit", domain_id=7,
                    text="How long are audit logs retained?",
                    options={
                        "A": "<90 days",
                        "B": "90 days - 1 year",
                        "C": "1-3 years",
                        "D": "7+ years"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
            ]
        )

    def _domain_8_threat(self) -> DomainQuestions:
        """Domain 8: Threat Detection & Response"""
        return DomainQuestions(
            domain_id=8,
            domain_name="Threat Detection & Response",
            objective="Anomalous privileged activity is detected and responded to.",
            questions=[
                Question(
                    id="D8.1", domain="Threat", domain_id=8,
                    text="Is behavioral analytics used for privileged access?",
                    options={
                        "A": "No analytics",
                        "B": "Basic rule-based detection",
                        "C": "Advanced rule-based detection",
                        "D": "ML-based behavioral analytics"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D8.2", domain="Threat", domain_id=8,
                    text="How are anomalies alerted?",
                    options={
                        "A": "No alerting",
                        "B": "Email alerts",
                        "C": "SIEM/ticketing integration",
                        "D": "SOAR integration with auto-response"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D8.3", domain="Threat", domain_id=8,
                    text="Is credential theft detection in place?",
                    options={
                        "A": "No detection",
                        "B": "Signature-based (known attacks)",
                        "C": "Behavioral detection",
                        "D": "Advanced detection with deception"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D8.4", domain="Threat", domain_id=8,
                    text="Is PAM integrated with incident response?",
                    options={
                        "A": "No integration",
                        "B": "Manual escalation",
                        "C": "Documented playbooks",
                        "D": "Automated SOAR integration"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D8.5", domain="Threat", domain_id=8,
                    text="Are threat intelligence feeds used?",
                    options={
                        "A": "No threat intel",
                        "B": "Vendor feeds only",
                        "C": "Multiple threat feeds",
                        "D": "Comprehensive feeds with automation"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
            ]
        )

    def _domain_9_endpoint(self) -> DomainQuestions:
        """Domain 9: Endpoint Privilege Management"""
        return DomainQuestions(
            domain_id=9,
            domain_name="Endpoint Privilege Management",
            objective="Endpoint local admin rights are controlled.",
            questions=[
                Question(
                    id="D9.1", domain="Endpoint", domain_id=9,
                    text="What percentage of users have local admin rights?",
                    options={
                        "A": ">50%",
                        "B": "25-50%",
                        "C": "10-25%",
                        "D": "<10%"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D9.2", domain="Endpoint", domain_id=9,
                    text="Is application elevation available without admin rights?",
                    options={
                        "A": "No - users need admin",
                        "B": "Ad-hoc elevation (IT request)",
                        "C": "Whitelist-based elevation",
                        "D": "Context-aware elevation with logging"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D9.3", domain="Endpoint", domain_id=9,
                    text="Is application blocking in place?",
                    options={
                        "A": "No blocking",
                        "B": "Basic blacklist",
                        "C": "Comprehensive blacklist",
                        "D": "Default-deny with whitelist"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D9.4", domain="Endpoint", domain_id=9,
                    text="Are endpoint privilege events logged?",
                    options={
                        "A": "No logging",
                        "B": "Basic logging",
                        "C": "Detailed logging",
                        "D": "Detailed logging with SIEM integration"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D9.5", domain="Endpoint", domain_id=9,
                    text="What percentage of endpoints have EPM agents?",
                    options={
                        "A": "None",
                        "B": "<25%",
                        "C": "25-75%",
                        "D": ">75%"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
            ]
        )

    def _domain_10_cloud(self) -> DomainQuestions:
        """Domain 10: Cloud & DevOps Integration"""
        return DomainQuestions(
            domain_id=10,
            domain_name="Cloud & DevOps Integration",
            objective="PAM extends to cloud and CI/CD environments.",
            questions=[
                Question(
                    id="D10.1", domain="Cloud", domain_id=10,
                    text="Are cloud IAM privileges managed through PAM?",
                    options={
                        "A": "No integration",
                        "B": "Partial (some platforms)",
                        "C": "Full integration (all platforms)",
                        "D": "Federated identity with JIT"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D10.2", domain="Cloud", domain_id=10,
                    text="How are secrets managed in DevOps pipelines?",
                    options={
                        "A": "Hardcoded in code/config",
                        "B": "Environment variables",
                        "C": "Vault integration (static secrets)",
                        "D": "Dynamic secrets with auto-rotation"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D10.3", domain="Cloud", domain_id=10,
                    text="How are CI/CD pipeline credentials managed?",
                    options={
                        "A": "Static credentials in pipeline",
                        "B": "Secrets injected at runtime",
                        "C": "Short-lived credentials",
                        "D": "Just-in-time credentials per build"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D10.4", domain="Cloud", domain_id=10,
                    text="How are container/Kubernetes secrets managed?",
                    options={
                        "A": "ConfigMaps / plain text",
                        "B": "Kubernetes Secrets (base64)",
                        "C": "Sealed Secrets / external secrets",
                        "D": "CSI driver with vault integration"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
                Question(
                    id="D10.5", domain="Cloud", domain_id=10,
                    text="Is infrastructure-as-code scanned for secrets?",
                    options={
                        "A": "No scanning",
                        "B": "Manual review",
                        "C": "Pre-commit scanning",
                        "D": "Pipeline + runtime scanning"
                    },
                    scoring={"A": 0, "B": 1, "C": 2, "D": 3}
                ),
            ]
        )

    def get_all_questions(self) -> List[Question]:
        """Get all questions across all domains."""
        questions = []
        for domain in self.domains:
            questions.extend(domain.questions)
        return questions

    def get_domain(self, domain_id: int) -> Optional[DomainQuestions]:
        """Get a specific domain by ID."""
        for domain in self.domains:
            if domain.domain_id == domain_id:
                return domain
        return None

    def record_answer(self, question_id: str, selected: str, notes: Optional[str] = None):
        """Record an answer to a question."""
        # Find the question
        for domain in self.domains:
            for question in domain.questions:
                if question.id == question_id:
                    score = question.get_score(selected)
                    self.answers[question_id] = Answer(
                        question_id=question_id,
                        selected=selected.upper(),
                        score=score,
                        notes=notes
                    )
                    return

    def get_domain_answers(self, domain_id: int) -> List[Answer]:
        """Get all answers for a domain."""
        domain = self.get_domain(domain_id)
        if not domain:
            return []

        answers = []
        for question in domain.questions:
            if question.id in self.answers:
                answers.append(self.answers[question.id])
        return answers

    def to_json(self) -> str:
        """Export answers to JSON."""
        data = {
            "answers": {
                qid: {
                    "selected": ans.selected,
                    "score": ans.score,
                    "notes": ans.notes
                }
                for qid, ans in self.answers.items()
            }
        }
        return json.dumps(data, indent=2)

    def from_json(self, json_str: str):
        """Import answers from JSON."""
        data = json.loads(json_str)
        for qid, ans_data in data.get("answers", {}).items():
            self.record_answer(
                question_id=qid,
                selected=ans_data["selected"],
                notes=ans_data.get("notes")
            )
