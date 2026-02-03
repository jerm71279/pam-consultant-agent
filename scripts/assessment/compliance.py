#!/usr/bin/env python3
"""
PAM Compliance Gap Mapper

Maps assessment results to compliance framework requirements and identifies gaps.
"""

import os
import yaml
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set
from pathlib import Path
from .scoring import AssessmentScore, DomainScore


@dataclass
class ComplianceRequirement:
    """A single compliance framework requirement."""
    id: str
    title: str
    pam_domains: List[str]
    pam_controls: List[str]
    priority: str  # critical, high, medium, low


@dataclass
class ComplianceProfile:
    """A compliance framework profile."""
    name: str
    version: str
    description: str
    requirements: List[ComplianceRequirement]
    minimum_maturity: Dict[str, str]  # priority -> required maturity level


@dataclass
class ComplianceGap:
    """A compliance gap identified during assessment."""
    requirement_id: str
    requirement_title: str
    framework: str
    priority: str
    required_maturity: str
    current_maturity: str
    affected_domains: List[str]
    affected_controls: List[str]
    control_scores: Dict[str, int]
    gap_description: str
    remediation_priority: int  # 1 = highest

    @property
    def is_critical(self) -> bool:
        return self.priority == "critical" and self.current_maturity != self.required_maturity


@dataclass
class ComplianceReport:
    """Full compliance assessment report."""
    framework: str
    framework_version: str
    total_requirements: int
    requirements_met: int
    requirements_partial: int
    requirements_gap: int
    gaps: List[ComplianceGap]
    coverage_percentage: float
    risk_score: str  # High, Medium, Low

    # Summary by priority
    critical_gaps: int = 0
    high_gaps: int = 0
    medium_gaps: int = 0
    low_gaps: int = 0

    @property
    def has_critical_gaps(self) -> bool:
        return self.critical_gaps > 0


class ComplianceMapper:
    """
    Maps PAM assessment results to compliance framework requirements.

    Supports:
    - NIST 800-53 Rev 5
    - PCI-DSS 4.0
    - HIPAA Security Rule
    - SOX ITGC
    - ISO 27001:2022
    - CIS Controls v8
    """

    MATURITY_ORDER = {"L1": 1, "L2": 2, "L3": 3}
    PRIORITY_ORDER = {"critical": 1, "high": 2, "medium": 3, "low": 4}

    def __init__(self, profiles_dir: Optional[str] = None):
        """
        Initialize compliance mapper.

        Args:
            profiles_dir: Path to compliance profile YAML files.
                         Defaults to config/compliance_profiles/
        """
        if profiles_dir is None:
            # Default to config/compliance_profiles relative to project root
            script_dir = Path(__file__).parent.parent.parent
            profiles_dir = script_dir / "config" / "compliance_profiles"

        self.profiles_dir = Path(profiles_dir)
        self.profiles: Dict[str, ComplianceProfile] = {}
        self._load_profiles()

    def _load_profiles(self) -> None:
        """Load all compliance profiles from YAML files."""
        if not self.profiles_dir.exists():
            return

        for yaml_file in self.profiles_dir.glob("*.yaml"):
            try:
                with open(yaml_file, 'r') as f:
                    data = yaml.safe_load(f)

                requirements = []
                for req in data.get("requirements", []):
                    requirements.append(ComplianceRequirement(
                        id=req["id"],
                        title=req["title"],
                        pam_domains=req.get("pam_domains", []),
                        pam_controls=req.get("pam_controls", []),
                        priority=req.get("priority", "medium")
                    ))

                profile = ComplianceProfile(
                    name=data.get("name", yaml_file.stem),
                    version=data.get("version", "unknown"),
                    description=data.get("description", ""),
                    requirements=requirements,
                    minimum_maturity=data.get("minimum_maturity", {
                        "critical": "L3",
                        "high": "L2",
                        "medium": "L1"
                    })
                )

                # Use filename stem as key (e.g., "pci_dss", "nist_800_53")
                self.profiles[yaml_file.stem] = profile

            except Exception as e:
                print(f"Warning: Failed to load compliance profile {yaml_file}: {e}")

    def get_available_frameworks(self) -> List[str]:
        """Return list of available compliance frameworks."""
        return list(self.profiles.keys())

    def get_profile(self, framework: str) -> Optional[ComplianceProfile]:
        """Get a specific compliance profile."""
        return self.profiles.get(framework)

    def _get_domain_maturity(self, assessment: AssessmentScore, domain_id: str) -> str:
        """Get maturity level for a domain by ID (e.g., 'D1' -> domain_id 1)."""
        domain_num = int(domain_id[1:]) if domain_id.startswith("D") else int(domain_id)

        for score in assessment.domain_scores:
            if score.domain_id == domain_num:
                return score.maturity_level

        return "L1"  # Default if domain not found

    def _get_control_score(self, assessment: AssessmentScore, control_id: str) -> int:
        """Get score for a specific control (e.g., 'D2.1' -> domain 2, question 1)."""
        # Parse control ID: D2.1 -> domain 2, question 1
        parts = control_id.split(".")
        if len(parts) != 2 or not parts[0].startswith("D"):
            return -1

        domain_num = int(parts[0][1:])
        question_num = int(parts[1])

        for score in assessment.domain_scores:
            if score.domain_id == domain_num:
                # Control scores are keyed by full control ID (D2.1)
                return score.control_scores.get(control_id, -1)

        return -1

    def _maturity_meets_requirement(self, current: str, required: str) -> bool:
        """Check if current maturity meets required level."""
        return self.MATURITY_ORDER.get(current, 0) >= self.MATURITY_ORDER.get(required, 0)

    def assess_compliance(
        self,
        assessment: AssessmentScore,
        framework: str
    ) -> ComplianceReport:
        """
        Assess compliance against a specific framework.

        Args:
            assessment: The PAM assessment scores
            framework: Framework name (e.g., 'pci_dss', 'nist_800_53')

        Returns:
            ComplianceReport with gaps identified
        """
        profile = self.profiles.get(framework)
        if not profile:
            raise ValueError(f"Unknown compliance framework: {framework}")

        gaps = []
        requirements_met = 0
        requirements_partial = 0

        for req in profile.requirements:
            required_maturity = profile.minimum_maturity.get(req.priority, "L2")

            # Get maturity levels for all affected domains
            domain_maturities = {}
            for domain_id in req.pam_domains:
                domain_maturities[domain_id] = self._get_domain_maturity(assessment, domain_id)

            # Get scores for all affected controls
            control_scores = {}
            for control_id in req.pam_controls:
                control_scores[control_id] = self._get_control_score(assessment, control_id)

            # Determine if requirement is met
            # Requirement is met if ALL affected domains meet the required maturity
            all_domains_meet = all(
                self._maturity_meets_requirement(mat, required_maturity)
                for mat in domain_maturities.values()
            )

            # Check for partial compliance (some domains meet requirement)
            some_domains_meet = any(
                self._maturity_meets_requirement(mat, required_maturity)
                for mat in domain_maturities.values()
            )

            if all_domains_meet:
                requirements_met += 1
            elif some_domains_meet:
                requirements_partial += 1
                # Partial compliance - identify which domains have gaps
                lowest_maturity = min(domain_maturities.values(),
                                     key=lambda x: self.MATURITY_ORDER.get(x, 0))
                gaps.append(self._create_gap(
                    req, profile, required_maturity, lowest_maturity,
                    domain_maturities, control_scores, is_partial=True
                ))
            else:
                # Full gap
                lowest_maturity = min(domain_maturities.values(),
                                     key=lambda x: self.MATURITY_ORDER.get(x, 0))
                gaps.append(self._create_gap(
                    req, profile, required_maturity, lowest_maturity,
                    domain_maturities, control_scores, is_partial=False
                ))

        # Sort gaps by priority
        gaps.sort(key=lambda g: (self.PRIORITY_ORDER.get(g.priority, 99), g.remediation_priority))

        # Calculate coverage
        total_reqs = len(profile.requirements)
        coverage = (requirements_met / total_reqs * 100) if total_reqs > 0 else 0

        # Calculate risk score
        critical_gaps = sum(1 for g in gaps if g.priority == "critical")
        high_gaps = sum(1 for g in gaps if g.priority == "high")

        if critical_gaps > 0:
            risk_score = "Critical"
        elif high_gaps > 2:
            risk_score = "High"
        elif high_gaps > 0 or len(gaps) > 3:
            risk_score = "Medium"
        else:
            risk_score = "Low"

        return ComplianceReport(
            framework=profile.name,
            framework_version=profile.version,
            total_requirements=total_reqs,
            requirements_met=requirements_met,
            requirements_partial=requirements_partial,
            requirements_gap=len(gaps) - requirements_partial,
            gaps=gaps,
            coverage_percentage=round(coverage, 1),
            risk_score=risk_score,
            critical_gaps=critical_gaps,
            high_gaps=high_gaps,
            medium_gaps=sum(1 for g in gaps if g.priority == "medium"),
            low_gaps=sum(1 for g in gaps if g.priority == "low")
        )

    def _create_gap(
        self,
        req: ComplianceRequirement,
        profile: ComplianceProfile,
        required_maturity: str,
        current_maturity: str,
        domain_maturities: Dict[str, str],
        control_scores: Dict[str, int],
        is_partial: bool
    ) -> ComplianceGap:
        """Create a compliance gap object."""
        # Identify domains that don't meet requirement
        affected_domains = [
            d for d, m in domain_maturities.items()
            if not self._maturity_meets_requirement(m, required_maturity)
        ]

        # Identify controls that need improvement (score < 2 for L2+, < 3 for L3)
        min_score = 2 if required_maturity == "L2" else 3 if required_maturity == "L3" else 1
        affected_controls = [
            c for c, s in control_scores.items()
            if s >= 0 and s < min_score
        ]

        # Generate gap description
        if is_partial:
            gap_desc = f"Partial compliance: {len(affected_domains)} of {len(domain_maturities)} domains below {required_maturity}"
        else:
            gap_desc = f"Non-compliant: All domains below required {required_maturity} maturity"

        # Calculate remediation priority based on:
        # 1. Priority level (critical > high > medium > low)
        # 2. Number of affected controls
        # 3. Current maturity gap size
        maturity_gap = self.MATURITY_ORDER.get(required_maturity, 2) - \
                      self.MATURITY_ORDER.get(current_maturity, 1)
        remediation_priority = (
            self.PRIORITY_ORDER.get(req.priority, 3) * 10 +
            maturity_gap * 3 +
            len(affected_controls)
        )

        return ComplianceGap(
            requirement_id=req.id,
            requirement_title=req.title,
            framework=profile.name,
            priority=req.priority,
            required_maturity=required_maturity,
            current_maturity=current_maturity,
            affected_domains=affected_domains,
            affected_controls=affected_controls,
            control_scores={k: v for k, v in control_scores.items() if v >= 0},
            gap_description=gap_desc,
            remediation_priority=remediation_priority
        )

    def assess_all_frameworks(
        self,
        assessment: AssessmentScore,
        frameworks: Optional[List[str]] = None
    ) -> Dict[str, ComplianceReport]:
        """
        Assess compliance against multiple frameworks.

        Args:
            assessment: The PAM assessment scores
            frameworks: List of frameworks to assess (default: all available)

        Returns:
            Dict mapping framework name to ComplianceReport
        """
        if frameworks is None:
            frameworks = list(self.profiles.keys())

        return {
            fw: self.assess_compliance(assessment, fw)
            for fw in frameworks
            if fw in self.profiles
        }

    def get_cross_framework_gaps(
        self,
        reports: Dict[str, ComplianceReport]
    ) -> List[Dict]:
        """
        Identify controls that appear as gaps across multiple frameworks.

        Returns list of cross-framework gap summaries.
        """
        # Track which controls appear in gaps across frameworks
        control_gaps: Dict[str, List[str]] = {}

        for framework, report in reports.items():
            for gap in report.gaps:
                for control in gap.affected_controls:
                    if control not in control_gaps:
                        control_gaps[control] = []
                    control_gaps[control].append(framework)

        # Filter to controls appearing in multiple frameworks
        cross_gaps = []
        for control, frameworks in control_gaps.items():
            if len(frameworks) > 1:
                cross_gaps.append({
                    "control": control,
                    "frameworks": frameworks,
                    "framework_count": len(frameworks),
                    "remediation_impact": f"Fixes gaps in {len(frameworks)} frameworks"
                })

        # Sort by number of frameworks affected
        cross_gaps.sort(key=lambda x: x["framework_count"], reverse=True)
        return cross_gaps

    def get_remediation_roadmap(
        self,
        report: ComplianceReport,
        timeline_weeks: int = 12
    ) -> List[Dict]:
        """
        Generate a remediation roadmap for compliance gaps.

        Args:
            report: Compliance report with gaps
            timeline_weeks: Total weeks for remediation plan

        Returns:
            List of remediation phases with tasks
        """
        if not report.gaps:
            return []

        # Divide into 3 phases based on priority
        phase_1_gaps = [g for g in report.gaps if g.priority in ("critical", "high")]
        phase_2_gaps = [g for g in report.gaps if g.priority == "medium"]
        phase_3_gaps = [g for g in report.gaps if g.priority == "low"]

        roadmap = []

        # Phase 1: Critical and High priority (40% of time)
        if phase_1_gaps:
            roadmap.append({
                "phase": 1,
                "name": "Critical Remediation",
                "duration_weeks": int(timeline_weeks * 0.4),
                "focus": "Address critical and high-priority gaps",
                "gaps": [
                    {
                        "requirement": f"{g.requirement_id}: {g.requirement_title}",
                        "current": g.current_maturity,
                        "target": g.required_maturity,
                        "controls": g.affected_controls
                    }
                    for g in phase_1_gaps
                ]
            })

        # Phase 2: Medium priority (35% of time)
        if phase_2_gaps:
            roadmap.append({
                "phase": 2,
                "name": "Core Improvements",
                "duration_weeks": int(timeline_weeks * 0.35),
                "focus": "Address medium-priority gaps",
                "gaps": [
                    {
                        "requirement": f"{g.requirement_id}: {g.requirement_title}",
                        "current": g.current_maturity,
                        "target": g.required_maturity,
                        "controls": g.affected_controls
                    }
                    for g in phase_2_gaps
                ]
            })

        # Phase 3: Low priority (25% of time)
        if phase_3_gaps:
            roadmap.append({
                "phase": 3,
                "name": "Optimization",
                "duration_weeks": int(timeline_weeks * 0.25),
                "focus": "Address low-priority gaps and optimize",
                "gaps": [
                    {
                        "requirement": f"{g.requirement_id}: {g.requirement_title}",
                        "current": g.current_maturity,
                        "target": g.required_maturity,
                        "controls": g.affected_controls
                    }
                    for g in phase_3_gaps
                ]
            })

        return roadmap
