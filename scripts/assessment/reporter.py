#!/usr/bin/env python3
"""
PAM Assessment Report Generator

Generates executive and technical reports from assessment results.
"""

import json
from dataclasses import asdict
from datetime import datetime
from typing import Dict, List, Optional
from pathlib import Path

from .scoring import AssessmentScore, DomainScore
from .compliance import ComplianceReport, ComplianceGap


class AssessmentReporter:
    """
    Generates PAM security assessment reports.

    Output formats:
    - Markdown: Executive and technical reports
    - JSON: Machine-readable assessment data
    - HTML: Styled reports for sharing
    """

    MATURITY_DESCRIPTIONS = {
        "L1": "Initial - Ad-hoc processes, significant gaps, high risk",
        "L2": "Developing - Defined processes, partial coverage, moderate risk",
        "L3": "Optimized - Automated, comprehensive, managed risk"
    }

    DOMAIN_DESCRIPTIONS = {
        1: "Discovery & Inventory",
        2: "Credential Vaulting",
        3: "Password Rotation",
        4: "Access Control",
        5: "Session Management",
        6: "MFA & Authentication",
        7: "Audit & Logging",
        8: "Threat Detection",
        9: "Endpoint Privilege",
        10: "Cloud & DevOps"
    }

    def __init__(self, customer_name: str = "Customer", assessor_name: str = "PAM Consultant"):
        """
        Initialize reporter.

        Args:
            customer_name: Name of the organization being assessed
            assessor_name: Name of the consultant performing assessment
        """
        self.customer_name = customer_name
        self.assessor_name = assessor_name
        self.report_date = datetime.now().strftime("%Y-%m-%d")

    def generate_executive_summary(
        self,
        assessment: AssessmentScore,
        compliance_reports: Optional[Dict[str, ComplianceReport]] = None
    ) -> str:
        """
        Generate executive summary report in Markdown.

        Args:
            assessment: PAM assessment scores
            compliance_reports: Optional dict of compliance reports

        Returns:
            Markdown formatted executive summary
        """
        lines = []

        # Header
        lines.append(f"# PAM Security Assessment - Executive Summary")
        lines.append("")
        lines.append(f"**Organization:** {self.customer_name}")
        lines.append(f"**Assessment Date:** {self.report_date}")
        lines.append(f"**Assessor:** {self.assessor_name}")
        lines.append("")
        lines.append("---")
        lines.append("")

        # Overall Score
        lines.append("## Overall Security Posture")
        lines.append("")
        lines.append(f"| Metric | Value |")
        lines.append("|--------|-------|")
        lines.append(f"| **Overall Maturity** | {assessment.overall_maturity} |")
        lines.append(f"| **Overall Score** | {assessment.overall_percentage}% |")
        lines.append(f"| **Domains Assessed** | {assessment.domains_complete}/{assessment.domains_total} |")
        lines.append(f"| **Maturity Level** | {self.MATURITY_DESCRIPTIONS.get(assessment.overall_maturity, 'Unknown')} |")
        lines.append("")

        # Risk Summary
        lines.append("## Risk Summary")
        lines.append("")

        if assessment.priority_1_domains:
            lines.append("### Immediate Attention Required (P1)")
            lines.append("")
            lines.append("These domains directly enable security breaches and require immediate remediation:")
            lines.append("")
            for domain in assessment.priority_1_domains:
                lines.append(f"- {domain}")
            lines.append("")

        if assessment.priority_2_domains:
            lines.append("### High Priority (P2)")
            lines.append("")
            lines.append("These domains affect lateral movement prevention and forensic capabilities:")
            lines.append("")
            for domain in assessment.priority_2_domains:
                lines.append(f"- {domain}")
            lines.append("")

        if assessment.priority_3_domains:
            lines.append("### Improvement Needed (P3)")
            lines.append("")
            for domain in assessment.priority_3_domains:
                lines.append(f"- {domain}")
            lines.append("")

        if not (assessment.priority_1_domains or assessment.priority_2_domains or assessment.priority_3_domains):
            lines.append("All domains meet minimum maturity thresholds.")
            lines.append("")

        # Domain Scores Table
        lines.append("## Domain Maturity Scores")
        lines.append("")
        lines.append("| Domain | Score | Maturity | Status |")
        lines.append("|--------|-------|----------|--------|")

        for score in assessment.domain_scores:
            status = self._get_status_indicator(score)
            lines.append(f"| {score.domain_name} | {score.percentage}% | {score.maturity_level} | {status} |")

        lines.append("")

        # Compliance Summary (if provided)
        if compliance_reports:
            lines.append("## Compliance Status")
            lines.append("")
            lines.append("| Framework | Coverage | Risk | Critical Gaps |")
            lines.append("|-----------|----------|------|---------------|")

            for fw, report in compliance_reports.items():
                lines.append(f"| {report.framework} | {report.coverage_percentage}% | {report.risk_score} | {report.critical_gaps} |")

            lines.append("")

        # Recommendations
        lines.append("## Key Recommendations")
        lines.append("")
        lines.append("### Immediate Actions (0-30 days)")
        lines.append("")

        immediate_actions = self._get_immediate_actions(assessment)
        for i, action in enumerate(immediate_actions[:5], 1):
            lines.append(f"{i}. {action}")

        lines.append("")
        lines.append("### Short-Term Improvements (30-90 days)")
        lines.append("")

        short_term = self._get_short_term_actions(assessment)
        for i, action in enumerate(short_term[:5], 1):
            lines.append(f"{i}. {action}")

        lines.append("")
        lines.append("---")
        lines.append("")
        lines.append(f"*Report generated by PAM Consultant Agent on {self.report_date}*")

        return "\n".join(lines)

    def generate_technical_report(
        self,
        assessment: AssessmentScore,
        compliance_reports: Optional[Dict[str, ComplianceReport]] = None,
        quick_wins: Optional[List[Dict]] = None
    ) -> str:
        """
        Generate detailed technical assessment report.

        Args:
            assessment: PAM assessment scores
            compliance_reports: Optional dict of compliance reports
            quick_wins: Optional list of quick win recommendations

        Returns:
            Markdown formatted technical report
        """
        lines = []

        # Header
        lines.append(f"# PAM Security Assessment - Technical Report")
        lines.append("")
        lines.append(f"**Organization:** {self.customer_name}")
        lines.append(f"**Assessment Date:** {self.report_date}")
        lines.append(f"**Assessor:** {self.assessor_name}")
        lines.append("")
        lines.append("---")
        lines.append("")

        # Overall Assessment
        lines.append("## 1. Overall Assessment")
        lines.append("")
        lines.append(f"**Overall Maturity Level:** {assessment.overall_maturity}")
        lines.append(f"**Overall Score:** {assessment.overall_percentage}%")
        lines.append(f"**Total Points:** {assessment.total_points}/{assessment.max_points}")
        lines.append("")

        # Detailed Domain Analysis
        lines.append("## 2. Domain Analysis")
        lines.append("")

        for score in assessment.domain_scores:
            lines.append(f"### 2.{score.domain_id}. {score.domain_name}")
            lines.append("")
            lines.append(f"**Maturity Level:** {score.maturity_level}")
            lines.append(f"**Score:** {score.percentage}% ({score.total_points}/{score.max_points} points)")
            lines.append(f"**Questions Answered:** {score.questions_answered}/{score.questions_total}")
            lines.append("")

            # Control-level scores
            if score.control_scores:
                lines.append("**Control Scores:**")
                lines.append("")
                lines.append("| Control | Score | Status |")
                lines.append("|---------|-------|--------|")

                for control_id, ctrl_score in score.control_scores.items():
                    if ctrl_score >= 0:
                        status = self._get_control_status(ctrl_score)
                        lines.append(f"| {control_id} | {ctrl_score}/3 | {status} |")
                    else:
                        lines.append(f"| {control_id} | N/A | Not Answered |")

                lines.append("")

        # Quick Wins
        if quick_wins:
            lines.append("## 3. Quick Wins")
            lines.append("")
            lines.append("High-impact, low-effort improvements that can be implemented quickly:")
            lines.append("")
            lines.append("| Control | Action | Effort | Impact |")
            lines.append("|---------|--------|--------|--------|")

            for win in quick_wins:
                lines.append(f"| {win.get('control_id', 'N/A')} | {win.get('action', '')} | {win.get('effort', '')} | {win.get('impact', '')} |")

            lines.append("")

        # Compliance Details
        if compliance_reports:
            lines.append("## 4. Compliance Gap Analysis")
            lines.append("")

            for fw, report in compliance_reports.items():
                lines.append(f"### 4.{list(compliance_reports.keys()).index(fw)+1}. {report.framework} (v{report.framework_version})")
                lines.append("")
                lines.append(f"**Coverage:** {report.coverage_percentage}%")
                lines.append(f"**Risk Level:** {report.risk_score}")
                lines.append(f"**Requirements Met:** {report.requirements_met}/{report.total_requirements}")
                lines.append(f"**Partial Compliance:** {report.requirements_partial}")
                lines.append(f"**Gaps Identified:** {len(report.gaps)}")
                lines.append("")

                if report.gaps:
                    lines.append("**Compliance Gaps:**")
                    lines.append("")
                    lines.append("| Requirement | Priority | Current | Required | Affected Controls |")
                    lines.append("|-------------|----------|---------|----------|-------------------|")

                    for gap in report.gaps[:10]:  # Limit to top 10 gaps
                        controls = ", ".join(gap.affected_controls[:3])
                        if len(gap.affected_controls) > 3:
                            controls += f" (+{len(gap.affected_controls)-3} more)"
                        lines.append(f"| {gap.requirement_id}: {gap.requirement_title[:30]}... | {gap.priority} | {gap.current_maturity} | {gap.required_maturity} | {controls} |")

                    lines.append("")

        # Remediation Roadmap
        lines.append("## 5. Remediation Roadmap")
        lines.append("")
        lines.append(self._generate_roadmap(assessment))
        lines.append("")

        # Appendix
        lines.append("## Appendix A: Maturity Levels")
        lines.append("")
        lines.append("| Level | Description |")
        lines.append("|-------|-------------|")
        for level, desc in self.MATURITY_DESCRIPTIONS.items():
            lines.append(f"| {level} | {desc} |")
        lines.append("")

        lines.append("---")
        lines.append("")
        lines.append(f"*Report generated by PAM Consultant Agent on {self.report_date}*")

        return "\n".join(lines)

    def generate_json_report(
        self,
        assessment: AssessmentScore,
        compliance_reports: Optional[Dict[str, ComplianceReport]] = None,
        quick_wins: Optional[List[Dict]] = None
    ) -> str:
        """
        Generate JSON formatted assessment data.

        Args:
            assessment: PAM assessment scores
            compliance_reports: Optional dict of compliance reports
            quick_wins: Optional list of quick win recommendations

        Returns:
            JSON formatted assessment data
        """
        report_data = {
            "metadata": {
                "customer": self.customer_name,
                "assessor": self.assessor_name,
                "date": self.report_date,
                "version": "1.0"
            },
            "assessment": {
                "overall_maturity": assessment.overall_maturity,
                "overall_percentage": assessment.overall_percentage,
                "total_points": assessment.total_points,
                "max_points": assessment.max_points,
                "domains_complete": assessment.domains_complete,
                "domains_total": assessment.domains_total,
                "priority_1_domains": assessment.priority_1_domains,
                "priority_2_domains": assessment.priority_2_domains,
                "priority_3_domains": assessment.priority_3_domains,
                "domain_scores": [
                    {
                        "domain_id": ds.domain_id,
                        "domain_name": ds.domain_name,
                        "maturity_level": ds.maturity_level,
                        "percentage": ds.percentage,
                        "total_points": ds.total_points,
                        "max_points": ds.max_points,
                        "questions_answered": ds.questions_answered,
                        "questions_total": ds.questions_total,
                        "control_scores": ds.control_scores
                    }
                    for ds in assessment.domain_scores
                ]
            }
        }

        if compliance_reports:
            report_data["compliance"] = {
                fw: {
                    "framework": report.framework,
                    "version": report.framework_version,
                    "coverage_percentage": report.coverage_percentage,
                    "risk_score": report.risk_score,
                    "requirements_met": report.requirements_met,
                    "requirements_partial": report.requirements_partial,
                    "total_requirements": report.total_requirements,
                    "critical_gaps": report.critical_gaps,
                    "high_gaps": report.high_gaps,
                    "gaps": [
                        {
                            "requirement_id": gap.requirement_id,
                            "requirement_title": gap.requirement_title,
                            "priority": gap.priority,
                            "current_maturity": gap.current_maturity,
                            "required_maturity": gap.required_maturity,
                            "affected_controls": gap.affected_controls
                        }
                        for gap in report.gaps
                    ]
                }
                for fw, report in compliance_reports.items()
            }

        if quick_wins:
            report_data["quick_wins"] = quick_wins

        return json.dumps(report_data, indent=2)

    def _get_status_indicator(self, score: DomainScore) -> str:
        """Get status indicator emoji/text for domain score."""
        if score.percentage >= 67:
            return "Optimized"
        elif score.percentage >= 50:
            return "Developing"
        elif score.percentage >= 34:
            return "Initial"
        else:
            return "Critical Gap"

    def _get_control_status(self, score: int) -> str:
        """Get status indicator for control score."""
        if score == 3:
            return "Optimized"
        elif score == 2:
            return "Developing"
        elif score == 1:
            return "Initial"
        else:
            return "Not Implemented"

    def _get_immediate_actions(self, assessment: AssessmentScore) -> List[str]:
        """Generate immediate action recommendations."""
        actions = []

        # Priority 1 domains
        if assessment.priority_1_domains:
            for domain in assessment.priority_1_domains:
                if "Vaulting" in domain:
                    actions.append("Implement centralized credential vaulting for all privileged accounts")
                elif "Rotation" in domain:
                    actions.append("Enable automated password rotation with minimum 30-day cycles")
                elif "MFA" in domain:
                    actions.append("Require MFA for all vault access and privileged sessions")

        # Check for specific low scores
        for score in assessment.domain_scores:
            if score.percentage < 34:
                if score.domain_id == 7:
                    actions.append("Establish comprehensive audit logging for all privileged activities")
                elif score.domain_id == 5:
                    actions.append("Implement session recording for all privileged access")

        if not actions:
            actions.append("Maintain current security controls and continue regular assessments")

        return actions

    def _get_short_term_actions(self, assessment: AssessmentScore) -> List[str]:
        """Generate short-term action recommendations."""
        actions = []

        # Priority 2 domains
        if assessment.priority_2_domains:
            for domain in assessment.priority_2_domains:
                if "Access" in domain:
                    actions.append("Implement role-based access control with quarterly reviews")
                elif "Session" in domain:
                    actions.append("Deploy session isolation with keystroke logging")
                elif "Audit" in domain:
                    actions.append("Configure SIEM integration for real-time log forwarding")

        # Additional recommendations based on overall maturity
        if assessment.overall_maturity == "L1":
            actions.append("Develop PAM policy documentation and procedures")
            actions.append("Conduct privileged account inventory across all systems")
        elif assessment.overall_maturity == "L2":
            actions.append("Automate account provisioning/deprovisioning workflows")
            actions.append("Implement just-in-time access for administrative tasks")

        if not actions:
            actions.append("Focus on continuous improvement and automation optimization")

        return actions

    def _generate_roadmap(self, assessment: AssessmentScore) -> str:
        """Generate remediation roadmap section."""
        lines = []

        lines.append("### Phase 1: Foundation (Weeks 1-4)")
        lines.append("")
        if assessment.overall_maturity == "L1":
            lines.append("- Complete privileged account inventory")
            lines.append("- Deploy PAM solution in pilot environment")
            lines.append("- Enable basic audit logging")
        else:
            lines.append("- Address critical gaps in P1 domains")
            lines.append("- Implement missing MFA requirements")
            lines.append("- Configure automated password rotation")
        lines.append("")

        lines.append("### Phase 2: Expansion (Weeks 5-8)")
        lines.append("")
        lines.append("- Onboard remaining privileged accounts")
        lines.append("- Implement session management controls")
        lines.append("- Configure SIEM integration")
        lines.append("")

        lines.append("### Phase 3: Optimization (Weeks 9-12)")
        lines.append("")
        lines.append("- Implement just-in-time access")
        lines.append("- Deploy threat analytics")
        lines.append("- Conduct tabletop exercises")
        lines.append("")

        return "\n".join(lines)

    def save_report(
        self,
        content: str,
        output_path: str,
        format_type: str = "markdown"
    ) -> str:
        """
        Save report to file.

        Args:
            content: Report content
            output_path: Output file path
            format_type: Format type (markdown, json, html)

        Returns:
            Path to saved file
        """
        path = Path(output_path)

        # Ensure directory exists
        path.parent.mkdir(parents=True, exist_ok=True)

        # Add appropriate extension if not present
        if format_type == "markdown" and not path.suffix:
            path = path.with_suffix(".md")
        elif format_type == "json" and not path.suffix:
            path = path.with_suffix(".json")
        elif format_type == "html" and not path.suffix:
            path = path.with_suffix(".html")

        with open(path, 'w') as f:
            f.write(content)

        return str(path)
