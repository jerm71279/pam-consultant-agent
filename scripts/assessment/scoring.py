#!/usr/bin/env python3
"""
PAM Security Assessment Scoring

Calculates maturity scores from questionnaire responses.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional
from .questionnaire import Questionnaire, Answer


@dataclass
class DomainScore:
    """Score for a single domain."""
    domain_id: int
    domain_name: str
    total_points: int
    max_points: int
    percentage: float
    maturity_level: str  # L1, L2, L3
    questions_answered: int
    questions_total: int
    control_scores: Dict[str, int] = field(default_factory=dict)

    @property
    def is_complete(self) -> bool:
        return self.questions_answered == self.questions_total


@dataclass
class AssessmentScore:
    """Overall assessment score."""
    domain_scores: List[DomainScore]
    total_points: int
    max_points: int
    overall_percentage: float
    overall_maturity: str  # L1, L2, L3
    domains_complete: int
    domains_total: int = 10

    # Risk prioritization
    priority_1_domains: List[str] = field(default_factory=list)  # Domains needing immediate attention
    priority_2_domains: List[str] = field(default_factory=list)
    priority_3_domains: List[str] = field(default_factory=list)

    @property
    def is_complete(self) -> bool:
        return self.domains_complete == self.domains_total


class MaturityScorer:
    """
    Calculates PAM security maturity scores.

    Scoring methodology:
    - Each question has 4 options: A=0, B=1, C=2, D=3
    - Each domain has 5 questions, max 15 points
    - Domain score = (total points / max points) * 100%

    Maturity levels:
    - L1 (Initial): 0-33%
    - L2 (Developing): 34-66%
    - L3 (Optimized): 67-100%

    Risk prioritization (domains needing attention):
    - P1: D2 (Vaulting), D3 (Rotation), D6 (MFA) - Direct breach enablers
    - P2: D4 (Access), D5 (Sessions), D7 (Audit) - Lateral movement, forensics
    - P3: D1 (Discovery), D8 (Detection), D9 (Endpoint), D10 (Cloud)
    """

    MATURITY_THRESHOLDS = {
        "L1": (0, 33),
        "L2": (34, 66),
        "L3": (67, 100)
    }

    # Risk prioritization - domains that need attention first
    PRIORITY_1_DOMAINS = [2, 3, 6]  # Vaulting, Rotation, MFA
    PRIORITY_2_DOMAINS = [4, 5, 7]  # Access, Sessions, Audit
    PRIORITY_3_DOMAINS = [1, 8, 9, 10]  # Discovery, Detection, Endpoint, Cloud

    def __init__(self, questionnaire: Questionnaire):
        self.questionnaire = questionnaire

    def _get_maturity_level(self, percentage: float) -> str:
        """Determine maturity level from percentage."""
        if percentage <= 33:
            return "L1"
        elif percentage <= 66:
            return "L2"
        else:
            return "L3"

    def score_domain(self, domain_id: int) -> DomainScore:
        """Calculate score for a single domain."""
        domain = self.questionnaire.get_domain(domain_id)
        if not domain:
            raise ValueError(f"Domain {domain_id} not found")

        answers = self.questionnaire.get_domain_answers(domain_id)
        answer_map = {a.question_id: a for a in answers}

        total_points = 0
        max_points = len(domain.questions) * 3  # Max 3 points per question
        control_scores = {}

        for question in domain.questions:
            if question.id in answer_map:
                score = answer_map[question.id].score
                total_points += score
                control_scores[question.id] = score
            else:
                control_scores[question.id] = -1  # Not answered

        percentage = (total_points / max_points * 100) if max_points > 0 else 0
        maturity_level = self._get_maturity_level(percentage)

        return DomainScore(
            domain_id=domain_id,
            domain_name=domain.domain_name,
            total_points=total_points,
            max_points=max_points,
            percentage=round(percentage, 1),
            maturity_level=maturity_level,
            questions_answered=len(answers),
            questions_total=len(domain.questions),
            control_scores=control_scores
        )

    def score_all(self) -> AssessmentScore:
        """Calculate scores for all domains and overall."""
        domain_scores = []
        total_points = 0
        max_points = 0
        domains_complete = 0

        for domain in self.questionnaire.domains:
            score = self.score_domain(domain.domain_id)
            domain_scores.append(score)
            total_points += score.total_points
            max_points += score.max_points
            if score.is_complete:
                domains_complete += 1

        overall_percentage = (total_points / max_points * 100) if max_points > 0 else 0
        overall_maturity = self._get_maturity_level(overall_percentage)

        # Identify domains needing attention (score < 50%)
        priority_1 = []
        priority_2 = []
        priority_3 = []

        for score in domain_scores:
            if score.percentage < 50:
                if score.domain_id in self.PRIORITY_1_DOMAINS:
                    priority_1.append(score.domain_name)
                elif score.domain_id in self.PRIORITY_2_DOMAINS:
                    priority_2.append(score.domain_name)
                else:
                    priority_3.append(score.domain_name)

        return AssessmentScore(
            domain_scores=domain_scores,
            total_points=total_points,
            max_points=max_points,
            overall_percentage=round(overall_percentage, 1),
            overall_maturity=overall_maturity,
            domains_complete=domains_complete,
            priority_1_domains=priority_1,
            priority_2_domains=priority_2,
            priority_3_domains=priority_3
        )

    def get_quick_wins(self, assessment: AssessmentScore) -> List[Dict]:
        """
        Identify quick wins - low-effort, high-impact improvements.

        Quick wins are controls that:
        - Score L1 (0 points)
        - Are in P1 or P2 domains
        - Can typically be improved in <2 weeks
        """
        quick_wins = []

        quick_win_controls = {
            # Domain 2 - Vaulting
            "D2.5": {"action": "Enable detailed vault access logging", "effort": "Low", "impact": "High"},
            # Domain 3 - Password
            "D3.4": {"action": "Enforce password complexity requirements", "effort": "Low", "impact": "High"},
            "D3.5": {"action": "Enable password verification/heartbeat", "effort": "Medium", "impact": "High"},
            # Domain 6 - MFA
            "D6.1": {"action": "Require MFA for all vault users", "effort": "Medium", "impact": "Critical"},
            # Domain 7 - Audit
            "D7.3": {"action": "Configure SIEM log forwarding", "effort": "Medium", "impact": "High"},
            # Domain 4 - Access
            "D4.5": {"action": "Implement quarterly access reviews", "effort": "Medium", "impact": "Medium"},
        }

        for domain_score in assessment.domain_scores:
            for control_id, score in domain_score.control_scores.items():
                if score == 0 and control_id in quick_win_controls:
                    win = quick_win_controls[control_id].copy()
                    win["control_id"] = control_id
                    win["domain"] = domain_score.domain_name
                    quick_wins.append(win)

        # Sort by impact
        impact_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
        quick_wins.sort(key=lambda x: impact_order.get(x["impact"], 99))

        return quick_wins

    def get_maturity_summary(self, assessment: AssessmentScore) -> Dict:
        """Get a summary suitable for executive reporting."""
        return {
            "overall_score": f"{assessment.overall_percentage}%",
            "maturity_level": assessment.overall_maturity,
            "maturity_description": {
                "L1": "Initial - Ad-hoc processes, significant gaps, high risk",
                "L2": "Developing - Defined processes, partial coverage, moderate risk",
                "L3": "Optimized - Automated, comprehensive, managed risk"
            }[assessment.overall_maturity],
            "domains_assessed": f"{assessment.domains_complete}/{assessment.domains_total}",
            "immediate_attention": assessment.priority_1_domains,
            "needs_improvement": assessment.priority_2_domains,
            "domain_breakdown": {
                score.domain_name: {
                    "score": f"{score.percentage}%",
                    "level": score.maturity_level
                }
                for score in assessment.domain_scores
            }
        }
