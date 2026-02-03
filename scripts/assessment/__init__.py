"""
PAM Consultant Agent - Assessment Module

Provides PAM security assessment capabilities:
- Interactive questionnaire (10 domains, 50 controls)
- Maturity scoring (L1/L2/L3)
- Compliance gap analysis
- Report generation
"""

from .questionnaire import Questionnaire, Question, Answer, DomainQuestions
from .scoring import MaturityScorer, DomainScore, AssessmentScore
from .compliance import (
    ComplianceMapper,
    ComplianceGap,
    ComplianceReport,
    ComplianceProfile,
    ComplianceRequirement
)
from .reporter import AssessmentReporter

__all__ = [
    # Questionnaire
    'Questionnaire',
    'Question',
    'Answer',
    'DomainQuestions',
    # Scoring
    'MaturityScorer',
    'DomainScore',
    'AssessmentScore',
    # Compliance
    'ComplianceMapper',
    'ComplianceGap',
    'ComplianceReport',
    'ComplianceProfile',
    'ComplianceRequirement',
    # Reporting
    'AssessmentReporter'
]
