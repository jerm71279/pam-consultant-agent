#!/usr/bin/env python3
"""
PAM Security Assessment Tool

Interactive CLI for conducting PAM security assessments.

Usage:
    python pam_assessor.py --interactive                    # Run interactive assessment
    python pam_assessor.py --input answers.json             # Load from file
    python pam_assessor.py --report report.md               # Generate report
    python pam_assessor.py --compliance pci_dss,nist_800_53 # Include compliance
    python pam_assessor.py --environment staging            # Set environment context
"""

import argparse
import json
import sys
import os
from pathlib import Path
from typing import Dict, List, Optional

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent))

from assessment import (
    Questionnaire,
    MaturityScorer,
    ComplianceMapper,
    AssessmentReporter
)


def load_config(environment: str = "production") -> Dict:
    """Load configuration for the specified environment."""
    config_path = Path(__file__).parent.parent / "config" / "settings.yaml"

    if config_path.exists():
        try:
            import yaml
            with open(config_path, 'r') as f:
                config = yaml.safe_load(f)
                return config.get("environments", {}).get(environment, {})
        except ImportError:
            print("Warning: PyYAML not installed. Using default configuration.")
        except Exception as e:
            print(f"Warning: Failed to load config: {e}")

    return {}


def run_interactive_assessment(questionnaire: Questionnaire, environment: str) -> None:
    """Run interactive questionnaire in the terminal."""
    print("\n" + "=" * 60)
    print("  PAM Security Assessment Questionnaire")
    print(f"  Environment: {environment.upper()}")
    print("=" * 60)
    print("\nThis assessment covers 10 security domains with 5 questions each.")
    print("For each question, select the option (A, B, C, or D) that best")
    print("describes your current state.\n")
    print("Enter 'skip' to skip a question, 'back' to go back,")
    print("or 'quit' to exit the assessment.\n")

    for domain in questionnaire.domains:
        print("\n" + "-" * 60)
        print(f"DOMAIN {domain.domain_id}: {domain.domain_name}")
        print("-" * 60)

        for question in domain.questions:
            while True:
                print(f"\n{question.id}. {question.text}")
                print()

                for option in question.options:
                    print(f"  {option.letter}) {option.text}")

                print()
                answer = input("Your answer (A/B/C/D/skip/back/quit): ").strip().upper()

                if answer == "QUIT":
                    confirm = input("Are you sure you want to quit? Progress will be saved. (y/n): ")
                    if confirm.lower() == 'y':
                        return
                    continue
                elif answer == "SKIP":
                    print("Question skipped.")
                    break
                elif answer == "BACK":
                    print("Going back is not yet implemented in this version.")
                    continue
                elif answer in ["A", "B", "C", "D"]:
                    score = {"A": 0, "B": 1, "C": 2, "D": 3}.get(answer, 0)
                    questionnaire.record_answer(question.id, answer)
                    print(f"Recorded: {answer}")
                    break
                else:
                    print("Invalid input. Please enter A, B, C, D, skip, back, or quit.")

    print("\n" + "=" * 60)
    print("  Assessment Complete!")
    print("=" * 60)


def load_answers_from_file(questionnaire: Questionnaire, filepath: str) -> None:
    """Load answers from a JSON file."""
    with open(filepath, 'r') as f:
        data = json.load(f)

    answers = data.get("answers", data)  # Support both wrapped and direct format

    if isinstance(answers, list):
        for ans in answers:
            questionnaire.record_answer(
                ans["question_id"],
                ans.get("selected", ans.get("selected_option", "A"))
            )
    elif isinstance(answers, dict):
        # Dict format: {"D1.1": "B", "D1.2": "C", ...}
        for q_id, option in answers.items():
            questionnaire.record_answer(q_id, option.upper())

    print(f"Loaded {len(questionnaire.answers)} answers from {filepath}")


def save_answers_to_file(questionnaire: Questionnaire, filepath: str) -> None:
    """Save answers to a JSON file."""
    answers = [
        {
            "question_id": q_id,
            "selected": ans.selected,
            "score": ans.score
        }
        for q_id, ans in questionnaire.answers.items()
    ]

    with open(filepath, 'w') as f:
        json.dump({"answers": answers}, f, indent=2)

    print(f"Saved {len(answers)} answers to {filepath}")


def display_results(assessment, quick_wins: List[Dict]) -> None:
    """Display assessment results in the terminal."""
    print("\n" + "=" * 60)
    print("  ASSESSMENT RESULTS")
    print("=" * 60)

    print(f"\n  Overall Maturity: {assessment.overall_maturity}")
    print(f"  Overall Score:    {assessment.overall_percentage}%")
    print(f"  Total Points:     {assessment.total_points}/{assessment.max_points}")

    print("\n  DOMAIN SCORES")
    print("  " + "-" * 56)
    print(f"  {'Domain':<30} {'Score':>8} {'Level':>8} {'Status':>10}")
    print("  " + "-" * 56)

    for score in assessment.domain_scores:
        status = "Complete" if score.is_complete else f"{score.questions_answered}/{score.questions_total}"
        print(f"  {score.domain_name:<30} {score.percentage:>7.1f}% {score.maturity_level:>8} {status:>10}")

    print("  " + "-" * 56)

    # Priority domains
    if assessment.priority_1_domains:
        print("\n  IMMEDIATE ATTENTION REQUIRED (P1):")
        for d in assessment.priority_1_domains:
            print(f"    - {d}")

    if assessment.priority_2_domains:
        print("\n  HIGH PRIORITY (P2):")
        for d in assessment.priority_2_domains:
            print(f"    - {d}")

    # Quick wins
    if quick_wins:
        print("\n  QUICK WINS:")
        for win in quick_wins[:5]:
            print(f"    [{win.get('impact', 'N/A')}] {win.get('action', 'N/A')}")
            print(f"           Control: {win.get('control_id', 'N/A')} | Effort: {win.get('effort', 'N/A')}")


def main():
    parser = argparse.ArgumentParser(
        description="PAM Security Assessment Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --interactive                      Run interactive assessment
  %(prog)s --input answers.json               Load answers from file
  %(prog)s --report assessment_report.md      Generate markdown report
  %(prog)s --compliance pci_dss,nist_800_53   Include compliance analysis
  %(prog)s --environment staging              Set environment context
  %(prog)s --json results.json                Export results as JSON
        """
    )

    # Input options
    input_group = parser.add_argument_group("Input Options")
    input_group.add_argument(
        "--interactive", "-i",
        action="store_true",
        help="Run interactive questionnaire"
    )
    input_group.add_argument(
        "--input",
        type=str,
        metavar="FILE",
        help="Load answers from JSON file"
    )

    # Output options
    output_group = parser.add_argument_group("Output Options")
    output_group.add_argument(
        "--output", "-o",
        type=str,
        metavar="FILE",
        help="Save answers to JSON file"
    )
    output_group.add_argument(
        "--report",
        type=str,
        metavar="FILE",
        help="Generate markdown report"
    )
    output_group.add_argument(
        "--json",
        type=str,
        metavar="FILE",
        help="Export results as JSON"
    )
    output_group.add_argument(
        "--executive-summary",
        type=str,
        metavar="FILE",
        help="Generate executive summary report"
    )

    # Assessment options
    assess_group = parser.add_argument_group("Assessment Options")
    assess_group.add_argument(
        "--compliance",
        type=str,
        metavar="FRAMEWORKS",
        help="Compliance frameworks to analyze (comma-separated: pci_dss,nist_800_53,hipaa,sox)"
    )
    assess_group.add_argument(
        "--customer",
        type=str,
        default="Customer",
        help="Customer/organization name for reports"
    )
    assess_group.add_argument(
        "--assessor",
        type=str,
        default="PAM Consultant",
        help="Assessor name for reports"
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
    env_group.add_argument(
        "--quiet", "-q",
        action="store_true",
        help="Suppress terminal output"
    )

    args = parser.parse_args()

    # Validate inputs
    if not args.interactive and not args.input:
        parser.error("Either --interactive or --input is required")

    # Load configuration
    config = load_config(args.environment)

    # Initialize questionnaire
    questionnaire = Questionnaire()

    # Load or collect answers
    if args.input:
        if not os.path.exists(args.input):
            print(f"Error: Input file not found: {args.input}")
            sys.exit(1)
        load_answers_from_file(questionnaire, args.input)
    elif args.interactive:
        run_interactive_assessment(questionnaire, args.environment)

    # Save answers if requested
    if args.output:
        save_answers_to_file(questionnaire, args.output)

    # Calculate scores
    scorer = MaturityScorer(questionnaire)
    assessment = scorer.score_all()
    quick_wins = scorer.get_quick_wins(assessment)

    # Compliance analysis
    compliance_reports = None
    if args.compliance:
        frameworks = [f.strip() for f in args.compliance.split(",")]
        mapper = ComplianceMapper()

        # Check for unknown frameworks
        available = mapper.get_available_frameworks()
        unknown = [f for f in frameworks if f not in available]
        if unknown:
            print(f"Warning: Unknown compliance frameworks: {', '.join(unknown)}")
            print(f"Available frameworks: {', '.join(available)}")
            frameworks = [f for f in frameworks if f in available]

        if frameworks:
            compliance_reports = mapper.assess_all_frameworks(assessment, frameworks)

    # Display results (unless quiet)
    if not args.quiet:
        display_results(assessment, quick_wins)

        if compliance_reports:
            print("\n  COMPLIANCE STATUS")
            print("  " + "-" * 56)
            for fw, report in compliance_reports.items():
                print(f"  {report.framework}: {report.coverage_percentage}% coverage, {report.risk_score} risk")
                if report.critical_gaps > 0:
                    print(f"    Critical gaps: {report.critical_gaps}")

    # Generate reports
    reporter = AssessmentReporter(
        customer_name=args.customer,
        assessor_name=args.assessor
    )

    if args.report:
        content = reporter.generate_technical_report(
            assessment,
            compliance_reports=compliance_reports,
            quick_wins=quick_wins
        )
        saved_path = reporter.save_report(content, args.report, "markdown")
        print(f"\nTechnical report saved to: {saved_path}")

    if args.executive_summary:
        content = reporter.generate_executive_summary(
            assessment,
            compliance_reports=compliance_reports
        )
        saved_path = reporter.save_report(content, args.executive_summary, "markdown")
        print(f"\nExecutive summary saved to: {saved_path}")

    if args.json:
        content = reporter.generate_json_report(
            assessment,
            compliance_reports=compliance_reports,
            quick_wins=quick_wins
        )
        saved_path = reporter.save_report(content, args.json, "json")
        print(f"\nJSON results saved to: {saved_path}")

    print("\nAssessment complete.")

    # Return exit code based on maturity
    if assessment.overall_maturity == "L1":
        sys.exit(2)  # Critical
    elif assessment.overall_maturity == "L2":
        sys.exit(1)  # Warning
    else:
        sys.exit(0)  # Good


if __name__ == "__main__":
    main()
