#!/usr/bin/env python3
"""
PAM Consultant Agent - Web Interface

Streamlit-based web application for remote consultants.

Features:
- Interactive PAM security assessment
- NHI discovery from uploaded audit logs
- Migration validation
- Report generation and download

Usage:
    streamlit run web_app.py
    streamlit run web_app.py --server.port 8501
"""

import streamlit as st
import pandas as pd
import json
import io
import sys
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional

# Add parent directory for imports
sys.path.insert(0, str(Path(__file__).parent))

# Import PAM modules
try:
    from assessment import (
        Questionnaire,
        MaturityScorer,
        ComplianceMapper,
        AssessmentReporter
    )
    from nhi_discovery import NHIDiscovery, format_json as nhi_json, format_markdown as nhi_md, format_csv as nhi_csv
    from migration_validator import MigrationValidator, format_json as val_json, format_markdown as val_md
    MODULES_AVAILABLE = True
except ImportError as e:
    MODULES_AVAILABLE = False
    IMPORT_ERROR = str(e)


# Page configuration
st.set_page_config(
    page_title="PAM Consultant Agent",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded"
)


def init_session_state():
    """Initialize session state variables."""
    if 'questionnaire' not in st.session_state:
        st.session_state.questionnaire = Questionnaire() if MODULES_AVAILABLE else None
    if 'current_domain' not in st.session_state:
        st.session_state.current_domain = 0
    if 'assessment_complete' not in st.session_state:
        st.session_state.assessment_complete = False
    if 'nhi_results' not in st.session_state:
        st.session_state.nhi_results = None
    if 'validation_results' not in st.session_state:
        st.session_state.validation_results = None


def sidebar():
    """Render sidebar navigation."""
    st.sidebar.title("🔐 PAM Consultant")
    st.sidebar.markdown("---")

    # Navigation
    page = st.sidebar.radio(
        "Navigation",
        ["Home", "Security Assessment", "NHI Discovery", "Migration Validation", "Reports"]
    )

    st.sidebar.markdown("---")

    # Environment selector
    env = st.sidebar.selectbox(
        "Environment",
        ["production", "staging", "development"],
        help="Select the environment context"
    )
    st.session_state.environment = env

    # Customer info
    st.sidebar.markdown("### Customer Info")
    customer = st.sidebar.text_input("Customer Name", value="Customer")
    assessor = st.sidebar.text_input("Assessor Name", value="PAM Consultant")
    st.session_state.customer = customer
    st.session_state.assessor = assessor

    st.sidebar.markdown("---")
    st.sidebar.markdown("*PAM Consultant Agent v1.0*")
    st.sidebar.markdown("*iOPEX Technologies*")

    return page


def home_page():
    """Render home page."""
    st.title("🔐 PAM Consultant Agent")
    st.markdown("### AI-Powered PAM Security Consulting")

    st.markdown("""
    Welcome to the PAM Consultant Agent. This tool provides comprehensive
    PAM (Privileged Access Management) security consulting capabilities.

    **Available Features:**

    1. **Security Assessment** - Interactive questionnaire covering 10 security domains
       with maturity scoring (L1/L2/L3) and compliance gap analysis

    2. **NHI Discovery** - Upload CyberArk audit logs to discover Non-Human Identities,
       classify by risk, and plan migration waves

    3. **Migration Validation** - Validate CyberArk to Secret Server migrations with
       comprehensive checks for counts, permissions, metadata, and more

    4. **Reports** - Generate executive and technical reports in multiple formats
    """)

    # Quick stats
    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.metric("Domains", "10")
        st.caption("Security domains assessed")

    with col2:
        st.metric("Controls", "50")
        st.caption("Total PAM controls")

    with col3:
        st.metric("Frameworks", "4+")
        st.caption("Compliance frameworks")

    with col4:
        st.metric("Checks", "10")
        st.caption("Validation checks")

    if not MODULES_AVAILABLE:
        st.error(f"⚠️ Some modules failed to load: {IMPORT_ERROR}")


def assessment_page():
    """Render security assessment page."""
    st.title("📋 PAM Security Assessment")

    if not MODULES_AVAILABLE:
        st.error("Assessment module not available")
        return

    tabs = st.tabs(["Questionnaire", "Results", "Compliance"])

    with tabs[0]:
        render_questionnaire()

    with tabs[1]:
        render_assessment_results()

    with tabs[2]:
        render_compliance_analysis()


def render_questionnaire():
    """Render interactive questionnaire."""
    st.subheader("Security Assessment Questionnaire")

    questionnaire = st.session_state.questionnaire
    if not questionnaire:
        st.error("Questionnaire not initialized")
        return

    # Domain selector
    domain_names = [d.domain_name for d in questionnaire.domains]
    selected_domain_idx = st.selectbox(
        "Select Domain",
        range(len(domain_names)),
        format_func=lambda x: f"D{x+1}: {domain_names[x]}",
        index=st.session_state.current_domain
    )

    domain = questionnaire.domains[selected_domain_idx]
    st.session_state.current_domain = selected_domain_idx

    st.markdown(f"**Objective:** {domain.objective}")
    st.markdown("---")

    # Render questions
    for question in domain.questions:
        st.markdown(f"**{question.id}. {question.text}**")

        # Get current answer if exists
        current_answer = questionnaire.answers.get(question.id)
        current_value = current_answer.selected if current_answer else None

        # Radio buttons for options
        options = list(question.options.items())
        option_labels = [f"{k}) {v}" for k, v in options]

        selected = st.radio(
            f"Select answer for {question.id}",
            options=['A', 'B', 'C', 'D'],
            format_func=lambda x: f"{x}) {question.options.get(x, '')}",
            index=['A', 'B', 'C', 'D'].index(current_value) if current_value else 0,
            key=f"q_{question.id}",
            horizontal=True
        )

        # Record answer
        questionnaire.record_answer(question.id, selected)

        st.markdown("---")

    # Navigation buttons
    col1, col2, col3 = st.columns([1, 1, 1])

    with col1:
        if selected_domain_idx > 0:
            if st.button("⬅️ Previous Domain"):
                st.session_state.current_domain = selected_domain_idx - 1
                st.rerun()

    with col2:
        # Progress indicator
        answered = len(questionnaire.answers)
        total = sum(len(d.questions) for d in questionnaire.domains)
        st.progress(answered / total, text=f"Progress: {answered}/{total}")

    with col3:
        if selected_domain_idx < len(questionnaire.domains) - 1:
            if st.button("Next Domain ➡️"):
                st.session_state.current_domain = selected_domain_idx + 1
                st.rerun()
        else:
            if st.button("✅ Complete Assessment"):
                st.session_state.assessment_complete = True
                st.rerun()


def render_assessment_results():
    """Render assessment results."""
    st.subheader("Assessment Results")

    questionnaire = st.session_state.questionnaire
    if not questionnaire or not questionnaire.answers:
        st.info("Complete the questionnaire to see results")
        return

    # Calculate scores
    scorer = MaturityScorer(questionnaire)
    assessment = scorer.score_all()
    quick_wins = scorer.get_quick_wins(assessment)

    # Overall metrics
    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.metric("Overall Maturity", assessment.overall_maturity)

    with col2:
        st.metric("Overall Score", f"{assessment.overall_percentage}%")

    with col3:
        st.metric("Domains Complete", f"{assessment.domains_complete}/{assessment.domains_total}")

    with col4:
        st.metric("Total Points", f"{assessment.total_points}/{assessment.max_points}")

    st.markdown("---")

    # Domain scores table
    st.subheader("Domain Scores")

    domain_data = []
    for score in assessment.domain_scores:
        domain_data.append({
            "Domain": score.domain_name,
            "Score": f"{score.percentage}%",
            "Maturity": score.maturity_level,
            "Points": f"{score.total_points}/{score.max_points}",
            "Status": "Complete" if score.is_complete else "Partial"
        })

    df = pd.DataFrame(domain_data)
    st.dataframe(df, use_container_width=True)

    # Priority domains
    col1, col2 = st.columns(2)

    with col1:
        if assessment.priority_1_domains:
            st.error("🚨 **Immediate Attention (P1)**")
            for d in assessment.priority_1_domains:
                st.write(f"• {d}")

        if assessment.priority_2_domains:
            st.warning("⚠️ **High Priority (P2)**")
            for d in assessment.priority_2_domains:
                st.write(f"• {d}")

    with col2:
        if quick_wins:
            st.success("💡 **Quick Wins**")
            for win in quick_wins[:5]:
                st.write(f"• [{win.get('impact')}] {win.get('action')}")

    # Store for reports
    st.session_state.assessment_results = assessment
    st.session_state.quick_wins = quick_wins


def render_compliance_analysis():
    """Render compliance gap analysis."""
    st.subheader("Compliance Gap Analysis")

    if 'assessment_results' not in st.session_state:
        st.info("Complete assessment first to see compliance analysis")
        return

    assessment = st.session_state.assessment_results

    # Framework selector
    frameworks = st.multiselect(
        "Select Compliance Frameworks",
        ["pci_dss", "nist_800_53", "hipaa", "sox"],
        default=["pci_dss", "nist_800_53"]
    )

    if not frameworks:
        return

    mapper = ComplianceMapper()
    reports = mapper.assess_all_frameworks(assessment, frameworks)

    # Display results
    for fw, report in reports.items():
        with st.expander(f"📊 {report.framework} (v{report.framework_version})", expanded=True):
            col1, col2, col3, col4 = st.columns(4)

            with col1:
                st.metric("Coverage", f"{report.coverage_percentage}%")
            with col2:
                st.metric("Risk Level", report.risk_score)
            with col3:
                st.metric("Requirements Met", f"{report.requirements_met}/{report.total_requirements}")
            with col4:
                st.metric("Critical Gaps", report.critical_gaps)

            if report.gaps:
                st.markdown("**Top Gaps:**")
                gap_data = []
                for gap in report.gaps[:10]:
                    gap_data.append({
                        "Requirement": f"{gap.requirement_id}: {gap.requirement_title[:40]}...",
                        "Priority": gap.priority,
                        "Current": gap.current_maturity,
                        "Required": gap.required_maturity,
                        "Affected": ", ".join(gap.affected_controls[:3])
                    })
                st.dataframe(pd.DataFrame(gap_data), use_container_width=True)

    st.session_state.compliance_reports = reports


def nhi_discovery_page():
    """Render NHI discovery page."""
    st.title("🔍 NHI Discovery")

    if not MODULES_AVAILABLE:
        st.error("NHI Discovery module not available")
        return

    st.markdown("""
    Upload CyberArk audit logs to discover Non-Human Identities (NHIs).
    The tool will classify accounts, assess risk, and recommend migration waves.
    """)

    # File uploads
    col1, col2 = st.columns(2)

    with col1:
        audit_file = st.file_uploader(
            "Upload CyberArk Audit Log (CSV)",
            type=['csv'],
            help="Required: CSV with account access history"
        )

    with col2:
        ad_file = st.file_uploader(
            "Upload AD Export (CSV) - Optional",
            type=['csv'],
            help="Optional: For owner correlation"
        )

    # Options
    col1, col2 = st.columns(2)

    with col1:
        risk_threshold = st.selectbox(
            "Minimum Risk Level",
            ["low", "medium", "high", "critical"],
            index=0
        )

    with col2:
        output_format = st.selectbox(
            "Output Format",
            ["markdown", "json", "csv"]
        )

    if st.button("🔍 Run Discovery", type="primary"):
        if not audit_file:
            st.error("Please upload an audit log file")
            return

        with st.spinner("Analyzing audit logs..."):
            # Save uploaded file temporarily
            import tempfile
            with tempfile.NamedTemporaryFile(delete=False, suffix='.csv', mode='w') as f:
                content = audit_file.getvalue().decode('utf-8')
                f.write(content)
                audit_path = f.name

            ad_path = None
            if ad_file:
                with tempfile.NamedTemporaryFile(delete=False, suffix='.csv', mode='w') as f:
                    content = ad_file.getvalue().decode('utf-8')
                    f.write(content)
                    ad_path = f.name

            # Run discovery
            discovery = NHIDiscovery(environment=st.session_state.get('environment', 'production'))

            records = discovery.parse_audit_logs(audit_path)
            st.info(f"Processed {records} audit records")

            if ad_path:
                users = discovery.load_ad_export(ad_path)
                st.info(f"Loaded {users} AD users")

            result = discovery.discover_nhis()

            # Apply threshold filter
            risk_order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
            threshold = risk_order.get(risk_threshold, 1)
            result.nhis = [n for n in result.nhis if risk_order.get(n.risk_level, 0) >= threshold]
            result.total_nhis_found = len(result.nhis)

            st.session_state.nhi_results = result

            # Cleanup
            import os
            os.unlink(audit_path)
            if ad_path:
                os.unlink(ad_path)

    # Display results
    if st.session_state.nhi_results:
        result = st.session_state.nhi_results

        st.markdown("---")
        st.subheader("Discovery Results")

        # Metrics
        col1, col2, col3, col4 = st.columns(4)

        with col1:
            st.metric("Total NHIs", result.total_nhis_found)
        with col2:
            st.metric("Critical", result.critical_nhis)
        with col3:
            st.metric("High Risk", result.high_risk_nhis)
        with col4:
            st.metric("Review Required", len(result.requires_human_review))

        # Category breakdown
        col1, col2 = st.columns(2)

        with col1:
            st.markdown("**By Category**")
            if result.by_category:
                df = pd.DataFrame([
                    {"Category": k, "Count": v}
                    for k, v in result.by_category.items()
                ])
                st.bar_chart(df.set_index("Category"))

        with col2:
            st.markdown("**By Migration Wave**")
            if result.by_migration_wave:
                df = pd.DataFrame([
                    {"Wave": f"Wave {k}", "Count": v}
                    for k, v in sorted(result.by_migration_wave.items())
                ])
                st.bar_chart(df.set_index("Wave"))

        # NHI table
        st.markdown("**Discovered NHIs**")
        nhi_data = []
        for nhi in result.nhis[:50]:
            nhi_data.append({
                "Account": nhi.account_name,
                "Safe": nhi.safe_name,
                "Category": nhi.category,
                "Risk": nhi.risk_level.upper(),
                "Wave": nhi.migration_wave,
                "Access": nhi.access_frequency,
                "Owner": nhi.owner_name or "Unknown"
            })

        if nhi_data:
            st.dataframe(pd.DataFrame(nhi_data), use_container_width=True)

        # Download button
        if output_format == "json":
            output = nhi_json(result)
            mime = "application/json"
            ext = "json"
        elif output_format == "csv":
            output = nhi_csv(result)
            mime = "text/csv"
            ext = "csv"
        else:
            output = nhi_md(result)
            mime = "text/markdown"
            ext = "md"

        st.download_button(
            "📥 Download Results",
            output,
            file_name=f"nhi_discovery_{datetime.now().strftime('%Y%m%d')}.{ext}",
            mime=mime
        )


def validation_page():
    """Render migration validation page."""
    st.title("✅ Migration Validation")

    if not MODULES_AVAILABLE:
        st.error("Validation module not available")
        return

    st.markdown("""
    Upload CyberArk and Secret Server exports to validate migration completeness.
    """)

    # File uploads
    col1, col2 = st.columns(2)

    with col1:
        source_file = st.file_uploader(
            "CyberArk Account Export (CSV)",
            type=['csv'],
            key="source"
        )

    with col2:
        target_file = st.file_uploader(
            "Secret Server Export (CSV)",
            type=['csv'],
            key="target"
        )

    mapping_file = st.file_uploader(
        "ID Mapping File (CSV) - Optional",
        type=['csv'],
        key="mapping"
    )

    if st.button("✅ Run Validation", type="primary"):
        if not source_file and not target_file:
            st.error("Please upload at least one export file")
            return

        with st.spinner("Running validations..."):
            import tempfile

            validator = MigrationValidator(environment=st.session_state.get('environment', 'production'))

            # Process source file
            if source_file:
                with tempfile.NamedTemporaryFile(delete=False, suffix='.csv', mode='w') as f:
                    content = source_file.getvalue().decode('utf-8')
                    f.write(content)
                    count = validator.load_source_export(f.name)
                    st.info(f"Loaded {count} source accounts")
                    import os
                    os.unlink(f.name)

            # Process target file
            if target_file:
                with tempfile.NamedTemporaryFile(delete=False, suffix='.csv', mode='w') as f:
                    content = target_file.getvalue().decode('utf-8')
                    f.write(content)
                    count = validator.load_target_export(f.name)
                    st.info(f"Loaded {count} target secrets")
                    import os
                    os.unlink(f.name)

            # Process mapping file
            if mapping_file:
                with tempfile.NamedTemporaryFile(delete=False, suffix='.csv', mode='w') as f:
                    content = mapping_file.getvalue().decode('utf-8')
                    f.write(content)
                    count = validator.load_id_mapping(f.name)
                    st.info(f"Loaded {count} ID mappings")
                    import os
                    os.unlink(f.name)

            # Run validation
            report = validator.run_all_validations()
            st.session_state.validation_results = report

    # Display results
    if st.session_state.validation_results:
        report = st.session_state.validation_results

        st.markdown("---")
        st.subheader("Validation Results")

        # Overall status
        status_color = {
            "PASSED": "green",
            "FAILED": "red",
            "WARNING": "orange",
            "SKIPPED": "gray"
        }

        status = report.overall_status.value
        st.markdown(f"### Overall Status: :{status_color.get(status, 'blue')}[{status}]")

        if report.requires_human_review:
            st.error("⚠️ HUMAN REVIEW REQUIRED")

        # Metrics
        col1, col2, col3, col4 = st.columns(4)

        with col1:
            st.metric("Passed", report.checks_passed)
        with col2:
            st.metric("Failed", report.checks_failed)
        with col3:
            st.metric("Warnings", report.checks_warning)
        with col4:
            st.metric("Skipped", report.checks_skipped)

        # Check results
        st.markdown("**Validation Checks**")

        for check in report.checks:
            status = check.status.value
            icon = {"PASSED": "✅", "FAILED": "❌", "WARNING": "⚠️", "SKIPPED": "⏭️"}.get(status, "❓")

            with st.expander(f"{icon} {check.name.replace('_', ' ').title()} - {status}"):
                st.markdown(f"*{check.description}*")
                st.markdown(f"**Result:** {check.details}")

                if check.metrics:
                    st.json(check.metrics)

                if check.issues:
                    st.markdown("**Issues:**")
                    for issue in check.issues:
                        st.write(f"• {issue}")

                if check.recommendations:
                    st.markdown("**Recommendations:**")
                    for rec in check.recommendations:
                        st.write(f"• {rec}")

        # Download button
        output = val_md(report)
        st.download_button(
            "📥 Download Report",
            output,
            file_name=f"migration_validation_{datetime.now().strftime('%Y%m%d')}.md",
            mime="text/markdown"
        )


def reports_page():
    """Render reports page."""
    st.title("📄 Report Generation")

    st.markdown("""
    Generate executive and technical reports from completed assessments.
    """)

    # Check for available data
    has_assessment = 'assessment_results' in st.session_state
    has_compliance = 'compliance_reports' in st.session_state
    has_nhi = st.session_state.nhi_results is not None
    has_validation = st.session_state.validation_results is not None

    col1, col2 = st.columns(2)

    with col1:
        st.markdown("### Available Data")
        st.write(f"{'✅' if has_assessment else '❌'} Assessment Results")
        st.write(f"{'✅' if has_compliance else '❌'} Compliance Analysis")
        st.write(f"{'✅' if has_nhi else '❌'} NHI Discovery")
        st.write(f"{'✅' if has_validation else '❌'} Migration Validation")

    with col2:
        st.markdown("### Report Options")
        report_type = st.selectbox(
            "Report Type",
            ["Executive Summary", "Technical Report", "Full Report"]
        )
        output_format = st.selectbox(
            "Format",
            ["markdown", "json"]
        )

    if st.button("📄 Generate Report", type="primary"):
        if not has_assessment:
            st.warning("No assessment data available. Complete an assessment first.")
            return

        reporter = AssessmentReporter(
            customer_name=st.session_state.get('customer', 'Customer'),
            assessor_name=st.session_state.get('assessor', 'PAM Consultant')
        )

        assessment = st.session_state.assessment_results
        compliance_reports = st.session_state.get('compliance_reports')
        quick_wins = st.session_state.get('quick_wins', [])

        if report_type == "Executive Summary":
            content = reporter.generate_executive_summary(assessment, compliance_reports)
        elif report_type == "Technical Report":
            content = reporter.generate_technical_report(assessment, compliance_reports, quick_wins)
        else:
            # Full report combines both
            exec_summary = reporter.generate_executive_summary(assessment, compliance_reports)
            tech_report = reporter.generate_technical_report(assessment, compliance_reports, quick_wins)
            content = exec_summary + "\n\n---\n\n" + tech_report

        if output_format == "json":
            content = reporter.generate_json_report(assessment, compliance_reports, quick_wins)
            mime = "application/json"
            ext = "json"
        else:
            mime = "text/markdown"
            ext = "md"

        st.text_area("Report Preview", content, height=400)

        st.download_button(
            "📥 Download Report",
            content,
            file_name=f"pam_assessment_report_{datetime.now().strftime('%Y%m%d')}.{ext}",
            mime=mime
        )


def main():
    """Main application entry point."""
    init_session_state()

    page = sidebar()

    if page == "Home":
        home_page()
    elif page == "Security Assessment":
        assessment_page()
    elif page == "NHI Discovery":
        nhi_discovery_page()
    elif page == "Migration Validation":
        validation_page()
    elif page == "Reports":
        reports_page()


if __name__ == "__main__":
    main()
