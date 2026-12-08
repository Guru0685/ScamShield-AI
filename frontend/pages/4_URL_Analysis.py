
import sys
from pathlib import Path

import streamlit as st
import requests

# ==========================================================
# 1. PROJECT IMPORT CONFIGURATION
# ==========================================================

PROJECT_ROOT = Path(__file__).resolve().parents[1].parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from detection.virustotal_checker import check_url_reputation


# ==========================================================
# 2. CONFIGURATION
# ==========================================================

API_URL = "http://127.0.0.1:8000/api/analyze"


# ==========================================================
# 3. PAGE CONFIGURATION
# ==========================================================

st.set_page_config(
    page_title="ScamShield - URL Analysis",
    page_icon="🔗",
    layout="wide"
)

st.title("🔗 ScamShield AI - URL Analysis")

st.write(
    "Analyze suspicious links using ScamShield's local "
    "detection engine and VirusTotal threat intelligence."
)

st.divider()


# ==========================================================
# 4. URL INPUT
# ==========================================================

url = st.text_input(
    "Enter the URL you want to analyse",
    placeholder="https://example.com/login"
)

check_virustotal = st.checkbox(
    "Also check VirusTotal reputation",
    value=False,
    help=(
        "Retrieves an existing VirusTotal report. "
        "It does not submit a new URL scan."
    )
)

st.warning(
    "Privacy notice: Only check URLs you are comfortable "
    "sharing with VirusTotal. Avoid confidential or private URLs."
)


# ==========================================================
# 5. ANALYSE BUTTON
# ==========================================================

if st.button("🔍 Analyse URL", type="primary"):

    if not url.strip():

        st.warning("Please enter a URL.")

    else:

        submitted_url = url.strip()

        # ==================================================
        # 6. SCAMSHIELD LOCAL ANALYSIS
        # ==================================================

        st.header("1. ScamShield Local Analysis")

        local_success = False
        local_analysis = {}

        with st.spinner("Running ScamShield URL analysis..."):

            try:

                response = requests.post(
                    API_URL,
                    json={
                        "content": submitted_url,
                        "content_type": "url"
                    },
                    timeout=15
                )

                if response.status_code == 200:

                    result = response.json()

                    local_analysis = result.get(
                        "url_analysis", {}
                    )

                    if not local_analysis:

                        st.error(
                            "Backend response did not contain "
                            "URL analysis results."
                        )

                    else:

                        local_success = True

                        st.success(
                            "ScamShield local analysis completed!"
                        )

                        # Risk metrics

                        col1, col2, col3 = st.columns(3)

                        with col1:

                            st.metric(
                                "Risk Score",
                                f'{local_analysis.get("risk_score", 0)}/100'
                            )

                        with col2:

                            risk_level = local_analysis.get(
                                "risk_level", "unknown"
                            ).upper()

                            st.metric(
                                "Risk Level",
                                risk_level
                            )

                        with col3:

                            is_valid = local_analysis.get(
                                "is_valid", False
                            )

                            st.metric(
                                "URL Format",
                                "Valid" if is_valid else "Invalid"
                            )

                        # Findings

                        st.subheader("Detection Findings")

                        findings = local_analysis.get(
                            "findings", []
                        )

                        if findings:

                            for finding in findings:

                                st.warning(
                                    f"⚠️ {finding}"
                                )

                        else:

                            st.info(
                                "No configured suspicious URL "
                                "patterns were detected."
                            )

                        # Additional notes

                        if local_analysis.get("note"):

                            st.caption(
                                local_analysis["note"]
                            )

                else:

                    st.error(
                        f"Backend API error: {response.status_code}"
                    )

                    st.code(response.text)

            except requests.exceptions.ConnectionError:

                st.error(
                    "Cannot connect to ScamShield backend. "
                    "Start the FastAPI server first."
                )

            except requests.exceptions.Timeout:

                st.error(
                    "ScamShield local analysis request timed out."
                )

            except Exception as error:

                st.error(
                    f"Local analysis error: {error}"
                )

        # ==================================================
        # 7. VIRUSTOTAL INTELLIGENCE
        # ==================================================

        if check_virustotal:

            st.divider()

            st.header("2. VirusTotal Threat Intelligence")

            with st.spinner(
                "Retrieving existing VirusTotal report..."
            ):

                vt_result = check_url_reputation(
                    submitted_url
                )

            if vt_result.get("success"):

                st.success(
                    "VirusTotal report retrieved successfully!"
                )

                reputation_status = vt_result.get(
                    "reputation_status", "unknown"
                )

                # Reputation status

                st.subheader("Reputation Assessment")

                if reputation_status == "malicious":

                    st.error(
                        "🚨 Malicious detections reported by "
                        "VirusTotal engines."
                    )

                elif reputation_status == "suspicious":

                    st.warning(
                        "⚠️ Suspicious detections reported by "
                        "VirusTotal engines."
                    )

                elif reputation_status == "no_detections":

                    st.success(
                        "No malicious or suspicious detections "
                        "in the available report."
                    )

                else:

                    st.info(
                        "No completed engine analysis is available."
                    )

                # Engine statistics

                st.subheader("Security Engine Results")

                col1, col2, col3 = st.columns(3)

                with col1:

                    st.metric(
                        "Malicious",
                        vt_result.get("malicious", 0)
                    )

                with col2:

                    st.metric(
                        "Suspicious",
                        vt_result.get("suspicious", 0)
                    )

                with col3:

                    st.metric(
                        "Harmless",
                        vt_result.get("harmless", 0)
                    )

                col4, col5, col6 = st.columns(3)

                with col4:

                    st.metric(
                        "Undetected",
                        vt_result.get("undetected", 0)
                    )

                with col5:

                    st.metric(
                        "Timeout",
                        vt_result.get("timeout", 0)
                    )

                with col6:

                    st.metric(
                        "Total Engines",
                        vt_result.get("total_engines", 0)
                    )

                # Reputation score

                st.subheader("Additional Intelligence")

                st.write(
                    "**Reputation Score:**",
                    vt_result.get("reputation_score", 0)
                )

                st.write(
                    "**Last Analysis Timestamp:**",
                    vt_result.get("last_analysis_date")
                    or "Not available"
                )

                # Categories

                categories = vt_result.get(
                    "categories", {}
                )

                if categories:

                    with st.expander(
                        "View URL Categories"
                    ):

                        st.json(categories)

                st.caption(
                    vt_result.get("message", "")
                )

            else:

                st.warning(
                    "VirusTotal check unavailable: "
                    + vt_result.get(
                        "message", "Unknown error"
                    )
                )

                if vt_result.get("status") == "not_found":

                    st.info(
                        "No existing VirusTotal report was found. "
                        "ScamShield did not submit a new scan."
                    )

        else:

            st.info(
                "VirusTotal check skipped. Enable the checkbox "
                "to retrieve an existing reputation report."
            )

        # ==================================================
        # 8. SUBMITTED URL
        # ==================================================

        st.divider()

        st.header("3. Submitted URL")

        st.code(submitted_url)

        # ==================================================
        # 9. COMPLETE LOCAL RESPONSE
        # ==================================================

        if local_success:

            with st.expander(
                "View complete ScamShield analysis"
            ):

                st.json(local_analysis)


# ==========================================================
# 10. FOOTER
# ==========================================================

st.divider()

st.caption(
    "ScamShield AI | URL Threat Intelligence"
)

st.caption(
    "Disclaimer: Local risk scores are heuristic assessments. "
    "VirusTotal results represent third-party engine detections. "
    "Neither system guarantees that a URL is safe or malicious. "
    "Do not visit suspicious links."
)
