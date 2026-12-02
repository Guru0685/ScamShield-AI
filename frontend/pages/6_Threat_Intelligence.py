
# ==========================================================
# SCAMSHIELD AI - THREAT INTELLIGENCE DASHBOARD
# ==========================================================

# ----------------------------------------------------------
# 1. PROJECT PATH CONFIGURATION
# ----------------------------------------------------------

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


# ----------------------------------------------------------
# 2. IMPORTS
# ----------------------------------------------------------

import streamlit as st
import pandas as pd
import plotly.express as px

from datetime import datetime, timezone

from detection.virustotal_checker import check_url_reputation


# ----------------------------------------------------------
# 3. PAGE CONFIGURATION
# ----------------------------------------------------------

st.set_page_config(
    page_title="Threat Intelligence | ScamShield AI",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Threat Intelligence Center")

st.caption(
    "Investigate URL reputation using external threat intelligence "
    "from VirusTotal."
)

st.divider()


# ----------------------------------------------------------
# 4. HELPER FUNCTIONS
# ----------------------------------------------------------

def format_timestamp(timestamp):

    if not timestamp:
        return "Not available"

    try:

        return datetime.fromtimestamp(
            int(timestamp),
            tz=timezone.utc
        ).strftime("%d %b %Y, %H:%M UTC")

    except (ValueError, TypeError, OSError, OverflowError):

        return "Not available"


def get_status_message(status):

    messages = {
        "malicious": (
            "VirusTotal reports one or more malicious detections."
        ),
        "suspicious": (
            "VirusTotal reports one or more suspicious detections, "
            "but no malicious detections."
        ),
        "no_detections": (
            "No malicious or suspicious detections were reported "
            "by the available engines."
        ),
        "no_analysis": (
            "The existing report does not contain usable "
            "analysis statistics."
        )
    }

    return messages.get(
        status,
        "Reputation information is unavailable."
    )


# ----------------------------------------------------------
# 5. URL LOOKUP
# ----------------------------------------------------------

st.subheader("🔎 URL Reputation Lookup")

st.write(
    "Enter a public HTTP or HTTPS URL to retrieve its "
    "existing VirusTotal report."
)

st.warning(
    "Only check URLs you are authorized to share. "
    "This page retrieves existing reports and does not submit "
    "new URLs for scanning."
)

with st.form("virustotal_lookup_form"):

    url = st.text_input(
        "Website URL",
        placeholder="https://www.example.com"
    )

    submitted = st.form_submit_button(
        "Check URL Reputation",
        type="primary"
    )


# ----------------------------------------------------------
# 6. PERFORM VIRUSTOTAL LOOKUP
# ----------------------------------------------------------

if submitted:

    if not url.strip():

        st.warning("Please enter a URL.")

    else:

        with st.spinner(
            "Connecting to VirusTotal and retrieving its report..."
        ):

            result = check_url_reputation(url.strip())

        st.session_state["vt_last_result"] = result


# ----------------------------------------------------------
# 7. DISPLAY RESULTS
# ----------------------------------------------------------

result = st.session_state.get("vt_last_result")

if result:

    st.divider()

    st.subheader("📊 Reputation Analysis")

    if not result.get("success"):

        st.error(result.get(
            "message",
            "Could not retrieve the VirusTotal report."
        ))

        st.caption(
            f"Status: {result.get('status', 'unknown')}"
        )

        if result.get("status") == "not_found":

            st.info(
                "No existing report was found. "
                "ScamShield has not submitted this URL."
            )

    else:

        # --------------------------------------------------
        # 8. REPUTATION STATUS
        # --------------------------------------------------

        reputation = result.get(
            "reputation_status",
            "no_analysis"
        )

        if reputation == "malicious":

            st.error("🚨 Malicious detections reported")

        elif reputation == "suspicious":

            st.warning("⚠️ Suspicious detections reported")

        elif reputation == "no_detections":

            st.success("No malicious or suspicious detections reported")

        else:

            st.info("No usable analysis statistics available")

        st.write(
            get_status_message(reputation)
        )

        st.code(
            result.get("url", ""),
            language="text"
        )

        # --------------------------------------------------
        # 9. DETECTION METRICS
        # --------------------------------------------------

        malicious = result.get("malicious", 0)
        suspicious = result.get("suspicious", 0)
        harmless = result.get("harmless", 0)
        undetected = result.get("undetected", 0)
        timeout = result.get("timeout", 0)

        total_engines = result.get("total_engines", 0)

        col1, col2, col3, col4 = st.columns(4)

        col1.metric(
            "Malicious",
            malicious
        )

        col2.metric(
            "Suspicious",
            suspicious
        )

        col3.metric(
            "Harmless",
            harmless
        )

        col4.metric(
            "Undetected",
            undetected
        )

        st.divider()

        # --------------------------------------------------
        # 10. SECURITY ENGINE VISUALIZATION
        # --------------------------------------------------

        st.subheader("📈 Security Engine Results")

        chart_data = pd.DataFrame({
            "Detection Type": [
                "Malicious",
                "Suspicious",
                "Harmless",
                "Undetected",
                "Timeout"
            ],
            "Engines": [
                malicious,
                suspicious,
                harmless,
                undetected,
                timeout
            ]
        })

        chart_data = chart_data[
            chart_data["Engines"] > 0
        ]

        if not chart_data.empty:

            figure = px.pie(
                chart_data,
                names="Detection Type",
                values="Engines",
                hole=0.45,
                title="VirusTotal Analysis Distribution"
            )

            figure.update_layout(
                height=420,
                legend_title="Detection Result"
            )

            st.plotly_chart(
                figure,
                use_container_width=True
            )

        else:

            st.info(
                "No engine statistics are available for visualization."
            )

        st.metric(
            "Total Reporting Engines",
            total_engines
        )

        # --------------------------------------------------
        # 11. ADDITIONAL INTELLIGENCE
        # --------------------------------------------------

        st.divider()

        st.subheader("🔍 Additional Intelligence")

        info1, info2 = st.columns(2)

        with info1:

            st.write("**VirusTotal Reputation Score**")

            st.metric(
                "Reputation Score",
                result.get("reputation_score", 0)
            )

        with info2:

            st.write("**Last Analysis Date**")

            st.write(
                format_timestamp(
                    result.get("last_analysis_date")
                )
            )

        categories = result.get("categories", {})

        st.write("**URL Categories**")

        if categories:

            category_data = pd.DataFrame(
                [
                    {
                        "Source": source,
                        "Category": category
                    }
                    for source, category in categories.items()
                ]
            )

            st.dataframe(
                category_data,
                use_container_width=True,
                hide_index=True
            )

        else:

            st.info("No URL categories were provided.")

        # --------------------------------------------------
        # 12. DETECTION SUMMARY
        # --------------------------------------------------

        st.divider()

        st.subheader("📝 Threat Intelligence Summary")

        if malicious > 0:

            st.error(
                f"{malicious} security engine(s) flagged this URL "
                "as malicious."
            )

        elif suspicious > 0:

            st.warning(
                f"{suspicious} security engine(s) flagged this URL "
                "as suspicious."
            )

        elif total_engines > 0:

            st.success(
                "No malicious or suspicious detections were reported "
                "by the available security engines."
            )

        else:

            st.info(
                "The report does not contain enough engine results "
                "to determine a reputation status."
            )

        st.caption(
            "VirusTotal results are external threat-intelligence "
            "evidence, not a guarantee that a URL is safe or malicious."
        )


# ----------------------------------------------------------
# 13. SIDEBAR INFORMATION
# ----------------------------------------------------------

with st.sidebar:

    st.subheader("🛡️ Threat Intelligence")

    st.write(
        "Powered by VirusTotal API v3."
    )

    st.divider()

    st.write("**Capabilities**")

    st.write("- Existing URL report lookup")
    st.write("- Security engine statistics")
    st.write("- Reputation analysis")
    st.write("- URL category information")

    st.divider()

    st.caption(
        "Public API limits and data-sharing restrictions apply."
    )


# ----------------------------------------------------------
# 14. FOOTER
# ----------------------------------------------------------

st.divider()

st.caption(
    "ScamShield AI | External reputation data supports "
    "investigation but does not independently establish "
    "that a URL is safe or malicious."
)
