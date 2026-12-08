
import streamlit as st
import requests

# ---------------- PAGE CONFIG ----------------

st.set_page_config(
    page_title="Submit Scam Report | ScamShield AI",
    page_icon="📩",
    layout="wide"
)

API_URL = "http://127.0.0.1:8000"

# ---------------- CUSTOM STYLING ----------------

st.markdown("""
<style>
.main {
    background-color: #0e1117;
}
.report-card {
    padding: 22px;
    border-radius: 12px;
    background-color: #1c2333;
    border: 1px solid #30394d;
    margin-bottom: 15px;
}
.small-text {
    color: #aab4c5;
    font-size: 14px;
}
</style>
""", unsafe_allow_html=True)

# ---------------- HEADER ----------------

st.title("📩 Submit a Scam Report")

st.markdown(
    "Help protect others by reporting suspicious messages, "
    "emails and websites."
)

st.info(
    "Please provide accurate information. Do not include "
    "passwords, OTP codes or sensitive personal information."
)

# ---------------- REPORT FORM ----------------

with st.form("scam_report_form", clear_on_submit=True):

    st.subheader("Report Information")

    report_title = st.text_input(
        "Report Title",
        placeholder="Example: Suspicious bank verification message"
    )

    report_type = st.selectbox(
        "Report Category",
        ["SMS / Text Message", "Email Scam", "Suspicious Website / URL"]
    )

    content_type_map = {
        "SMS / Text Message": "sms",
        "Email Scam": "email",
        "Suspicious Website / URL": "url"
    }

    suspicious_content = st.text_area(
        "Suspicious Message / URL",
        placeholder="Paste the suspicious message, email or URL...",
        height=160
    )

    description = st.text_area(
        "Additional Details (Optional)",
        placeholder="Explain how you received this message and why you suspect it is a scam...",
        height=110
    )

    st.markdown("---")

    consent = st.checkbox(
        "I confirm that the information provided is accurate "
        "to the best of my knowledge."
    )

    submitted = st.form_submit_button(
        "🚨 Submit Scam Report",
        use_container_width=True
    )

# ---------------- FORM SUBMISSION ----------------

if submitted:

    if not suspicious_content.strip():
        st.error("Please provide the suspicious message or URL.")

    elif not consent:
        st.warning("Please confirm the information before submitting.")

    else:

        final_content = suspicious_content.strip()

        if description.strip():
            final_content += (
                "\n\nAdditional incident details:\n"
                + description.strip()
            )

        payload = {
            "title": report_title.strip() or None,
            "content_type": content_type_map[report_type],
            "content": final_content
        }

        try:
            with st.spinner("Submitting your report..."):

                response = requests.post(
                    f"{API_URL}/api/reports/",
                    json=payload,
                    timeout=20
                )

            if response.status_code in (200, 201):

                result = response.json()

                st.success(
                    "Your scam report was submitted successfully!"
                )

                st.balloons()

                st.subheader("Submission Details")

                st.write(
                    f"**Report ID:** {result.get('report_id')}"
                )

                st.write(
                    f"**Status:** {result.get('status')}"
                )

                if result.get("indicator_error"):
                    st.warning(
                        "Report saved, but indicator extraction "
                        "failed: "
                        + result["indicator_error"]
                    )

                st.json(result)

            else:
                st.error(
                    f"Submission failed: {response.status_code}"
                )
                st.code(response.text)

        except requests.exceptions.ConnectionError:
            st.error(
                "Cannot connect to the ScamShield backend. "
                "Please start FastAPI first."
            )

        except requests.exceptions.Timeout:
            st.error(
                "The server took too long to respond. Please try again."
            )

        except requests.exceptions.RequestException as error:
            st.error(f"Request error: {error}")


# ---------------- COMMUNITY REPORTS ----------------

st.markdown("---")

st.subheader("📋 Community Scam Reports")

if st.button("🔄 Refresh Reports"):

    try:
        response = requests.get(
            f"{API_URL}/api/reports/",
            timeout=20
        )

        if response.status_code == 200:

            reports_data = response.json()
            reports = reports_data.get("reports", [])

            st.metric(
                "Total Reports",
                reports_data.get("total_reports", 0)
            )

            if reports:

                for report in reports:

                    with st.expander(
                        f"Report #{report['id']} — "
                        f"{report.get('title') or 'Untitled Report'}"
                    ):

                        st.write(
                            "**Category:**",
                            report.get("content_type", "Unknown")
                        )

                        st.write(
                            "**Status:**",
                            report.get("status", "Unknown")
                        )

                        st.write(
                            "**Risk Level:**",
                            report.get("risk_level") or "Not analyzed"
                        )

                        st.write(
                            "**Submitted:**",
                            report.get("created_at", "Unknown")
                        )

                        st.write("**Content:**")
                        st.text(report.get("content") or "")

            else:
                st.info("No reports have been submitted yet.")

        else:
            st.error(
                f"Could not retrieve reports: {response.text}"
            )

    except requests.exceptions.ConnectionError:
        st.error("Cannot connect to the backend.")

    except requests.exceptions.RequestException as error:
        st.error(f"Request error: {error}")


# ---------------- FOOTER ----------------

st.markdown("---")

st.caption(
    "🛡️ ScamShield AI | Community-powered scam reporting and intelligence"
)
