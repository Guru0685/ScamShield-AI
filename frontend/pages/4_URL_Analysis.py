
import streamlit as st
import requests

API_URL = "http://127.0.0.1:8000/api/analyze"

st.set_page_config(
    page_title="ScamShield - URL Analysis",
    page_icon="🔗",
    layout="wide"
)

st.title("🔗 ScamShield AI - URL Analysis")
st.write(
    "Check suspicious links using URL pattern analysis. "
    "ScamShield does not open or visit the submitted URL."
)

st.divider()

url = st.text_input(
    "Enter the URL you want to analyse",
    placeholder="https://example.com/login"
)

if st.button("Analyse URL", type="primary"):

    if not url.strip():
        st.warning("Please enter a URL.")
    else:
        with st.spinner("Analysing URL..."):

            try:
                response = requests.post(
                    API_URL,
                    json={
                        "content": url.strip(),
                        "content_type": "url"
                    },
                    timeout=15
                )

                if response.status_code == 200:
                    result = response.json()
                    analysis = result["url_analysis"]

                    st.success("URL analysis completed!")

                    st.subheader("Analysis Report")

                    col1, col2, col3 = st.columns(3)

                    with col1:
                        st.metric(
                            "Risk Score",
                            f'{analysis.get("risk_score", 0)}/100'
                        )

                    with col2:
                        level = analysis.get(
                            "risk_level", "unknown"
                        ).upper()

                        st.metric("Risk Level", level)

                    with col3:
                        st.metric(
                            "URL Format",
                            "Valid" if analysis.get(
                                "is_valid", False
                            ) else "Invalid"
                        )

                    st.subheader("Detection Findings")

                    findings = analysis.get("findings", [])

                    if findings:
                        for finding in findings:
                            st.warning(f"⚠️ {finding}")
                    else:
                        st.info(
                            "No configured suspicious URL patterns "
                            "were detected."
                        )

                    if analysis.get("note"):
                        st.caption(analysis["note"])

                    st.subheader("Submitted URL")
                    st.code(url.strip())

                    with st.expander("View complete API response"):
                        st.json(result)

                else:
                    st.error(
                        f"API error: {response.status_code}"
                    )
                    st.code(response.text)

            except requests.exceptions.ConnectionError:
                st.error(
                    "Cannot connect to ScamShield backend. "
                    "Start the FastAPI server first."
                )

            except requests.exceptions.Timeout:
                st.error("The analysis request timed out.")

            except Exception as error:
                st.error(f"Unexpected error: {error}")

st.divider()

st.caption(
    "Disclaimer: This is a heuristic URL assessment, "
    "not a guarantee that a URL is safe or malicious. "
    "Do not visit suspicious links."
)
