
import streamlit as st
import requests

API_URL = "http://127.0.0.1:8000/api/analyze"

st.set_page_config(
    page_title="Message Analysis | ScamShield AI",
    page_icon="🛡️",
    layout="wide"
)


# --------------------------------------------------
# PAGE HEADER
# --------------------------------------------------

st.title("🛡️ Message Analysis")

st.caption(
    "Analyze suspicious SMS and emails using machine learning "
    "and explainable risk detection."
)

st.divider()


# --------------------------------------------------
# INPUT SECTION
# --------------------------------------------------

st.subheader("📝 Enter a Message")

content_type = st.selectbox(
    "Select message type",
    ["sms", "email"],
    format_func=lambda x: x.upper()
)

message = st.text_area(
    "Paste your message here",
    height=180,
    placeholder=(
        "Example: Your bank account will be blocked. "
        "Verify your KYC immediately."
    )
)

analyze_button = st.button(
    "🔍 Analyze Message",
    type="primary",
    use_container_width=True
)


# --------------------------------------------------
# ANALYSIS
# --------------------------------------------------

if analyze_button:

    if not message.strip():

        st.warning("Please enter a message first.")

    else:

        with st.spinner("ScamShield AI is analyzing your message..."):

            try:

                response = requests.post(
                    API_URL,
                    json={
                        "content": message,
                        "content_type": content_type
                    },
                    timeout=30
                )

                if response.status_code != 200:

                    st.error(
                        f"API Error ({response.status_code}): "
                        f"{response.text}"
                    )
                    st.stop()

                result = response.json()

                ml = result.get("ml_analysis", {})
                risk = result.get("risk_assessment", {})

                if not ml or not risk:

                    st.error(
                        "The API did not return the expected "
                        "analysis fields."
                    )

                    st.json(result)
                    st.stop()

                st.success("Message analysis completed!")

                # --------------------------------------------------
                # EXTRACT RESULTS
                # --------------------------------------------------

                prediction = str(
                    ml.get("prediction", "unknown")
                ).upper()

                confidence = float(
                    ml.get("confidence", 0)
                )

                spam_confidence = float(
                    ml.get("spam_confidence", 0)
                )

                ham_confidence = float(
                    ml.get("ham_confidence", 0)
                )

                risk_score = max(
                    0,
                    min(100, float(risk.get("risk_score", 0)))
                )

                risk_level = str(
                    risk.get("risk_level", "unknown")
                ).lower()

                findings = risk.get("findings", [])
                recommendations = risk.get(
                    "recommendations", []
                )

                # --------------------------------------------------
                # ANALYSIS REPORT
                # --------------------------------------------------

                st.divider()

                st.header("📊 Analysis Report")

                col1, col2, col3 = st.columns(3)

                with col1:

                    st.metric(
                        "ML Prediction",
                        prediction
                    )

                with col2:

                    st.metric(
                        "Risk Score",
                        f"{risk_score:.0f}/100"
                    )

                with col3:

                    st.metric(
                        "Risk Level",
                        risk_level.upper()
                    )

                # Risk progress bar

                st.write("### Risk Indicator")

                st.progress(
                    int(risk_score) / 100
                )

                if risk_level == "high":

                    st.error(
                        "🚨 HIGH RISK — Review this message carefully."
                    )

                elif risk_level == "medium":

                    st.warning(
                        "⚠️ MEDIUM RISK — Verify this message independently."
                    )

                else:

                    st.success(
                        "LOW RISK — No configured high-risk indicators matched."
                    )

                # --------------------------------------------------
                # MODEL CONFIDENCE
                # --------------------------------------------------

                st.divider()

                st.subheader("🤖 Machine Learning Confidence")

                st.write(
                    f"Classification confidence: {confidence * 100:.2f}%"
                )

                st.progress(
                    max(0.0, min(1.0, confidence))
                )

                confidence_col1, confidence_col2 = st.columns(2)

                with confidence_col1:

                    st.metric(
                        "Spam confidence",
                        f"{spam_confidence * 100:.2f}%"
                    )

                with confidence_col2:

                    st.metric(
                        "Ham confidence",
                        f"{ham_confidence * 100:.2f}%"
                    )

                st.caption(
                    "These values represent model classification confidence, "
                    "not the probability that a message is fraudulent."
                )

                # --------------------------------------------------
                # DETECTION FINDINGS
                # --------------------------------------------------

                st.divider()

                st.subheader("🔎 Detection Findings")

                if findings:

                    for finding in findings:

                        display_finding = (
                            str(finding)
                            .replace("_", " ")
                            .title()
                        )

                        st.warning(f"⚠️ {display_finding}")

                else:

                    st.info(
                        "No configured suspicious indicators matched."
                    )

                # --------------------------------------------------
                # EXPLANATION
                # --------------------------------------------------

                st.divider()

                st.subheader("💡 Why Was This Message Flagged?")

                st.write(
                    risk.get(
                        "explanation",
                        "No explanation available."
                    )
                )

                # ML explanation

                ml_explanation = ml.get("explanation", [])

                if ml_explanation:

                    st.markdown("**ML model explanation**")

                    for item in ml_explanation:

                        st.write(f"• {item}")

                # --------------------------------------------------
                # SAFETY RECOMMENDATIONS
                # --------------------------------------------------

                st.divider()

                st.subheader("🛡️ Safety Recommendations")

                if recommendations:

                    for recommendation in recommendations:

                        st.info(f"✓ {recommendation}")

                else:

                    st.info(
                        "Verify unexpected requests through official channels."
                    )

                # --------------------------------------------------
                # ORIGINAL MESSAGE
                # --------------------------------------------------

                st.divider()

                st.subheader("📩 Analyzed Message")

                st.code(message)

                # --------------------------------------------------
                # TECHNICAL DETAILS
                # --------------------------------------------------

                with st.expander("View complete API response"):

                    st.json(result)

                st.caption(
                    f"Submission ID: {result.get('submission_id', 'N/A')}"
                )

                st.caption(
                    risk.get(
                        "note",
                        "Risk scores are heuristic indicators, not proof of fraud."
                    )
                )

            except requests.exceptions.ConnectionError:

                st.error(
                    "Cannot connect to ScamShield backend. "
                    "Make sure FastAPI is running on port 8000."
                )

            except requests.exceptions.Timeout:

                st.error(
                    "The backend request timed out. Please try again."
                )

            except Exception as error:

                st.error(
                    f"Unexpected error: {error}"
                )


# --------------------------------------------------
# FOOTER
# --------------------------------------------------

st.divider()

st.caption(
    "ScamShield AI | AI-Powered Scam Detection & Intelligence"
)

st.caption(
    "Risk scores are heuristic indicators, not proof of fraud. "
    "Always verify suspicious requests through official channels."
)
