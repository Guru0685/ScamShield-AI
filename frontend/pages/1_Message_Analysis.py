import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import requests
import streamlit as st

from frontend.components.memory_ui import (
    render_live_memory_bank_tab,
    render_memory_citations,
    render_recalled_memories,
    render_teach_feedback_controls,
)

API_BASE_URL = "http://127.0.0.1:8000"
ANALYZE_URL = f"{API_BASE_URL}/api/analyze"

st.set_page_config(
    page_title="Message Analysis | ScamShield AI",
    page_icon="🛡️",
    layout="wide",
)

# --------------------------------------------------
# SESSION STATE
# --------------------------------------------------

if "analysis_message_input" not in st.session_state:
    st.session_state.analysis_message_input = ""
if "analysis_content_type" not in st.session_state:
    st.session_state.analysis_content_type = "sms"
if "last_comparison_results" not in st.session_state:
    st.session_state.last_comparison_results = None


def _render_agent_card(title: str, result: dict, delta_against: dict | None = None) -> None:
    """Render a clean summary card for either Baseline or Memory-Enabled analysis."""
    agent = result.get("agent_investigation") or {}
    ml = result.get("ml_analysis") or {}
    risk = result.get("risk_assessment") or {}

    verdict = str(agent.get("verdict") or "UNKNOWN").upper()
    score = float(agent.get("risk_score", risk.get("risk_score", 0)))
    risk_level = str(agent.get("risk_level", risk.get("risk_level", "low"))).lower()
    confidence = float(agent.get("confidence", ml.get("confidence", 0.5)))

    with st.container(border=True):
        st.subheader(title)

        if verdict == "SCAM" or risk_level == "high":
            st.error(f"🚨 VERDICT: {verdict} ({risk_level.upper()} RISK)")
        elif verdict == "SUSPICIOUS" or risk_level == "medium":
            st.warning(f"⚠️ VERDICT: {verdict} ({risk_level.upper()} RISK)")
        else:
            st.success(f"✅ VERDICT: {verdict} ({risk_level.upper()} RISK)")

        delta_str = None
        if delta_against is not None:
            base_score = float(
                (delta_against.get("agent_investigation") or {}).get("risk_score", 0)
            )
            diff = round(score - base_score, 1)
            if diff != 0:
                delta_str = f"{diff:+.1f} vs baseline"

        c1, c2, c3 = st.columns(3)
        c1.metric("Risk Score", f"{score:.0f}/100", delta=delta_str)
        c2.metric("Confidence", f"{confidence * 100:.0f}%")
        c3.metric("ML Baseline", str(ml.get("prediction", "n/a")).upper())

        st.progress(max(0.0, min(1.0, score / 100.0)))

        st.markdown("**Agent Reasoning:**")
        st.write(agent.get("reasoning") or risk.get("explanation") or "No reasoning returned.")

        st.caption(
            f"Agent Mode: `{agent.get('agent_mode', 'heuristic_fallback')}`"
            + (f" ({agent.get('model')})" if agent.get("model") else "")
            + f" | Category: `{agent.get('scam_category', 'general')}`"
        )

        indicators = result.get("extracted_indicators") or []
        if indicators:
            ind_badges = ", ".join(
                f"`{i.get('indicator_type')}: {i.get('display_value')}`"
                for i in indicators
            )
            st.markdown(f"**Extracted Indicators:** {ind_badges}")

        actions = agent.get("recommended_actions") or risk.get("recommendations") or []
        if actions:
            st.markdown("**Recommended Actions:**")
            for act in actions[:3]:
                st.write(f"• {act}")


# --------------------------------------------------
# PAGE HEADER & SIDEBAR CONTROLS
# --------------------------------------------------

st.title("🛡️ ScamShield AI — Agentic Message Analysis")
st.caption(
    "Compare stateless baseline detection against Hindsight persistent learning memory, "
    "inspect memory citations, and teach the agent in real time."
)

with st.sidebar:
    st.subheader("🧠 Hindsight Memory Controls")
    bank_id = st.selectbox(
        "Memory Bank Workspace",
        ["scamshield-prod", "scamshield-blank-demo"],
        help="Use 'scamshield-prod' for learned history or 'scamshield-blank-demo' for an isolated blank bank.",
    )
    analysis_mode = st.radio(
        "Analysis Mode",
        [
            "Before / After Comparison (Recommended)",
            "With Hindsight Memory Only",
            "Without Memory (Stateless Baseline)",
        ],
    )
    check_virustotal = st.checkbox(
        "Query VirusTotal for URLs in message",
        value=False,
    )
    st.divider()
    st.caption("Tip: Seed demo history in the **Live Memory Bank** tab before running the comparison presets.")


# --------------------------------------------------
# MAIN TABS
# --------------------------------------------------

tab_analyze, tab_memory = st.tabs(
    ["🔍 Analyze & Compare Memory", "🧠 Live Memory Bank & Learning Timeline"]
)

with tab_analyze:
    st.subheader("⚡ Quick Hackathon Demo Scenarios")
    p1, p2, p3 = st.columns(3)
    with p1:
        if st.button("1️⃣ Subtle Courier + Known UPI Variant", use_container_width=True):
            st.session_state.analysis_content_type = "sms"
            st.session_state.analysis_message_input = (
                "Hi, your parcel delivery is awaiting address confirmation from our desk. "
                "Kindly complete the Rs.10 verification check via refund.desk@okaxis."
            )
    with p2:
        if st.button("2️⃣ College Fee Alert (False-Positive Test)", use_container_width=True):
            st.session_state.analysis_content_type = "email"
            st.session_state.analysis_message_input = (
                "Reminder: Semester lab and examination fee payment closes tomorrow at 5 PM "
                "on https://epayments.osmania.ac.in/fee-desk. Queries: examcell@osmania.ac.in"
            )
    with p3:
        if st.button("3️⃣ Classic Bank KYC Phishing", use_container_width=True):
            st.session_state.analysis_content_type = "sms"
            st.session_state.analysis_message_input = (
                "URGENT: Your SBI bank account will be blocked today. "
                "Update KYC immediately at https://sbi-kyc-alert.xyz or share OTP."
            )

    st.divider()
    st.subheader("📝 Enter a Message to Investigate")

    content_type = st.selectbox(
        "Message Type",
        ["sms", "email"],
        index=0 if st.session_state.analysis_content_type == "sms" else 1,
        format_func=lambda x: x.upper(),
    )
    st.session_state.analysis_content_type = content_type

    message = st.text_area(
        "Paste SMS or Email content",
        key="analysis_message_input",
        height=140,
        placeholder="Example: Your bank account will be blocked. Verify your KYC immediately.",
    )

    analyze_clicked = st.button(
        "🔍 Run Agentic Investigation",
        type="primary",
        use_container_width=True,
    )

    if analyze_clicked:
        if not message.strip():
            st.warning("Please enter a message first.")
        else:
            with st.spinner("Running ML, risk heuristics, Hindsight memory recall, and Groq investigation..."):
                try:
                    baseline_res = None
                    memory_res = None

                    if analysis_mode == "Before / After Comparison (Recommended)":
                        r_base = requests.post(
                            ANALYZE_URL,
                            json={
                                "content": message,
                                "content_type": content_type,
                                "bank_id": bank_id,
                                "use_memory": False,
                                "auto_retain": False,
                                "save_record": False,
                                "check_virustotal": check_virustotal,
                            },
                            timeout=30,
                        )
                        r_mem = requests.post(
                            ANALYZE_URL,
                            json={
                                "content": message,
                                "content_type": content_type,
                                "bank_id": bank_id,
                                "use_memory": True,
                                "auto_retain": True,
                                "save_record": True,
                                "check_virustotal": check_virustotal,
                            },
                            timeout=30,
                        )
                        if r_base.status_code != 200 or r_mem.status_code != 200:
                            st.error(f"API error: {r_base.text} | {r_mem.text}")
                        else:
                            baseline_res = r_base.json()
                            memory_res = r_mem.json()

                    elif analysis_mode == "With Hindsight Memory Only":
                        r_mem = requests.post(
                            ANALYZE_URL,
                            json={
                                "content": message,
                                "content_type": content_type,
                                "bank_id": bank_id,
                                "use_memory": True,
                                "auto_retain": True,
                                "save_record": True,
                                "check_virustotal": check_virustotal,
                            },
                            timeout=30,
                        )
                        if r_mem.status_code == 200:
                            memory_res = r_mem.json()
                        else:
                            st.error(f"API error ({r_mem.status_code}): {r_mem.text}")

                    else:
                        r_base = requests.post(
                            ANALYZE_URL,
                            json={
                                "content": message,
                                "content_type": content_type,
                                "bank_id": bank_id,
                                "use_memory": False,
                                "auto_retain": False,
                                "save_record": True,
                                "check_virustotal": check_virustotal,
                            },
                            timeout=30,
                        )
                        if r_base.status_code == 200:
                            baseline_res = r_base.json()
                        else:
                            st.error(f"API error ({r_base.status_code}): {r_base.text}")

                    if baseline_res or memory_res:
                        st.session_state.last_comparison_results = {
                            "message": message,
                            "content_type": content_type,
                            "bank_id": bank_id,
                            "baseline": baseline_res,
                            "memory": memory_res,
                        }
                except requests.exceptions.ConnectionError:
                    st.error(
                        "Cannot connect to ScamShield backend. Start FastAPI on port 8000 "
                        "(`uvicorn backend.main:app --reload`)."
                    )
                except requests.exceptions.Timeout:
                    st.error("Backend request timed out. Please try again.")
                except Exception as exc:
                    st.error(f"Unexpected error: {exc}")

    # Render latest persisted analysis results
    saved = st.session_state.last_comparison_results
    if saved:
        st.divider()
        baseline_res = saved.get("baseline")
        memory_res = saved.get("memory")

        if baseline_res and memory_res:
            st.header("⚖️ Without Memory vs. With Hindsight Memory")
            col_before, col_after = st.columns(2)
            with col_before:
                _render_agent_card(
                    "🚫 Without Memory (Stateless Baseline)",
                    baseline_res,
                )
            with col_after:
                _render_agent_card(
                    "🧠 With Hindsight Memory (Learned Agent)",
                    memory_res,
                    delta_against=baseline_res,
                )
        elif memory_res:
            _render_agent_card("🧠 Hindsight Learned Agent Verdict", memory_res)
        elif baseline_res:
            _render_agent_card("🚫 Stateless Baseline Verdict", baseline_res)

        primary_res = memory_res or baseline_res
        if memory_res:
            st.divider()
            render_memory_citations(
                (memory_res.get("agent_investigation") or {}).get("memory_citations") or []
            )
            with st.expander("🔍 Recalled Memories & Relevance Scores", expanded=False):
                render_recalled_memories(memory_res.get("memory_context") or {})

        # Teach / Correct Agent section
        st.divider()
        render_teach_feedback_controls(
            content=saved["message"],
            content_type=saved["content_type"],
            submission_id=primary_res.get("submission_id"),
            bank_id=saved.get("bank_id", bank_id),
            api_base=API_BASE_URL,
            key_prefix="analysis_page",
        )

        with st.expander("View complete API JSON response"):
            st.json(primary_res)

with tab_memory:
    saved = st.session_state.last_comparison_results or {}
    last_mem_ctx = (saved.get("memory") or {}).get("memory_context")
    render_live_memory_bank_tab(
        bank_id=bank_id,
        last_memory_context=last_mem_ctx,
        api_base=API_BASE_URL,
        key_prefix="analysis_memory_tab",
    )

st.divider()
st.caption(
    "ScamShield AI | Persistent Learning Scam Agent powered by Vectorize Hindsight & Groq"
)
