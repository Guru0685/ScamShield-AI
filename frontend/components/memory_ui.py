"""
Shared Streamlit UI components for ScamShield AI's Hindsight Memory Bank,
Learning Timeline, and Teach/Correct Agent feedback controls.
"""

from __future__ import annotations

import pandas as pd
import requests
import streamlit as st


DEFAULT_API_BASE = "http://127.0.0.1:8000"


def render_memory_citations(citations: list[dict]) -> None:
    """Render Memory Citations that influenced the agent's decision."""
    st.subheader("📚 Memory Citations Used")
    if not citations:
        st.info("No prior memory citations were applied for this analysis.")
        return

    for idx, cite in enumerate(citations, start=1):
        rel = cite.get("relevance_score", 0.0)
        impact = cite.get("impact", "Historical memory match")
        shared = cite.get("shared_entities") or []
        summary = cite.get("summary", "")
        badge = f"Relevance: `{rel}`"
        if shared:
            badge += f" | Shared Entities: `{', '.join(shared)}`"
        with st.container(border=True):
            st.markdown(f"**Citation #{idx} — {impact}** ({badge})")
            st.write(summary)


def render_recalled_memories(memory_context: dict) -> None:
    """Render raw recalled memories and relevance scores."""
    memories = (memory_context or {}).get("memories") or []
    mode = (memory_context or {}).get("mode", "unknown")
    st.caption(
        f"Memory Retrieval Mode: `{mode}` | "
        f"Bank: `{memory_context.get('bank_id', 'scamshield-prod')}` | "
        f"Recalled: `{len(memories)}`"
    )
    if not memories:
        st.info("No matching historical episodes recalled for this message.")
        return

    rows = []
    for mem in memories:
        rows.append(
            {
                "Memory ID": mem.get("id"),
                "Type": mem.get("type"),
                "Relevance": mem.get("relevance_score", 0.0),
                "Feedback": mem.get("user_feedback") or "-",
                "Shared Entities": ", ".join(mem.get("shared_entities") or []) or "-",
                "Source": mem.get("source", "hindsight"),
                "Summary": (mem.get("correction_note") or mem.get("text") or "")[:180],
            }
        )
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)


def render_teach_feedback_controls(
    content: str,
    content_type: str,
    submission_id: int | None,
    bank_id: str,
    api_base: str = DEFAULT_API_BASE,
    key_prefix: str = "msg",
) -> None:
    """Render one-click Teach / Correct Agent feedback buttons."""
    st.subheader("🎓 Teach / Correct Agent (Instant Hindsight Learning)")
    st.caption(
        "Correct a false alarm or confirm a new scam tactic. ScamShield retains your lesson "
        "in Hindsight immediately so future similar messages are classified accurately."
    )

    note_key = f"{key_prefix}_correction_note"
    correction_note = st.text_input(
        "Optional lesson / context note for the agent",
        key=note_key,
        placeholder=(
            "e.g., Actually safe — this is my college portal OR "
            "Confirmed scam — fake courier KYC trap using refund.desk@okaxis"
        ),
    )

    col_safe, col_scam = st.columns(2)
    with col_safe:
        safe_clicked = st.button(
            "✅ Mark SAFE (False Positive)",
            key=f"{key_prefix}_teach_safe",
            use_container_width=True,
        )
    with col_scam:
        scam_clicked = st.button(
            "🚨 Confirm SCAM (Teach Pattern)",
            key=f"{key_prefix}_teach_scam",
            type="primary",
            use_container_width=True,
        )

    if safe_clicked or scam_clicked:
        user_verdict = "false_positive" if safe_clicked else "confirmed_scam"
        default_note = (
            "Actually safe — verified legitimate message by user."
            if safe_clicked
            else "Confirmed scam — user verified malicious intent."
        )
        payload = {
            "submission_id": submission_id,
            "content": content,
            "content_type": content_type,
            "user_verdict": user_verdict,
            "correction_note": correction_note.strip() or default_note,
            "bank_id": bank_id,
        }
        try:
            resp = requests.post(f"{api_base}/api/feedback", json=payload, timeout=20)
            if resp.status_code == 200:
                data = resp.json()
                retain_info = data.get("memory_retain", {})
                st.success(
                    f"Lesson retained in memory bank `{data.get('bank_id')}` "
                    f"(mode: `{retain_info.get('mode')}`). "
                    "Re-run analysis now to see the updated Hindsight-learned verdict!"
                )
            else:
                st.error(f"Feedback API error ({resp.status_code}): {resp.text}")
        except requests.RequestException as exc:
            st.error(f"Could not send feedback to backend: {exc}")


def render_live_memory_bank_tab(
    bank_id: str,
    last_memory_context: dict | None = None,
    api_base: str = DEFAULT_API_BASE,
    key_prefix: str = "timeline",
) -> None:
    """Render the Live Memory Bank & Learning Timeline view."""
    st.subheader("🧠 Live Hindsight Memory Bank & Learning Timeline")
    st.caption(
        "Explore what ScamShield has learned across sessions: recalled memories, "
        "consolidated threat reflections via Hindsight reflect(), and chronological feedback."
    )

    action_col1, action_col2 = st.columns([1, 2])
    with action_col1:
        if st.button(
            "🌱 Seed Demo History",
            key=f"{key_prefix}_seed_btn",
            type="primary",
            use_container_width=True,
            help=(
                "Populates multi-day Indian scam & safe episodes (UPI refund trap, "
                "fake India Post KYC SMS, BlueDart variant, legitimate university fee alert)."
            ),
        ):
            try:
                seed_resp = requests.post(
                    f"{api_base}/api/memory/seed",
                    json={"bank_id": bank_id},
                    timeout=30,
                )
                if seed_resp.status_code == 200:
                    seed_data = seed_resp.json()
                    st.success(
                        f"Seeded {seed_data.get('seeded', 0)} multi-day episodes into "
                        f"`{seed_data.get('bank_id')}` "
                        f"(Hindsight cloud synced: {seed_data.get('hindsight_synced_count', 0)})."
                    )
                else:
                    st.error(f"Seed failed ({seed_resp.status_code}): {seed_resp.text}")
            except requests.RequestException as exc:
                st.error(f"Cannot connect to backend: {exc}")

    with action_col2:
        reflect_query = st.text_input(
            "Ask Hindsight reflect() about learned threat patterns",
            value=(
                "Summarize emerging scam campaigns, recurring UPI/phone/domain entities, "
                "evolving social-engineering playbooks, and false-positive corrections."
            ),
            key=f"{key_prefix}_reflect_query",
        )

    if last_memory_context:
        with st.expander("🔍 Recalled Memories for Current Message", expanded=True):
            render_recalled_memories(last_memory_context)

    try:
        insights_resp = requests.get(
            f"{api_base}/api/memory/insights",
            params={"bank_id": bank_id, "query": reflect_query},
            timeout=25,
        )
        if insights_resp.status_code != 200:
            st.error(f"Could not fetch memory insights: {insights_resp.text}")
            return
        insights = insights_resp.json()
    except requests.RequestException as exc:
        st.warning(
            f"Backend unavailable for live memory insights ({exc}). "
            "Start FastAPI with `uvicorn backend.main:app --reload`."
        )
        return

    m1, m2, m3 = st.columns(3)
    m1.metric("Active Memory Bank", insights.get("bank_id", bank_id))
    m2.metric("Retained Episodes", insights.get("episodes_analyzed", 0))
    m3.metric(
        "Memory Engine Mode",
        "Hindsight Cloud/API" if insights.get("hindsight_enabled") else "Local SQLite Fallback",
    )

    if insights.get("hindsight_error"):
        st.caption(f"Info: {insights['hindsight_error']}")

    st.divider()
    st.subheader("🔮 Consolidated Threat Intelligence (Hindsight reflect())")
    st.info(insights.get("reflection") or "No reflection generated yet.")

    based_on = insights.get("based_on") or []
    if based_on:
        with st.expander("View Hindsight reflect() supporting memories"):
            for item in based_on:
                st.write(f"• {item}")

    col_left, col_right = st.columns(2)
    with col_left:
        st.subheader("🏷️ Learned Scam Categories")
        cats = insights.get("top_categories") or []
        if cats:
            st.dataframe(pd.DataFrame(cats), use_container_width=True, hide_index=True)
        else:
            st.info("No categories recorded yet.")

    with col_right:
        st.subheader("🕸️ Recurring Attacker Entities")
        entities = insights.get("recurring_entities") or []
        if entities:
            st.dataframe(pd.DataFrame(entities), use_container_width=True, hide_index=True)
        else:
            st.info("No recurring entities recorded yet.")

    st.divider()
    st.subheader("🕒 Agent Learning Timeline")
    timeline = insights.get("recent_timeline") or []
    if timeline:
        timeline_df = pd.DataFrame(timeline)
        st.dataframe(timeline_df, use_container_width=True, hide_index=True)
    else:
        st.info(
            "This memory bank is currently empty. Click **Seed Demo History** above or "
            "analyze messages to watch the learning timeline grow."
        )
