
import streamlit as st
import pandas as pd
import plotly.express as px
from pathlib import Path
import sqlite3

# -------------------------------
# PAGE CONFIGURATION
# -------------------------------

st.set_page_config(
    page_title="ScamShield AI Dashboard",
    page_icon="🛡️",
    layout="wide"
)

# -------------------------------
# DATABASE CONNECTION
# -------------------------------

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "scamshield.db"


def get_dashboard_data():
    connection = sqlite3.connect(DB_PATH)

    try:
        submissions = pd.read_sql_query(
            """
            SELECT
                s.id,
                s.content_type,
                s.content,
                s.status,
                s.created_at,
                a.prediction,
                a.risk_score,
                a.risk_level,
                a.explanation
            FROM submissions s
            LEFT JOIN analyses a
                ON s.id = a.submission_id
            ORDER BY s.id DESC
            """,
            connection
        )
    finally:
        connection.close()

    return submissions


# -------------------------------
# HEADER
# -------------------------------

st.title("🛡️ ScamShield AI")
st.subheader("AI-Powered Scam Detection & Intelligence Dashboard")

st.caption(
    "Monitor suspicious messages, emails and URLs "
    "using machine learning and explainable risk analysis."
)

st.divider()

# -------------------------------
# LOAD DATA
# -------------------------------

try:
    df = get_dashboard_data()

except Exception as error:
    st.error(f"Database error: {error}")
    st.stop()

if df.empty:
    st.info("No submissions found. Analyse a message or URL first.")
    st.stop()

# Only records with completed analysis
analysed = df.dropna(subset=["risk_score"]).copy()

if not analysed.empty:
    analysed["risk_score"] = pd.to_numeric(
        analysed["risk_score"], errors="coerce"
    )
    analysed = analysed.dropna(subset=["risk_score"])

# -------------------------------
# KPI METRICS
# -------------------------------

total_submissions = len(df)
total_analyses = len(analysed)

suspicious_count = (
    analysed["prediction"].astype(str).str.lower().eq("spam").sum()
    if not analysed.empty else 0
)

high_risk_count = (
    analysed["risk_level"].astype(str).str.lower().eq("high").sum()
    if not analysed.empty else 0
)

average_risk = (
    round(analysed["risk_score"].mean(), 1)
    if not analysed.empty else 0
)

c1, c2, c3, c4, c5 = st.columns(5)

c1.metric("Total Submissions", total_submissions)
c2.metric("Analyses Completed", total_analyses)
c3.metric("Spam Predictions", int(suspicious_count))
c4.metric("High-Risk Records", int(high_risk_count))
c5.metric("Average Risk Score", average_risk)

st.divider()

# -------------------------------
# CHARTS
# -------------------------------

left, right = st.columns(2)

with left:
    st.subheader("📊 Risk Distribution")

    if not analysed.empty:
        risk_counts = (
            analysed["risk_level"]
            .fillna("Unknown")
            .str.title()
            .value_counts()
            .rename_axis("Risk Level")
            .reset_index(name="Count")
        )

        fig = px.pie(
            risk_counts,
            names="Risk Level",
            values="Count",
            hole=0.45,
            title="Analysed Records by Risk Level"
        )

        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No completed analyses available yet.")

with right:
    st.subheader("📩 Submission Types")

    type_counts = (
        df["content_type"]
        .fillna("Unknown")
        .str.upper()
        .value_counts()
        .rename_axis("Content Type")
        .reset_index(name="Count")
    )

    fig = px.bar(
        type_counts,
        x="Content Type",
        y="Count",
        text="Count",
        title="SMS, Email and URL Submissions"
    )

    st.plotly_chart(fig, use_container_width=True)

st.divider()

# -------------------------------
# RECENT ANALYSIS
# -------------------------------

st.subheader("🕵️ Recent Analysis Records")

if not analysed.empty:
    display_df = analysed[
        [
            "id",
            "content_type",
            "prediction",
            "risk_score",
            "risk_level",
            "created_at"
        ]
    ].copy()

    display_df.columns = [
        "ID",
        "Type",
        "ML Prediction",
        "Risk Score",
        "Risk Level",
        "Date"
    ]

    st.dataframe(
        display_df,
        use_container_width=True,
        hide_index=True
    )
else:
    st.info("No completed analysis records yet.")

# -------------------------------
# HIGH RISK INVESTIGATIONS
# -------------------------------

st.subheader("🚨 High-Risk Investigations")

if not analysed.empty:
    high_risk = analysed[
        analysed["risk_level"].astype(str).str.lower() == "high"
    ]

    if not high_risk.empty:
        for _, record in high_risk.iterrows():
            with st.expander(
                f"Submission #{record['id']} — "
                f"{str(record['content_type']).upper()}"
            ):
                st.write("**Submitted content:**")
                st.write(record["content"])

                st.write("**Risk score:**", record["risk_score"])
                st.write("**Risk level:**", record["risk_level"])
                st.write("**ML prediction:**", record["prediction"])
                st.write("**Explanation:**", record["explanation"])
    else:
        st.success("No high-risk records found.")
else:
    st.info("No completed analyses available.")

# -------------------------------
# FOOTER
# -------------------------------

st.divider()

st.caption(
    "ScamShield AI"
)

st.caption(
    "Risk scores are heuristic indicators, not proof of fraud."
)
