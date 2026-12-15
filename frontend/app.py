
import sys
from pathlib import Path
from collections import deque

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import networkx as nx
import sqlite3
import requests

from backend.pdf_report import create_investigation_pdf
from frontend.components.memory_ui import render_live_memory_bank_tab


# ==========================================================
# PAGE CONFIGURATION
# ==========================================================

st.set_page_config(
    page_title="ScamShield AI Dashboard",
    page_icon="🛡️",
    layout="wide"
)


# ==========================================================
# CONFIGURATION
# ==========================================================

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "scamshield.db"

API_BASE_URL = "http://127.0.0.1:8000"

MAX_GRAPH_REPORTS = 25
MAX_GRAPH_DEPTH = 2
API_TIMEOUT = 10


# ==========================================================
# SESSION STATE
# ==========================================================

if "investigation_report_id" not in st.session_state:
    st.session_state.investigation_report_id = None

if "investigation_result" not in st.session_state:
    st.session_state.investigation_result = None


def select_connected_report(report_id):
    st.session_state.investigation_report_id = report_id
    st.session_state.investigation_result = None


# ==========================================================
# DATABASE
# ==========================================================

def get_dashboard_data():

    connection = sqlite3.connect(DB_PATH)

    try:
        return pd.read_sql_query(
            """
            SELECT
                s.id,
                s.submission_type,
                s.content_type,
                s.title,
                s.content,
                CASE
                    WHEN EXISTS (
                        SELECT 1
                        FROM analyses a
                        WHERE a.submission_id = s.id
                    )
                    THEN 'analyzed'
                    ELSE s.status
                END AS status,
                s.created_at,
                a.prediction,
                a.risk_score,
                a.risk_level,
                a.explanation
            FROM submissions s
            LEFT JOIN analyses a
                ON a.id = (
                    SELECT a2.id
                    FROM analyses a2
                    WHERE a2.submission_id = s.id
                    ORDER BY a2.id DESC
                    LIMIT 1
                )
            ORDER BY s.id DESC
            """,
            connection
        )

    finally:
        connection.close()


# ==========================================================
# API FUNCTIONS
# ==========================================================

def fetch_report(report_id):

    response = requests.get(
        f"{API_BASE_URL}/api/reports/{report_id}",
        timeout=API_TIMEOUT
    )

    response.raise_for_status()

    return response.json()


# ==========================================================
# MULTI-LEVEL INVESTIGATION GRAPH
# ==========================================================

def build_investigation_network(start_report_id, max_depth=2):

    graph = nx.Graph()

    visited_reports = set()
    report_data = {}

    queue = deque([(start_report_id, 0)])

    while queue and len(visited_reports) < MAX_GRAPH_REPORTS:

        report_id, depth = queue.popleft()

        if report_id in visited_reports:
            continue

        visited_reports.add(report_id)

        try:
            report = fetch_report(report_id)

        except requests.RequestException as error:
            st.warning(
                f"Could not retrieve report #{report_id}: {error}"
            )
            continue

        report_data[report_id] = report

        report_node = f"Report {report_id}"

        graph.add_node(
            report_node,
            node_type="current" if depth == 0 else "related",
            report_id=report_id,
            depth=depth
        )

        # Add indicator nodes

        for indicator in report.get("indicators", []):

            indicator_id = indicator["id"]
            indicator_node = f"Indicator {indicator_id}"

            indicator_label = (
                indicator.get("display_value")
                or indicator.get("normalized_value")
                or indicator_node
            )

            graph.add_node(
                indicator_node,
                node_type="indicator",
                label=indicator_label,
                indicator_type=indicator.get(
                    "indicator_type", "unknown"
                )
            )

            graph.add_edge(
                report_node,
                indicator_node,
                relationship="contains_indicator"
            )

        # Discover connected reports

        if depth < max_depth:

            for relationship in report.get("relationships", []):

                source_id = relationship.get(
                    "source_submission_id"
                )

                target_id = relationship.get(
                    "target_submission_id"
                )

                if source_id == report_id:
                    connected_id = target_id

                elif target_id == report_id:
                    connected_id = source_id

                else:
                    continue

                if connected_id is None:
                    continue

                if (
                    connected_id not in visited_reports
                    and len(visited_reports) + len(queue)
                    < MAX_GRAPH_REPORTS
                ):
                    queue.append((connected_id, depth + 1))

    # Connect reports through shared indicators

    for report_id, report in report_data.items():

        for relationship in report.get("relationships", []):

            source_id = relationship.get(
                "source_submission_id"
            )

            target_id = relationship.get(
                "target_submission_id"
            )

            if (
                source_id not in report_data
                or target_id not in report_data
            ):
                continue

            source_node = f"Report {source_id}"
            target_node = f"Report {target_id}"

            source_indicators = {
                item["id"]
                for item in report_data[source_id].get(
                    "indicators", []
                )
            }

            target_indicators = {
                item["id"]
                for item in report_data[target_id].get(
                    "indicators", []
                )
            }

            shared_indicators = (
                source_indicators & target_indicators
            )

            if shared_indicators:

                for indicator_id in shared_indicators:

                    indicator_node = f"Indicator {indicator_id}"

                    if graph.has_node(indicator_node):

                        graph.add_edge(
                            source_node,
                            indicator_node,
                            relationship="shared_indicator"
                        )

                        graph.add_edge(
                            target_node,
                            indicator_node,
                            relationship="shared_indicator"
                        )

            elif (
                graph.has_node(source_node)
                and graph.has_node(target_node)
            ):

                graph.add_edge(
                    source_node,
                    target_node,
                    relationship=relationship.get(
                        "relationship_type", "related"
                    )
                )

    return graph, report_data


# ==========================================================
# GRAPH VISUALIZATION
# ==========================================================

def display_investigation_graph(graph):

    if graph.number_of_nodes() <= 1:
        st.info("No connected reports or indicators found.")
        return

    positions = nx.spring_layout(
        graph,
        seed=42,
        k=1.2
    )

    edge_x = []
    edge_y = []

    for source, target in graph.edges():

        x0, y0 = positions[source]
        x1, y1 = positions[target]

        edge_x.extend([x0, x1, None])
        edge_y.extend([y0, y1, None])

    fig = go.Figure()

    fig.add_trace(
        go.Scatter(
            x=edge_x,
            y=edge_y,
            mode="lines",
            line=dict(
                width=2,
                color="#64748b"
            ),
            hoverinfo="none",
            name="Connections"
        )
    )

    node_styles = {
        "current": {"color": "#ef4444", "size": 36},
        "related": {"color": "#3b82f6", "size": 28},
        "indicator": {"color": "#22c55e", "size": 24}
    }

    for node_type, style in node_styles.items():

        nodes = [
            node
            for node, attributes in graph.nodes(data=True)
            if attributes.get("node_type") == node_type
        ]

        if not nodes:
            continue

        fig.add_trace(
            go.Scatter(
                x=[positions[node][0] for node in nodes],
                y=[positions[node][1] for node in nodes],
                mode="markers+text",
                text=nodes,
                textposition="bottom center",
                customdata=[
                    graph.nodes[node].get("label", node)
                    for node in nodes
                ],
                hovertemplate=(
                    "<b>%{text}</b><br>"
                    "%{customdata}<extra></extra>"
                ),
                marker=dict(
                    size=style["size"],
                    color=style["color"],
                    line=dict(width=2, color="white")
                ),
                name=node_type.title()
            )
        )

    fig.update_layout(
        title="ScamShield Investigation Network",
        height=620,
        showlegend=True,
        paper_bgcolor="#111111",
        plot_bgcolor="#111111",
        font=dict(color="white"),
        hovermode="closest",
        xaxis=dict(
            showgrid=False,
            zeroline=False,
            showticklabels=False
        ),
        yaxis=dict(
            showgrid=False,
            zeroline=False,
            showticklabels=False
        ),
        margin=dict(l=20, r=20, t=60, b=20)
    )

    st.plotly_chart(
        fig,
        use_container_width=True
    )

    st.caption(
        "🔴 Selected Report | "
        "🔵 Related Reports | "
        "🟢 Extracted Indicators"
    )


# ==========================================================
# HEADER
# ==========================================================

st.title("🛡️ ScamShield AI")

st.subheader(
    "AI-Powered Scam Detection, Investigation & Persistent Hindsight Memory"
)

st.caption(
    "Monitor suspicious messages, emails and URLs using machine learning, "
    "Groq agentic reasoning, and Vectorize Hindsight long-term memory."
)

tab_dashboard, tab_memory_bank = st.tabs(
    ["📊 Threat Dashboard & Investigation", "🧠 Live Memory Bank & Learning Timeline"]
)

with tab_memory_bank:
    dashboard_bank_id = st.selectbox(
        "Select Memory Bank",
        ["scamshield-prod", "scamshield-blank-demo"],
        key="dashboard_memory_bank_select",
    )
    render_live_memory_bank_tab(
        bank_id=dashboard_bank_id,
        api_base=API_BASE_URL,
        key_prefix="dashboard_memory_tab",
    )

with tab_dashboard:
    st.divider()


    # ==========================================================
    # LOAD DATABASE
    # ==========================================================

    try:
        df = get_dashboard_data()

    except Exception as error:
        st.error(f"Database error: {error}")
        st.stop()

    if df.empty:
        st.info("No submissions found. Analyse a message or URL first.")
        st.stop()

    df["risk_score"] = pd.to_numeric(
        df["risk_score"],
        errors="coerce"
    )

    analysed = df[df["risk_score"].notna()].copy()
    pending = df[df["risk_score"].isna()].copy()


    # ==========================================================
    # KPI METRICS
    # ==========================================================

    total_reports = len(df)
    total_analyses = len(analysed)
    pending_count = len(pending)

    spam_count = (
        analysed["prediction"].astype(str).str.lower()
        .eq("spam").sum()
    )

    high_risk_count = (
        analysed["risk_level"].astype(str).str.lower()
        .eq("high").sum()
    )

    average_risk = (
        round(analysed["risk_score"].mean(), 1)
        if not analysed.empty else 0
    )

    c1, c2, c3 = st.columns(3)
    c4, c5, c6 = st.columns(3)

    c1.metric("Total Reports", total_reports)
    c2.metric("Analyzed Reports", total_analyses)
    c3.metric("Pending Reports", pending_count)

    c4.metric("Spam Predictions", int(spam_count))
    c5.metric("High-Risk Reports", int(high_risk_count))
    c6.metric("Average Risk Score", average_risk)

    st.divider()

    # Submission source metrics
    community_count = (
        df["submission_type"]
        .eq("community_report")
        .sum()
    )

    individual_count = (
        df["submission_type"]
        .eq("individual_message")
        .sum()
    )

    community_pending_count = (
        df["submission_type"].eq("community_report")
        & df["risk_score"].isna()
    ).sum()

    source1, source2, source3 = st.columns(3)

    source1.metric("Community Reports", int(community_count))
    source2.metric("Individual Analyses", int(individual_count))
    source3.metric("Community Reports Pending", int(community_pending_count))

    st.divider()


    # ==========================================================
    # CHARTS
    # ==========================================================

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
                title="Analyzed Reports by Risk Level"
            )

            st.plotly_chart(fig, use_container_width=True)

        else:
            st.info("No completed analyses available.")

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


    # ==========================================================
    # SEARCH AND FILTERS
    # ==========================================================

    st.subheader("🔎 Search and Filter Reports")

    search_col, type_col, risk_col, source_col = st.columns(4)

    with search_col:

        search_text = st.text_input(
            "Search report content",
            placeholder="Enter a keyword or URL"
        )

    with type_col:

        selected_type = st.selectbox(
            "Content Type",
            ["All", "sms", "email", "url"]
        )

    with risk_col:

        selected_risk = st.selectbox(
            "Risk Level",
            ["All", "high", "medium", "low", "pending"]
        )

    with source_col:

        selected_source = st.selectbox(
            "Submission Source",
            [
                "All",
                "Community Reports",
                "Individual Analyses"
            ]
        )

    filtered = df.copy()

    if search_text:

        filtered = filtered[
            filtered["content"].astype(str).str.contains(
                search_text,
                case=False,
                na=False
            )
        ]

    if selected_type != "All":

        filtered = filtered[
            filtered["content_type"] == selected_type
        ]

    if selected_risk == "pending":

        filtered = filtered[
            filtered["risk_score"].isna()
        ]

    elif selected_risk != "All":

        filtered = filtered[
            filtered["risk_level"].astype(str).str.lower()
            == selected_risk
        ]

    if selected_source == "Community Reports":
        filtered = filtered[
            filtered["submission_type"] == "community_report"
        ]

    elif selected_source == "Individual Analyses":
        filtered = filtered[
            filtered["submission_type"] == "individual_message"
        ]


    # ==========================================================
    # RECENT REPORTS
    # ==========================================================

    st.subheader("🕵️ Recent Reports")

    if not filtered.empty:

        display_df = filtered[
            [
                "id",
                "title",
                "submission_type",
                "content_type",
                "status",
                "prediction",
                "risk_score",
                "risk_level",
                "created_at"
            ]
        ].copy()

        display_df["title"] = display_df["title"].fillna("Untitled")

        display_df.columns = [
            "Report ID",
            "Title",
            "Source",
            "Type",
            "Status",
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
        st.info("No reports match your filters.")

    st.divider()


    # ==========================================================
    # HIGH-RISK INVESTIGATIONS
    # ==========================================================

    st.subheader("🚨 High-Risk Investigations")

    high_risk = analysed[
        analysed["risk_level"].astype(str).str.lower() == "high"
    ]

    if not high_risk.empty:

        for _, record in high_risk.iterrows():

            with st.expander(
                f"Report #{record['id']} — "
                f"{str(record['content_type']).upper()}"
            ):

                st.write("**Submitted Content:**")
                st.write(record["content"])

                st.write("**Risk Score:**", record["risk_score"])
                st.write("**Risk Level:**", record["risk_level"])
                st.write("**ML Prediction:**", record["prediction"])
                st.write("**Explanation:**", record["explanation"])

    else:
        st.success("No high-risk reports found.")

    st.divider()


    # ==========================================================
    # PENDING REPORTS
    # ==========================================================

    st.subheader("⏳ Pending Reports")

    if not pending.empty:

        pending_display = pending[
            ["id", "content_type", "content", "created_at"]
        ].copy()

        pending_display.columns = [
            "Report ID", "Type", "Content", "Date"
        ]

        st.dataframe(
            pending_display,
            use_container_width=True,
            hide_index=True
        )

    else:
        st.success("No pending reports.")

    st.divider()


    # ==========================================================
    # REPORT INVESTIGATION CENTER
    # ==========================================================

    st.title("🔍 Report Investigation Center")

    st.caption(
        "Investigate reports, indicators and multi-level connections."
    )

    report_ids = sorted(
        df["id"].dropna().astype(int).unique().tolist(),
        reverse=True
    )

    if (
        st.session_state.investigation_report_id
        not in report_ids
    ):
        st.session_state.investigation_report_id = report_ids[0]

    selected_report_id = st.selectbox(
        "Select Report ID",
        report_ids,
        key="investigation_report_id"
    )

    selected_depth = st.slider(
        "Investigation depth",
        min_value=1,
        max_value=MAX_GRAPH_DEPTH,
        value=MAX_GRAPH_DEPTH
    )


    # ==========================================================
    # INVESTIGATE BUTTON
    # ==========================================================

    if st.button(
        "🔍 Investigate Report",
        type="primary"
    ):

        st.session_state.investigation_result = None

        try:

            with st.spinner(
                "Investigating report and expanding network..."
            ):

                report = fetch_report(selected_report_id)

                graph, expanded_reports = build_investigation_network(
                    selected_report_id,
                    selected_depth
                )

                st.session_state.investigation_result = {
                    "report": report,
                    "graph": graph,
                    "expanded_reports": expanded_reports,
                    "depth": selected_depth
                }

        except requests.exceptions.ConnectionError:

            st.error(
                "Cannot connect to FastAPI. Start the backend first."
            )

        except requests.exceptions.Timeout:

            st.error(
                "The API request timed out. Please try again."
            )

        except requests.exceptions.HTTPError as error:

            st.error(f"API returned an error: {error}")

        except Exception as error:

            st.error(f"Investigation error: {error}")


    # ==========================================================
    # DISPLAY INVESTIGATION RESULTS
    # ==========================================================

    result = st.session_state.investigation_result

    if result:

        report = result["report"]
        graph = result["graph"]
        expanded_reports = result["expanded_reports"]

        st.success(
            f"Report #{report['id']} retrieved successfully."
        )

        # ------------------------------------------------------
        # REPORT OVERVIEW
        # ------------------------------------------------------

        st.subheader("📋 Report Overview")

        col1, col2, col3 = st.columns(3)

        col1.metric(
            "Risk Score",
            report.get("risk_score")
            if report.get("risk_score") is not None
            else "Pending"
        )

        col2.metric(
            "Risk Level",
            str(report.get("risk_level") or "Pending").upper()
        )

        col3.metric(
            "ML Prediction",
            str(report.get("prediction") or "Pending").upper()
        )

        st.write("**Report ID:**", report["id"])
        st.write("**Content Type:**", report["content_type"])
        st.write("**Status:**", report["status"])

        st.write("**Submitted Content:**")

        st.code(
            report.get("content") or "No content available"
        )

        st.write("**Risk Explanation:**")

        st.info(
            report.get("explanation")
            or "No analysis explanation available."
        )

        # ------------------------------------------------------
        # EXTRACTED INDICATORS
        # ------------------------------------------------------

        st.subheader("🔗 Extracted Indicators")

        indicators = report.get("indicators", [])

        if indicators:

            st.dataframe(
                pd.DataFrame(indicators),
                use_container_width=True,
                hide_index=True
            )

        else:
            st.info("No indicators extracted.")

        # ------------------------------------------------------
        # RELATED REPORTS
        # ------------------------------------------------------

        st.subheader("🌐 Directly Related Reports")

        relationships = report.get("relationships", [])

        if relationships:

            st.dataframe(
                pd.DataFrame(relationships),
                use_container_width=True,
                hide_index=True
            )

        else:
            st.info("No direct relationships found.")

        # ------------------------------------------------------
        # INVESTIGATION GRAPH
        # ------------------------------------------------------

        st.divider()

        st.subheader("🕸️ Multi-Level Investigation Graph")

        report_nodes = [
            node
            for node, data in graph.nodes(data=True)
            if data.get("node_type") in ["current", "related"]
        ]

        indicator_nodes = [
            node
            for node, data in graph.nodes(data=True)
            if data.get("node_type") == "indicator"
        ]

        metric1, metric2, metric3 = st.columns(3)

        metric1.metric("Reports Discovered", len(report_nodes))
        metric2.metric("Indicators Found", len(indicator_nodes))
        metric3.metric("Connections", graph.number_of_edges())

        display_investigation_graph(graph)

        # ------------------------------------------------------
        # EXPANDED REPORTS AND CLICKABLE NAVIGATION
        # ------------------------------------------------------

        st.subheader("📂 Expanded Investigation Reports")

        for report_id, expanded_report in expanded_reports.items():

            if report_id == report["id"]:
                continue

            risk = str(
                expanded_report.get("risk_level") or "pending"
            ).lower()

            risk_icon = {
                "high": "🔴",
                "medium": "🟠",
                "low": "🟢"
            }.get(risk, "⚪")

            with st.expander(
                f"{risk_icon} Report #{report_id} — "
                f"{str(expanded_report.get('content_type', 'unknown')).upper()}"
            ):

                st.write(
                    "**Content:**",
                    expanded_report.get("content")
                )

                st.write(
                    "**Risk Level:**",
                    expanded_report.get("risk_level") or "Pending"
                )

                st.write(
                    "**Risk Score:**",
                    expanded_report.get("risk_score")
                )

                st.write(
                    "**Prediction:**",
                    expanded_report.get("prediction")
                )

                expanded_indicators = expanded_report.get(
                    "indicators", []
                )

                if expanded_indicators:

                    st.write("**Extracted Indicators:**")

                    for indicator in expanded_indicators:

                        st.write(
                            f"- {indicator.get('indicator_type')}: "
                            f"{indicator.get('display_value')}"
                        )

                st.button(
                    f"🔍 Investigate Report #{report_id}",
                    key=f"investigate_connected_{report_id}",
                    on_click=select_connected_report,
                    args=(report_id,)
                )

        # ------------------------------------------------------
        # INVESTIGATION SUMMARY
        # ------------------------------------------------------

        st.divider()

        st.subheader("📊 Investigation Summary")

        st.write(f"Starting report: **#{report['id']}**")
        st.write(f"Reports discovered: **{len(report_nodes)}**")
        st.write(f"Indicators discovered: **{len(indicator_nodes)}**")
        st.write(f"Investigation depth: **{result['depth']}**")

        st.caption(
            "Shared indicators show technical connections, "
            "not proof of common ownership or criminal activity."
        )

        # ------------------------------------------------------
        # PDF INVESTIGATION REPORT EXPORT
        # ------------------------------------------------------

        st.divider()

        st.subheader("📄 Export Investigation Report")

        try:

            pdf_bytes = create_investigation_pdf(
                report=report,
                graph=graph,
                expanded_reports=expanded_reports,
                depth=result["depth"]
            )

            st.download_button(
                label="📄 Download Investigation Report (PDF)",
                data=pdf_bytes,
                file_name=f"ScamShield_Report_{report['id']}.pdf",
                mime="application/pdf",
                type="primary",
                key=f"download_pdf_{report['id']}"
            )

            st.success(
                "Investigation PDF is ready to download."
            )

        except Exception as error:

            st.error(
                f"Could not generate PDF: {error}"
            )


    # ==========================================================
    # FOOTER
    # ==========================================================

    st.divider()

    st.caption("🛡️ ScamShield AI")

    st.caption(
        "Risk scores are heuristic indicators, not proof of fraud."
    )
