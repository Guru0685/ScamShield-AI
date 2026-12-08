
# ==========================================================
# SCAMSHIELD AI - SCAM NETWORK INTELLIGENCE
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
import networkx as nx
import plotly.graph_objects as go

from backend.database import get_connection


# ----------------------------------------------------------
# 3. PAGE CONFIGURATION
# ----------------------------------------------------------

st.set_page_config(
    page_title="Scam Network | ScamShield AI",
    page_icon="🕸️",
    layout="wide"
)

st.title("🕸️ Scam Network Intelligence")

st.caption(
    "Explore reports connected by shared indicators or recorded relationships. "
    "Connections are investigative leads, not proof of common ownership."
)

st.divider()


# ----------------------------------------------------------
# 4. LOAD DATABASE DATA
# ----------------------------------------------------------

@st.cache_data(ttl=10)
def load_network_data():

    connection = get_connection()

    try:

        submissions = pd.read_sql_query(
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
                        FROM analyses ax
                        WHERE ax.submission_id = s.id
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

        indicators = pd.read_sql_query(
            """
            SELECT
                si.submission_id,
                i.id AS indicator_id,
                i.indicator_type,
                i.normalized_value,
                i.display_value
            FROM submission_indicators si
            JOIN indicators i
                ON si.indicator_id = i.id
            ORDER BY si.submission_id DESC
            """,
            connection
        )

        relationships = pd.read_sql_query(
            """
            SELECT
                id,
                source_submission_id,
                target_submission_id,
                relationship_type,
                evidence_summary,
                created_at
            FROM relationships
            ORDER BY id DESC
            """,
            connection
        )

        return submissions, indicators, relationships

    finally:
        connection.close()


# ----------------------------------------------------------
# 5. BUILD NETWORK GRAPH
# ----------------------------------------------------------

def create_network_graph(indicators, relationships=None, selected_report=None):

    graph = nx.Graph()

    if indicators.empty and (relationships is None or relationships.empty):
        return None, []

    # Add report and indicator nodes.

    for _, row in indicators.iterrows():

        report_id = int(row["submission_id"])
        indicator_id = int(row["indicator_id"])

        report_node = f"report_{report_id}"
        indicator_node = f"indicator_{indicator_id}"

        graph.add_node(
            report_node,
            node_type="report",
            label=f"Report #{report_id}",
            details=f"Submission ID: {report_id}"
        )

        graph.add_node(
            indicator_node,
            node_type=row["indicator_type"],
            label=row["display_value"],
            details=(
                f"Type: {row['indicator_type']}<br>"
                f"Value: {row['display_value']}<br>"
                f"Normalized: {row['normalized_value']}"
            )
        )

        graph.add_edge(
            report_node,
            indicator_node,
            relationship="shared_indicator"
        )

    # Add explicitly recorded report-to-report relationships.
    if relationships is not None and not relationships.empty:
        for _, relationship in relationships.iterrows():
            source_id = int(relationship["source_submission_id"])
            target_id = int(relationship["target_submission_id"])

            source_node = f"report_{source_id}"
            target_node = f"report_{target_id}"

            for report_id, report_node in (
                (source_id, source_node),
                (target_id, target_node)
            ):
                if not graph.has_node(report_node):
                    graph.add_node(
                        report_node,
                        node_type="report",
                        label=f"Report #{report_id}",
                        details=f"Submission ID: {report_id}"
                    )

            graph.add_edge(
                source_node,
                target_node,
                relationship=relationship.get(
                    "relationship_type", "recorded_relationship"
                ),
                evidence=relationship.get("evidence_summary") or ""
            )

    # Find connected groups containing multiple reports.

    connected_components = [
        component
        for component in nx.connected_components(graph)
        if sum(
            1
            for node in component
            if graph.nodes[node]["node_type"] == "report"
        ) >= 2
    ]

    if not connected_components:
        return None, []

    connected_nodes = set().union(*connected_components)

    connected_graph = graph.subgraph(
        connected_nodes
    ).copy()

    positions = nx.spring_layout(
        connected_graph,
        seed=42,
        k=1.2,
        iterations=100
    )

    # Build edges.

    edge_x = []
    edge_y = []

    for source, target in connected_graph.edges():

        x0, y0 = positions[source]
        x1, y1 = positions[target]

        edge_x.extend([x0, x1, None])
        edge_y.extend([y0, y1, None])

    edge_trace = go.Scatter(
        x=edge_x,
        y=edge_y,
        mode="lines",
        line=dict(
            width=2,
            color="#7C8798"
        ),
        hoverinfo="none",
        showlegend=False
    )

    # Node colors and sizes.

    node_categories = {
        "report": {
            "color": "#3B82F6",
            "size": 30
        }
    }

    # Include every indicator type found in the database.
    indicator_palette = [
        "#F59E0B", "#10B981", "#A78BFA", "#EF4444",
        "#06B6D4", "#EC4899", "#84CC16", "#F97316",
        "#8B5CF6", "#14B8A6"
    ]

    observed_categories = sorted({
        connected_graph.nodes[node].get("node_type", "indicator")
        for node in connected_graph.nodes()
        if connected_graph.nodes[node].get("node_type") != "report"
    })

    for index, category in enumerate(observed_categories):
        node_categories[category] = {
            "color": indicator_palette[index % len(indicator_palette)],
            "size": 25
        }

    node_traces = []

    for category, style in node_categories.items():

        category_nodes = [
            node
            for node in connected_graph.nodes()
            if connected_graph.nodes[node]["node_type"] == category
        ]

        if not category_nodes:
            continue

        x_values = [
            positions[node][0]
            for node in category_nodes
        ]

        y_values = [
            positions[node][1]
            for node in category_nodes
        ]

        labels = [
            connected_graph.nodes[node]["label"]
            for node in category_nodes
        ]

        hover_text = [
            connected_graph.nodes[node]["details"]
            for node in category_nodes
        ]

        display_labels = [
            label if len(label) <= 28 else label[:25] + "..."
            for label in labels
        ]

        marker_sizes = []
        marker_colors = []

        for node in category_nodes:

            if (
                category == "report"
                and selected_report is not None
                and node == f"report_{selected_report}"
            ):
                marker_sizes.append(43)
                marker_colors.append("#EF4444")
            else:
                marker_sizes.append(style["size"])
                marker_colors.append(style["color"])

        node_trace = go.Scatter(
            x=x_values,
            y=y_values,
            mode="markers+text",
            text=display_labels,
            textposition="bottom center",
            textfont=dict(size=11),
            hovertext=hover_text,
            hovertemplate="%{hovertext}<extra></extra>",
            marker=dict(
                size=marker_sizes,
                color=marker_colors,
                line=dict(
                    width=2,
                    color="white"
                )
            ),
            name=category.capitalize()
        )

        node_traces.append(node_trace)

    figure = go.Figure(
        data=[edge_trace] + node_traces
    )

    figure.update_layout(
        title="Connected Scam Reports and Shared Indicators",
        showlegend=True,
        hovermode="closest",
        height=650,
        margin=dict(
            b=40,
            l=20,
            r=20,
            t=70
        ),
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
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=1.02,
            xanchor="left",
            x=0
        )
    )

    return figure, connected_components


# ----------------------------------------------------------
# 6. LOAD DATA
# ----------------------------------------------------------

try:

    refresh_col, _ = st.columns([1, 5])
    with refresh_col:
        if st.button("🔄 Refresh Network Data"):
            load_network_data.clear()
            st.rerun()

    submissions, indicators, relationships = load_network_data()

    # ------------------------------------------------------
    # 7. DASHBOARD METRICS
    # ------------------------------------------------------

    total_reports = len(submissions)

    total_indicator_records = len(indicators)

    unique_indicators = (
        indicators[
            ["indicator_type", "normalized_value"]
        ].drop_duplicates().shape[0]
        if not indicators.empty else 0
    )

    total_relationships = len(relationships)

    connected_report_ids = set()

    if not indicators.empty:

        indicator_counts = (
            indicators.groupby(
                ["indicator_type", "normalized_value"]
            )["submission_id"]
            .nunique()
        )

        shared_keys = indicator_counts[
            indicator_counts >= 2
        ].index

        for indicator_type, normalized_value in shared_keys:

            matching_reports = indicators[
                (indicators["indicator_type"] == indicator_type)
                &
                (indicators["normalized_value"] == normalized_value)
            ]["submission_id"].tolist()

            connected_report_ids.update(
                int(report_id)
                for report_id in matching_reports
            )

    community_reports = (
        submissions["submission_type"].eq("community_report").sum()
        if "submission_type" in submissions.columns else 0
    )

    col1, col2, col3, col4, col5 = st.columns(5)

    col1.metric(
        "Total Reports",
        total_reports
    )

    col2.metric(
        "Unique Indicators",
        unique_indicators
    )

    col3.metric(
        "Connected Reports",
        len(connected_report_ids)
    )

    col4.metric(
        "Relationships",
        total_relationships
    )

    col5.metric(
        "Community Reports",
        int(community_reports)
    )

    st.divider()


    # ------------------------------------------------------
    # 8. INDICATOR RECORDS
    # ------------------------------------------------------

    st.subheader("🔎 Suspicious Indicator Records")

    if indicators.empty:

        st.info("No indicators have been extracted yet.")

    else:

        st.dataframe(
            indicators[
                [
                    "submission_id",
                    "indicator_type",
                    "display_value",
                    "normalized_value"
                ]
            ],
            use_container_width=True,
            hide_index=True
        )

    st.divider()


    # ------------------------------------------------------
    # 9. REPORT INVESTIGATION
    # ------------------------------------------------------

    st.subheader("🕵️ Report Investigation")

    if submissions.empty:

        st.info("No reports are available for investigation.")

    else:

        report_options = submissions["id"].astype(int).tolist()

        selected_report = st.selectbox(
            "Select a report to investigate",
            options=report_options,
            format_func=lambda report_id: (
                f"Report #{report_id} — "
                f"{submissions.loc[submissions['id'] == report_id, 'content_type'].iloc[0]}"
                + (
                    f" — {str(submissions.loc[submissions['id'] == report_id, 'title'].iloc[0])[:45]}"
                    if pd.notna(submissions.loc[submissions['id'] == report_id, 'title'].iloc[0])
                    else ""
                )
            )
        )

        selected_data = submissions[
            submissions["id"] == selected_report
        ].iloc[0]

        st.markdown(
            f"### Report #{selected_report}"
        )

        # Original message.

        st.markdown("**Original submitted content**")

        st.text_area(
            "Message content",
            value=str(selected_data["content"] or ""),
            height=120,
            disabled=True,
            label_visibility="collapsed"
        )

        # Analysis information.

        metric1, metric2, metric3 = st.columns(3)

        prediction = selected_data["prediction"]
        risk_score = selected_data["risk_score"]
        risk_level = selected_data["risk_level"]

        metric1.metric(
            "ML Prediction",
            str(prediction).upper()
            if pd.notna(prediction) else "Not analyzed"
        )

        metric2.metric(
            "Risk Score",
            (
                f"{float(risk_score):.0f}/100"
                if pd.notna(risk_score)
                else "Not available"
            )
        )

        metric3.metric(
            "Risk Level",
            str(risk_level).upper()
            if pd.notna(risk_level) else "Not analyzed"
        )

        st.write("**Analysis explanation**")

        st.write(
            selected_data["explanation"]
            if pd.notna(selected_data["explanation"])
            else "No analysis explanation available."
        )

        # Extracted indicators for selected report.

        st.markdown("### Extracted Indicators")

        selected_indicators = indicators[
            indicators["submission_id"] == selected_report
        ]

        if selected_indicators.empty:

            st.info(
                "No indicators were extracted from this report."
            )

        else:

            st.dataframe(
                selected_indicators[
                    [
                        "indicator_type",
                        "display_value",
                        "normalized_value"
                    ]
                ],
                use_container_width=True,
                hide_index=True
            )

        # Find other reports sharing the selected indicators.

        st.markdown("### 🔗 Related Reports")

        related_report_ids = set()

        if not selected_indicators.empty:

            selected_keys = set(
                zip(
                    selected_indicators["indicator_type"],
                    selected_indicators["normalized_value"]
                )
            )

            for indicator_type, normalized_value in selected_keys:

                matching = indicators[
                    (indicators["indicator_type"] == indicator_type)
                    &
                    (indicators["normalized_value"] == normalized_value)
                ]

                related_report_ids.update(
                    int(report_id)
                    for report_id in matching["submission_id"].tolist()
                    if int(report_id) != int(selected_report)
                )

        if not related_report_ids:

            st.info(
                "No other reports currently share indicators "
                "with this report."
            )

        else:

            related_reports = submissions[
                submissions["id"].isin(related_report_ids)
            ]

            for _, related in related_reports.iterrows():

                shared_rows = indicators.merge(
                    selected_indicators[
                        ["indicator_type", "normalized_value"]
                    ],
                    on=["indicator_type", "normalized_value"],
                    how="inner"
                )

                shared_rows = shared_rows[
                    shared_rows["submission_id"] == related["id"]
                ]

                with st.expander(
                    f"Report #{int(related['id'])} — "
                    f"{len(shared_rows)} shared indicators"
                ):

                    st.write("**Original content:**")

                    st.write(
                        related["content"]
                        if pd.notna(related["content"])
                        else "No content available."
                    )

                    st.write("**Shared indicator evidence:**")

                    for _, shared in shared_rows.iterrows():

                        st.write(
                            f"- {shared['indicator_type'].upper()}: "
                            f"{shared['display_value']}"
                        )

                    st.write(
                        f"**Risk level:** "
                        f"{related['risk_level']}"
                    )

    st.divider()


    # ------------------------------------------------------
    # 10. INTERACTIVE SCAM NETWORK GRAPH
    # ------------------------------------------------------

    st.subheader("🌐 Interactive Scam Network")

    graph_figure, graph_components = create_network_graph(
        indicators,
        relationships,
        selected_report if not submissions.empty else None
    )

    if graph_figure is None:

        st.info(
            "No shared indicators connecting multiple reports "
            "were found yet."
        )

    else:

        st.plotly_chart(
            graph_figure,
            use_container_width=True
        )

        st.caption(
            "Blue = Reports | Other node colors = indicator types "
            "detected in your database | Red = currently selected report. "
            "Edges represent shared indicators or recorded relationships."
        )

        st.info(
            "Select a report in the investigation panel above "
            "to highlight it in the graph."
        )

    st.divider()


    # ------------------------------------------------------
    # 11. RELATIONSHIP EVIDENCE
    # ------------------------------------------------------

    st.subheader("🔗 Relationship Evidence")

    if relationships.empty:

        st.info("No report relationships have been recorded yet.")

    else:

        st.dataframe(
            relationships[
                [
                    "source_submission_id",
                    "target_submission_id",
                    "relationship_type",
                    "evidence_summary",
                    "created_at"
                ]
            ],
            use_container_width=True,
            hide_index=True
        )

    st.divider()


    # ------------------------------------------------------
    # 12. SUBMISSION HISTORY
    # ------------------------------------------------------

    st.subheader("📊 Submission History")

    if submissions.empty:

        st.info("No submissions are available.")

    else:

        st.dataframe(
            submissions[
                [
                    "id",
                    "submission_type",
                    "content_type",
                    "title",
                    "status",
                    "prediction",
                    "risk_score",
                    "risk_level",
                    "created_at"
                ]
            ],
            use_container_width=True,
            hide_index=True
        )


# ----------------------------------------------------------
# 13. ERROR HANDLING
# ----------------------------------------------------------

except Exception as error:

    st.error(
        f"Could not load Scam Network data: {error}"
    )

    st.exception(error)

    st.info(
        "Check the database tables and verify that "
        "Streamlit, NetworkX, Pandas and Plotly are installed."
    )


# ----------------------------------------------------------
# 14. FOOTER
# ----------------------------------------------------------

st.divider()

st.caption(
    "ScamShield AI | Shared indicators show possible connections, "
    "not proof that reports belong to the same attacker."
)
