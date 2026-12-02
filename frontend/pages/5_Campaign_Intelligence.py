
# ==========================================================
# SCAMSHIELD AI - CAMPAIGN INTELLIGENCE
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

from backend.database import get_connection


# ----------------------------------------------------------
# 3. PAGE CONFIGURATION
# ----------------------------------------------------------

st.set_page_config(
    page_title="Campaign Intelligence | ScamShield AI",
    page_icon="🎯",
    layout="wide"
)

st.title("🎯 Scam Campaign Intelligence")

st.caption(
    "Automatically identify possible scam campaigns "
    "using shared URLs, phone numbers and email addresses."
)

st.divider()


# ----------------------------------------------------------
# 4. LOAD DATABASE DATA
# ----------------------------------------------------------

@st.cache_data(ttl=10)
def load_campaign_data():

    connection = get_connection()

    try:

        # Load submissions and their analysis results.

        reports = pd.read_sql_query(
            """
            SELECT
                s.id,
                s.submission_type,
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

        # IMPORTANT:
        # The indicators table primary key is i.id.
        # submission_indicators.indicator_id references i.id.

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

        return reports, indicators

    finally:
        connection.close()


# ----------------------------------------------------------
# 5. CAMPAIGN DETECTION ENGINE
# ----------------------------------------------------------

def detect_campaigns(reports, indicators):

    graph = nx.Graph()

    # Add report nodes.

    for report_id in reports["id"].tolist():

        graph.add_node(
            f"report_{int(report_id)}",
            node_type="report"
        )

    # Add indicator nodes and connections.

    for _, row in indicators.iterrows():

        report_node = (
            f"report_{int(row['submission_id'])}"
        )

        indicator_node = (
            f"{row['indicator_type']}:"
            f"{row['normalized_value']}"
        )

        graph.add_node(
            indicator_node,
            node_type="indicator"
        )

        graph.add_edge(
            report_node,
            indicator_node
        )

    # Find connected components.

    connected_components = list(
        nx.connected_components(graph)
    )

    campaigns = []

    for component in connected_components:

        report_ids = sorted([
            int(node.replace("report_", ""))
            for node in component
            if node.startswith("report_")
        ])

        # A campaign requires at least two reports.

        if len(report_ids) < 2:
            continue

        campaign_indicators = indicators[
            indicators["submission_id"].isin(report_ids)
        ].copy()

        # Find indicators shared by multiple reports.

        shared_indicators = (
            campaign_indicators.groupby(
                ["indicator_type", "normalized_value"],
                as_index=False
            )
            .agg(
                display_value=("display_value", "first"),
                report_count=("submission_id", "nunique")
            )
        )

        shared_indicators = shared_indicators[
            shared_indicators["report_count"] >= 2
        ]

        if shared_indicators.empty:
            continue

        campaigns.append({
            "report_ids": report_ids,
            "shared_indicators": shared_indicators
        })

    # Stable ordering for campaign display.

    campaigns.sort(
        key=lambda campaign: campaign["report_ids"]
    )

    return campaigns


# ----------------------------------------------------------
# 6. LOAD DATA AND DETECT CAMPAIGNS
# ----------------------------------------------------------

try:

    reports, indicators = load_campaign_data()

    campaigns = detect_campaigns(
        reports,
        indicators
    )


    # ------------------------------------------------------
    # 7. DASHBOARD METRICS
    # ------------------------------------------------------

    total_reports = len(reports)

    total_indicators = len(indicators)

    unique_indicators = (
        indicators[
            ["indicator_type", "normalized_value"]
        ].drop_duplicates().shape[0]
        if not indicators.empty else 0
    )

    total_campaigns = len(campaigns)

    connected_report_ids = {
        report_id
        for campaign in campaigns
        for report_id in campaign["report_ids"]
    }

    total_connected_reports = len(
        connected_report_ids
    )

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Total Reports",
        total_reports
    )

    col2.metric(
        "Detected Campaigns",
        total_campaigns
    )

    col3.metric(
        "Connected Reports",
        total_connected_reports
    )

    col4.metric(
        "Unique Indicators",
        unique_indicators
    )

    st.divider()


    # ------------------------------------------------------
    # 8. CAMPAIGN DETECTION RESULTS
    # ------------------------------------------------------

    st.subheader("🔍 Detected Scam Campaigns")

    if not campaigns:

        st.info(
            "No possible scam campaigns detected yet. "
            "Campaigns appear when at least two reports "
            "share the same extracted indicator."
        )

    else:

        for index, campaign in enumerate(
            campaigns,
            start=1
        ):

            report_ids = campaign["report_ids"]

            shared_indicators = campaign[
                "shared_indicators"
            ]

            campaign_reports = reports[
                reports["id"].isin(report_ids)
            ].copy()

            analyzed_reports = campaign_reports.dropna(
                subset=["risk_score"]
            )

            if not analyzed_reports.empty:

                average_risk = analyzed_reports[
                    "risk_score"
                ].mean()

                highest_risk = analyzed_reports[
                    "risk_score"
                ].max()

            else:

                average_risk = None
                highest_risk = None

            with st.expander(
                f"Campaign #{index:03d} | "
                f"{len(report_ids)} Connected Reports",
                expanded=True
            ):

                st.markdown(
                    f"### 🎯 Possible Campaign #{index:03d}"
                )

                metric1, metric2, metric3 = st.columns(3)

                metric1.metric(
                    "Connected Reports",
                    len(report_ids)
                )

                metric2.metric(
                    "Shared Indicators",
                    len(shared_indicators)
                )

                metric3.metric(
                    "Average Risk Score",
                    (
                        f"{average_risk:.1f}/100"
                        if average_risk is not None
                        else "Unavailable"
                    )
                )

                if highest_risk is not None:

                    st.write(
                        f"**Highest individual report risk:** "
                        f"{highest_risk:.0f}/100"
                    )

                st.divider()

                # Shared evidence.

                st.markdown(
                    "#### 🔗 Shared Indicator Evidence"
                )

                st.dataframe(
                    shared_indicators[
                        [
                            "indicator_type",
                            "display_value",
                            "report_count"
                        ]
                    ],
                    use_container_width=True,
                    hide_index=True
                )

                # Connected report details.

                st.markdown(
                    "#### 📋 Connected Reports"
                )

                st.dataframe(
                    campaign_reports[
                        [
                            "id",
                            "content_type",
                            "prediction",
                            "risk_score",
                            "risk_level",
                            "created_at"
                        ]
                    ],
                    use_container_width=True,
                    hide_index=True
                )

                # Original report content.

                st.markdown(
                    "#### 📝 Original Report Messages"
                )

                for _, report in campaign_reports.iterrows():

                    with st.container(border=True):

                        st.write(
                            f"**Report #{int(report['id'])}**"
                        )

                        st.write(
                            report["content"]
                            if pd.notna(report["content"])
                            else "No content available."
                        )

                        st.caption(
                            f"Prediction: "
                            f"{report['prediction'] if pd.notna(report['prediction']) else 'Not analyzed'}"
                            f" | Risk: "
                            f"{report['risk_level'] if pd.notna(report['risk_level']) else 'Not analyzed'}"
                        )


    st.divider()


    # ------------------------------------------------------
    # 9. INDICATOR INTELLIGENCE
    # ------------------------------------------------------

    st.subheader("📌 Indicator Intelligence")

    if indicators.empty:

        st.info(
            "No extracted indicators are available."
        )

    else:

        indicator_summary = (
            indicators.groupby(
                ["indicator_type", "normalized_value"],
                as_index=False
            )
            .agg(
                display_value=("display_value", "first"),
                report_count=("submission_id", "nunique"),
                report_ids=(
                    "submission_id",
                    lambda values: ", ".join(
                        str(int(value))
                        for value in sorted(set(values))
                    )
                )
            )
            .sort_values(
                "report_count",
                ascending=False
            )
        )

        st.dataframe(
            indicator_summary[
                [
                    "indicator_type",
                    "display_value",
                    "report_count",
                    "report_ids"
                ]
            ],
            use_container_width=True,
            hide_index=True
        )


    st.divider()


    # ------------------------------------------------------
    # 10. CAMPAIGN REPORT FILTER
    # ------------------------------------------------------

    st.subheader("🔎 Investigate a Report")

    if reports.empty:

        st.info("No reports are available.")

    else:

        selected_report = st.selectbox(
            "Select report ID",
            reports["id"].astype(int).tolist()
        )

        selected_data = reports[
            reports["id"] == selected_report
        ].iloc[0]

        st.markdown(
            f"### Report #{selected_report}"
        )

        st.write(
            selected_data["content"]
            if pd.notna(selected_data["content"])
            else "No report content available."
        )

        selected_indicators = indicators[
            indicators["submission_id"] == selected_report
        ]

        st.write("**Extracted indicators:**")

        if selected_indicators.empty:

            st.info(
                "No indicators extracted from this report."
            )

        else:

            st.dataframe(
                selected_indicators[
                    [
                        "indicator_type",
                        "display_value"
                    ]
                ],
                use_container_width=True,
                hide_index=True
            )

        related_ids = set()

        if not selected_indicators.empty:

            for _, indicator in selected_indicators.iterrows():

                matches = indicators[
                    (
                        indicators["indicator_type"]
                        == indicator["indicator_type"]
                    )
                    &
                    (
                        indicators["normalized_value"]
                        == indicator["normalized_value"]
                    )
                ]

                related_ids.update(
                    int(report_id)
                    for report_id in matches["submission_id"]
                    if int(report_id) != int(selected_report)
                )

        st.write("**Related reports:**")

        if related_ids:

            related_reports = reports[
                reports["id"].isin(related_ids)
            ]

            st.dataframe(
                related_reports[
                    [
                        "id",
                        "prediction",
                        "risk_score",
                        "risk_level",
                        "created_at"
                    ]
                ],
                use_container_width=True,
                hide_index=True
            )

        else:

            st.info(
                "No other reports share indicators with this report."
            )


# ----------------------------------------------------------
# 11. ERROR HANDLING
# ----------------------------------------------------------

except Exception as error:

    st.error(
        f"Campaign Intelligence error: {error}"
    )

    st.exception(error)


# ----------------------------------------------------------
# 12. FOOTER
# ----------------------------------------------------------

st.divider()

st.caption(
    "ScamShield AI | Campaigns are inferred from shared "
    "indicators. Shared indicators do not prove a common "
    "attacker or coordinated campaign."
)
