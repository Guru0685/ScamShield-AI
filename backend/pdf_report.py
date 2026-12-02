
from io import BytesIO
from datetime import datetime
from xml.sax.saxutils import escape

import matplotlib
matplotlib.use("Agg")

import matplotlib.pyplot as plt
import networkx as nx

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm

from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    Image
)


# ==========================================================
# SCAMSHIELD AI INVESTIGATION PDF
# ==========================================================

def create_investigation_pdf(report, graph, expanded_reports, depth):

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm
    )

    styles = getSampleStyleSheet()

    # ------------------------------------------------------
    # CUSTOM STYLES
    # ------------------------------------------------------

    styles.add(
        ParagraphStyle(
            name="ReportTitle",
            parent=styles["Title"],
            alignment=1,
            textColor=colors.HexColor("#17365D"),
            fontSize=23,
            leading=28,
            spaceAfter=8
        )
    )

    styles.add(
        ParagraphStyle(
            name="ReportSubtitle",
            parent=styles["Normal"],
            alignment=1,
            textColor=colors.HexColor("#475569"),
            fontSize=11,
            spaceAfter=15
        )
    )

    styles.add(
        ParagraphStyle(
            name="SectionHeading",
            parent=styles["Heading2"],
            textColor=colors.HexColor("#17365D"),
            fontSize=13,
            spaceBefore=13,
            spaceAfter=8
        )
    )

    styles.add(
        ParagraphStyle(
            name="SmallText",
            parent=styles["BodyText"],
            fontSize=8,
            leading=11,
            wordWrap="CJK"
        )
    )

    styles.add(
        ParagraphStyle(
            name="BodySafe",
            parent=styles["BodyText"],
            fontSize=9,
            leading=14,
            wordWrap="CJK"
        )
    )

    story = []

    # ------------------------------------------------------
    # HELPER FUNCTIONS
    # ------------------------------------------------------

    def safe(value):

        if value is None:
            return "Not available"

        return escape(str(value))

    def make_table(data, widths=None):

        table = Table(
            data,
            colWidths=widths,
            repeatRows=1,
            hAlign="LEFT"
        )

        table.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0),
                 colors.HexColor("#17365D")),

                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),

                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),

                ("GRID", (0, 0), (-1, -1), 0.4,
                 colors.HexColor("#B7C9D6")),

                ("VALIGN", (0, 0), (-1, -1), "TOP"),

                ("FONTSIZE", (0, 0), (-1, -1), 8),

                ("LEFTPADDING", (0, 0), (-1, -1), 6),

                ("RIGHTPADDING", (0, 0), (-1, -1), 6),

                ("TOPPADDING", (0, 0), (-1, -1), 6),

                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),

                ("ROWBACKGROUNDS", (0, 1), (-1, -1),
                 [colors.white, colors.HexColor("#F1F5F9")])
            ])
        )

        return table

    # ------------------------------------------------------
    # TITLE
    # ------------------------------------------------------

    story.append(
        Paragraph("SCAMSHIELD AI", styles["ReportTitle"])
    )

    story.append(
        Paragraph(
            "Digital Scam Investigation Report",
            styles["ReportSubtitle"]
        )
    )

    story.append(
        Paragraph(
            f"<b>Generated:</b> "
            f"{datetime.now().strftime('%d %B %Y, %I:%M %p')}",
            styles["BodySafe"]
        )
    )

    story.append(Spacer(1, 12))

    # ------------------------------------------------------
    # 1. REPORT OVERVIEW
    # ------------------------------------------------------

    story.append(
        Paragraph("1. Report Overview", styles["SectionHeading"])
    )

    overview = [
        ["Field", "Value"],
        ["Report ID", safe(report.get("id"))],
        ["Content Type", safe(report.get("content_type"))],
        ["Submission Status", safe(report.get("status"))],
        ["ML Prediction", safe(report.get("prediction"))],
        ["Risk Score", safe(report.get("risk_score"))],
        ["Risk Level", safe(report.get("risk_level"))],
        ["Created At", safe(report.get("created_at"))]
    ]

    story.append(
        make_table(overview, [55 * mm, 115 * mm])
    )

    # ------------------------------------------------------
    # 2. SUBMITTED CONTENT
    # ------------------------------------------------------

    story.append(
        Paragraph("2. Submitted Content", styles["SectionHeading"])
    )

    story.append(
        Paragraph(
            safe(report.get("content")),
            styles["BodySafe"]
        )
    )

    # ------------------------------------------------------
    # 3. RISK ASSESSMENT
    # ------------------------------------------------------

    story.append(
        Paragraph(
            "3. Risk Assessment Explanation",
            styles["SectionHeading"]
        )
    )

    story.append(
        Paragraph(
            safe(report.get("explanation")),
            styles["BodySafe"]
        )
    )

    # ------------------------------------------------------
    # 4. EXTRACTED INDICATORS
    # ------------------------------------------------------

    story.append(
        Paragraph(
            "4. Extracted Indicators",
            styles["SectionHeading"]
        )
    )

    indicators = report.get("indicators", [])

    indicator_data = [
        ["ID", "Type", "Normalized Value", "Display Value"]
    ]

    for item in indicators:

        indicator_data.append([
            safe(item.get("id")),
            safe(item.get("indicator_type")),
            Paragraph(
                safe(item.get("normalized_value")),
                styles["SmallText"]
            ),
            Paragraph(
                safe(item.get("display_value")),
                styles["SmallText"]
            )
        ])

    if len(indicator_data) == 1:

        indicator_data.append([
            "-", "No indicators found", "-", "-"
        ])

    story.append(
        make_table(
            indicator_data,
            [15 * mm, 28 * mm, 62 * mm, 65 * mm]
        )
    )

    # ------------------------------------------------------
    # 5. DIRECTLY RELATED REPORTS
    # ------------------------------------------------------

    story.append(
        Paragraph(
            "5. Directly Related Reports",
            styles["SectionHeading"]
        )
    )

    relationships = report.get("relationships", [])

    relationship_data = [
        ["Source ID", "Target ID", "Relationship", "Evidence"]
    ]

    for item in relationships:

        relationship_data.append([
            safe(item.get("source_submission_id")),
            safe(item.get("target_submission_id")),
            safe(item.get("relationship_type")),
            Paragraph(
                safe(item.get("evidence_summary")),
                styles["SmallText"]
            )
        ])

    if len(relationship_data) == 1:

        relationship_data.append([
            "-", "-", "No relationships found", "-"
        ])

    story.append(
        make_table(
            relationship_data,
            [25 * mm, 25 * mm, 38 * mm, 82 * mm]
        )
    )

    # ------------------------------------------------------
    # 6. INVESTIGATION NETWORK SUMMARY
    # ------------------------------------------------------

    story.append(
        Paragraph(
            "6. Investigation Network Summary",
            styles["SectionHeading"]
        )
    )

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

    network_summary = [
        ["Metric", "Value"],
        ["Starting Report", safe(report.get("id"))],
        ["Reports Discovered", str(len(report_nodes))],
        ["Indicators Discovered", str(len(indicator_nodes))],
        ["Network Connections", str(graph.number_of_edges())],
        ["Investigation Depth", str(depth)]
    ]

    story.append(
        make_table(
            network_summary,
            [75 * mm, 95 * mm]
        )
    )

    # ------------------------------------------------------
    # 7. VISUAL INVESTIGATION NETWORK
    # ------------------------------------------------------

    story.append(
        Paragraph(
            "7. Visual Investigation Network",
            styles["SectionHeading"]
        )
    )

    if graph.number_of_nodes() > 0:

        graph_buffer = BytesIO()

        plt.figure(figsize=(13, 9))

        positions = nx.spring_layout(
            graph,
            seed=42,
            k=1.8,
            iterations=200
        )

        node_colors = []
        node_sizes = []

        # Assign node colors and sizes

        for node in graph.nodes():

            node_type = graph.nodes[node].get("node_type")

            if node_type == "current":

                node_colors.append("#ef4444")
                node_sizes.append(3000)

            elif node_type == "related":

                node_colors.append("#3b82f6")
                node_sizes.append(2600)

            else:

                node_colors.append("#22c55e")
                node_sizes.append(2800)

        # Draw edges

        nx.draw_networkx_edges(
            graph,
            positions,
            edge_color="#64748b",
            width=2.5,
            alpha=0.9
        )

        # Draw nodes without labels inside

        nx.draw_networkx_nodes(
            graph,
            positions,
            node_color=node_colors,
            node_size=node_sizes,
            edgecolors="white",
            linewidths=2
        )

        # --------------------------------------------------
        # CREATE LABELS
        # --------------------------------------------------

        labels = {}

        for node, data in graph.nodes(data=True):

            node_type = data.get("node_type")

            if node_type in ["current", "related"]:

                report_id = data.get("report_id", node)

                labels[node] = f"Report {report_id}"

            elif node_type == "indicator":

                indicator_id = data.get("indicator_id")

                if indicator_id is not None:

                    indicator_text = str(indicator_id)

                    if indicator_text.lower().startswith("indicator"):

                        labels[node] = indicator_text

                    else:

                        labels[node] = f"Indicator {indicator_text}"

                else:

                    raw_label = (
                        data.get("label")
                        or data.get("name")
                        or str(node)
                    )

                    raw_label = str(raw_label)

                    if raw_label.lower().startswith("indicator"):

                        labels[node] = raw_label

                    else:

                        labels[node] = f"Indicator {raw_label}"

            else:

                labels[node] = (
                    data.get("label")
                    or data.get("name")
                    or str(node)
                )

        # --------------------------------------------------
        # LABEL POSITIONS
        # --------------------------------------------------

        y_values = [
            position[1]
            for position in positions.values()
        ]

        y_range = (
            max(y_values) - min(y_values)
            if y_values else 1
        )

        label_offset = max(y_range * 0.09, 0.08)

        label_positions = {}

        for node, (x, y) in positions.items():

            node_type = graph.nodes[node].get("node_type")

            if node_type == "indicator":

                label_positions[node] = (
                    x,
                    y + label_offset
                )

            else:

                label_positions[node] = (
                    x,
                    y - label_offset
                )

        # Draw labels

        nx.draw_networkx_labels(
            graph,
            label_positions,
            labels=labels,
            font_size=12,
            font_weight="bold",
            font_color="#111827"
        )

        # --------------------------------------------------
        # LEGEND
        # --------------------------------------------------

        legend_items = [

            plt.Line2D(
                [0], [0],
                marker="o",
                color="w",
                label="Selected Report",
                markerfacecolor="#ef4444",
                markersize=13
            ),

            plt.Line2D(
                [0], [0],
                marker="o",
                color="w",
                label="Related Reports",
                markerfacecolor="#3b82f6",
                markersize=13
            ),

            plt.Line2D(
                [0], [0],
                marker="o",
                color="w",
                label="Extracted Indicators",
                markerfacecolor="#22c55e",
                markersize=13
            )
        ]

        plt.legend(
            handles=legend_items,
            loc="upper left",
            fontsize=10,
            frameon=True
        )

        plt.title(
            "ScamShield Report Connection Network",
            fontsize=18,
            fontweight="bold",
            pad=25
        )

        plt.axis("off")

        plt.tight_layout()

        # Save high-resolution image

        plt.savefig(
            graph_buffer,
            format="png",
            dpi=300,
            bbox_inches="tight",
            facecolor="white"
        )

        plt.close()

        graph_buffer.seek(0)

        # Add graph to PDF

        story.append(
            Image(
                graph_buffer,
                width=170 * mm,
                height=125 * mm,
                kind="proportional"
            )
        )

        story.append(Spacer(1, 10))

    else:

        story.append(
            Paragraph(
                "No investigation network graph available.",
                styles["BodySafe"]
            )
        )

    # ------------------------------------------------------
    # 8. EXPANDED INVESTIGATION REPORTS
    # ------------------------------------------------------

    story.append(
        Paragraph(
            "8. Expanded Investigation Reports",
            styles["SectionHeading"]
        )
    )

    expanded_data = [
        ["Report ID", "Content Type", "Risk Level", "Risk Score"]
    ]

    for report_id, item in expanded_reports.items():

        expanded_data.append([
            safe(report_id),
            safe(item.get("content_type")),
            safe(item.get("risk_level")),
            safe(item.get("risk_score"))
        ])

    if len(expanded_data) == 1:

        expanded_data.append([
            "-", "No additional reports", "-", "-"
        ])

    story.append(
        make_table(
            expanded_data,
            [35 * mm, 45 * mm, 45 * mm, 45 * mm]
        )
    )

    # ------------------------------------------------------
    # 9. INVESTIGATION DISCLAIMER
    # ------------------------------------------------------

    story.append(
        Paragraph(
            "9. Investigation Disclaimer",
            styles["SectionHeading"]
        )
    )

    disclaimer = (
        "This report contains automated risk indicators and technical "
        "relationships identified by ScamShield AI. Risk scores are "
        "heuristic assessments and are not proof of fraud. Shared "
        "indicators do not establish that reports belong to the same "
        "person or criminal group. Findings should be independently "
        "verified before taking action."
    )

    story.append(
        Paragraph(
            disclaimer,
            styles["SmallText"]
        )
    )

    # ------------------------------------------------------
    # FOOTER AND PAGE NUMBERS
    # ------------------------------------------------------

    def add_page_number(canvas, doc):

        canvas.saveState()

        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.grey)

        canvas.drawString(
            18 * mm,
            10 * mm,
            "ScamShield AI | Investigation Report"
        )

        canvas.drawRightString(
            A4[0] - 18 * mm,
            10 * mm,
            f"Page {doc.page}"
        )

        canvas.restoreState()

    # ------------------------------------------------------
    # BUILD PDF
    # ------------------------------------------------------

    document.build(
        story,
        onFirstPage=add_page_number,
        onLaterPages=add_page_number
    )

    buffer.seek(0)

    return buffer.getvalue()
