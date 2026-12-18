import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import math
import hashlib
import json
import ipaddress

from core.packet_analyzer import analyze_pcap
from core.network_scanner import scan_network, scan_device_ports
from detection.detection_engine import run_all_detections
from detection.risk_scoring import score_alerts
from database.db import (
    initialize_database,
    save_analysis,
    get_analysis_history,
    get_analysis_alerts
)
from reports.pdf_report import create_pdf_report

st.set_page_config(
    page_title="NetWatch Pro",
    page_icon="🛡️",
    layout="wide"
)

initialize_database()

# --------------------------------------------------
# CUSTOM PURPLE SECURITY DASHBOARD THEME
# --------------------------------------------------

st.markdown("""
<style>
    .stApp {
        background-color: #171126;
        color: #F5EFFF;
    }

    h1, h2, h3, h4 {
        color: #F5EFFF !important;
    }

    p, label, .stMarkdown {
        color: #D8CCE9;
    }

    [data-testid="stHeader"] {
        background-color: #171126;
    }

    [data-testid="stSidebar"] {
        background-color: #211832;
    }

    [data-testid="stMetric"] {
        background-color: #291D40;
        border: 1px solid #493365;
        padding: 18px;
        border-radius: 12px;
    }

    [data-testid="stMetricLabel"] {
        color: #C4B5FD;
    }

    [data-testid="stMetricValue"] {
        color: #E9D5FF;
    }

    /* Primary buttons - Pink */
    .stButton > button {
        background-color: #D946EF;
        color: #FFFFFF;
        border: 1px solid #E879F9;
        border-radius: 8px;
        font-weight: 600;
    }

    .stButton > button:hover {
        background-color: #C026D3;
        color: #FFFFFF;
        border-color: #F0ABFC;
    }

    /* Download buttons - Gold */
    .stDownloadButton > button {
        background-color: #FBBF24;
        color: #24162E;
        border: 1px solid #FCD34D;
        border-radius: 8px;
        font-weight: 600;
    }

    .stDownloadButton > button:hover {
        background-color: #F59E0B;
        color: #24162E;
    }

    [data-testid="stExpander"] {
        background-color: #211832;
        border: 1px solid #493365;
        border-radius: 10px;
    }

    [data-testid="stDataFrame"] {
        border: 1px solid #493365;
        border-radius: 8px;
    }

    [data-testid="stSelectbox"],
    [data-testid="stTextInput"],
    [data-testid="stFileUploader"] {
        color: #F5EFFF;
    }

    hr {
        border-color: #493365;
    }

    .severity-card {
        padding: 18px;
        border-radius: 12px;
        border: 1px solid;
        margin-bottom: 10px;
    }

    .severity-card h4 {
        margin: 0 0 10px 0;
        font-size: 14px;
    }

    .severity-card p {
        margin: 0;
        font-size: 30px;
        font-weight: 700;
    }

    .severity-high {
        background: #451A35;
        border-color: #F472B6;
        color: #FBCFE8;
    }

    .severity-medium {
        background: #422D16;
        border-color: #FBBF24;
        color: #FDE68A;
    }

    .severity-low {
        background: #183426;
        border-color: #4ADE80;
        color: #BBF7D0;
    }
</style>
""", unsafe_allow_html=True)

# --------------------------------------------------
# PAGE HEADER
# --------------------------------------------------

st.title("🛡️ NetWatch Pro")
st.subheader("Network Intrusion and Anomaly Detection System")


# --------------------------------------------------
# SESSION STATE
# --------------------------------------------------

if "discovered_devices" not in st.session_state:
    st.session_state["discovered_devices"] = []

if "port_results" not in st.session_state:
    st.session_state["port_results"] = None


# --------------------------------------------------
# NETWORK TRAFFIC ANALYSIS
# --------------------------------------------------

st.header("Network Traffic Analysis")

uploaded_file = st.file_uploader(
    "Upload a PCAP file",
    type=["pcap", "pcapng"]
)


if uploaded_file is not None:

    try:
        # Validate file extension
        if not uploaded_file.name.lower().endswith((".pcap", ".pcapng")):
            st.error("Invalid file type. Please upload a .pcap or .pcapng file.")
            st.stop()

        file_bytes = uploaded_file.getvalue()

        # Validate empty files
        if not file_bytes:
            st.error("The uploaded file is empty. Please select a valid PCAP file.")
            st.stop()

        with st.spinner("Analyzing network packets..."):
            df = analyze_pcap(file_bytes)

        if df.empty:
            st.warning("No packets found in this file.")

        else:
            st.success("PCAP analysis completed successfully!")

            # Run detection engine
            with st.spinner("Checking for suspicious activity..."):
                alerts = run_all_detections(df)
                alerts = score_alerts(alerts)

            file_hash = hashlib.sha256(uploaded_file.getvalue()).hexdigest()

            if "saved_analyses" not in st.session_state:
                st.session_state.saved_analyses = set()

            if file_hash not in st.session_state.saved_analyses:
                save_analysis(
                    file_name=uploaded_file.name,
                    packet_count=len(df),
                    alerts=alerts,
                    file_hash=file_hash
                )

                st.session_state.saved_analyses.add(file_hash)

            # Dashboard metrics
            col1, col2, col3, col4 = st.columns(4)

            col1.metric("Packets Analyzed", len(df))
            col2.metric(
                "Unique Source IPs",
                df["source_ip"].nunique()
            )
            col3.metric(
                "Unique Destination IPs",
                df["destination_ip"].nunique()
            )
            col4.metric("Security Alerts", len(alerts))

            st.divider()

            # --------------------------------------------------
            # PROTOCOL DISTRIBUTION
            # --------------------------------------------------

            st.subheader("Protocol Distribution")

            protocol_counts = (
                df["protocol"]
                .value_counts()
                .reset_index()
            )

            protocol_counts.columns = ["Protocol", "Packets"]

            fig = px.bar(
                protocol_counts,
                x="Protocol",
                y="Packets",
                color="Protocol",
                color_discrete_sequence=[
                    "#DB2777",
                    "#F9A8D4",
                    "#831843"
                ],
                text="Packets",
                title="Network Traffic by Protocol"
            )

            fig.update_layout(
                plot_bgcolor="#FFF7FB",
                paper_bgcolor="#FFF7FB",
                font_color="#831843",
                showlegend=False,
                title_x=0.02
            )

            fig.update_traces(
                textposition="outside",
                marker_line_width=0
            )

            st.plotly_chart(fig, use_container_width=True)

            # --------------------------------------------------
            # SECURITY ALERT OVERVIEW
            # --------------------------------------------------

            st.subheader("Security Alert Overview")

            if alerts:
                alert_df = pd.DataFrame(alerts)

                high_count = (
                    alert_df["severity"] == "High"
                ).sum()

                medium_count = (
                    alert_df["severity"] == "Medium"
                ).sum()

                low_count = (
                    alert_df["severity"] == "Low"
                ).sum()

                # Overall risk summary
                total_risk_score = alert_df["risk_score"].sum()
                average_risk_score = round(
                    total_risk_score / len(alert_df), 2
                )

                risk_col1, risk_col2 = st.columns(2)
                risk_col1.metric(
                    "Average Risk Score",
                    f"{average_risk_score}/100"
                )
                risk_col2.metric(
                    "Total Risk Points",
                    int(total_risk_score)
                )

                col1, col2, col3 = st.columns(3)

                with col1:
                    st.markdown(
                        f"""
                        <div class="severity-card severity-high">
                            <h4>🔴 High Severity</h4>
                            <p>{int(high_count)}</p>
                        </div>
                        """,
                        unsafe_allow_html=True
                    )

                with col2:
                    st.markdown(
                        f"""
                        <div class="severity-card severity-medium">
                            <h4>🟠 Medium Severity</h4>
                            <p>{int(medium_count)}</p>
                        </div>
                        """,
                        unsafe_allow_html=True
                    )

                with col3:
                    st.markdown(
                        f"""
                        <div class="severity-card severity-low">
                            <h4>🟢 Low Severity</h4>
                            <p>{int(low_count)}</p>
                        </div>
                        """,
                        unsafe_allow_html=True
                    )

                st.divider()

                # --------------------------------------------------
                # SECURITY ALERTS AND FILTER
                # --------------------------------------------------

                st.subheader("Security Alerts")

                severity_options = [
                    "All",
                    "High",
                    "Medium",
                    "Low"
                ]

                selected_severity = st.selectbox(
                    "Filter by severity",
                    severity_options
                )

                filtered_alerts = alert_df.copy()

                if selected_severity != "All":
                    filtered_alerts = filtered_alerts[
                        filtered_alerts["severity"] == selected_severity
                    ]

                # Display alert details
                for _, alert in filtered_alerts.iterrows():

                    severity = alert["severity"]

                    severity_icon = {
                        "High": "🔴",
                        "Medium": "🟡",
                        "Low": "🟢"
                    }.get(severity, "⚪")

                    with st.expander(
                        f"{severity_icon} "
                        f"{alert['alert_id']} | "
                        f"{alert['alert_type']} | "
                        f"{severity}"
                    ):

                        # Risk information
                        col1, col2 = st.columns(2)

                        col1.metric(
                            "Risk Score",
                            f"{int(alert['risk_score'])}/100"
                        )

                        col2.metric(
                            "Risk Level",
                            alert["risk_level"]
                        )

                        st.divider()

                        # Network information
                        st.markdown("### Network Information")

                        col1, col2 = st.columns(2)

                        col1.write(
                            "**Source IP:** "
                            + str(alert["source_ip"])
                        )

                        col2.write(
                            "**Destination IP:** "
                            + str(alert["destination_ip"])
                        )

                        st.markdown("### Alert Description")
                        st.write(alert["description"])

                        # Evidence
                        st.markdown("### Investigation Evidence")

                        evidence = alert["evidence"]

                        if isinstance(evidence, dict):
                            st.json(evidence)
                        else:
                            st.write(evidence)

                        # MITRE ATT&CK Mapping
                        mitre_info = alert.get("mitre")

                        st.divider()
                        st.markdown("### MITRE ATT&CK Mapping")

                        if isinstance(mitre_info, dict):

                            col1, col2 = st.columns(2)

                            col1.write(
                                "**Tactic:** "
                                + str(mitre_info.get("tactic", "Unknown"))
                            )

                            col2.write(
                                "**Technique ID:** "
                                + str(mitre_info.get("technique_id", "Unknown"))
                            )

                            st.write(
                                "**Technique Name:**",
                                mitre_info.get("technique_name", "Unknown")
                            )

                            st.write(
                                "**Description:**",
                                mitre_info.get("description", "Unavailable")
                            )

                        else:
                            st.info(
                                "No MITRE ATT&CK mapping is currently "
                                "configured for this alert."
                            )

                        # Remediation guidance
                        st.divider()
                        st.markdown("### Recommended Investigation")

                        st.write(
                            "Review the source and destination IP addresses, "
                            "validate the supporting evidence, and correlate "
                            "the activity with other network events before "
                            "deciding whether this is malicious."
                        )


                # Download security alerts
                alert_csv = (
                    alert_df.to_csv(index=False).encode("utf-8-sig")
                )

                st.download_button(
                    label="Download Security Alerts",
                    data=alert_csv,
                    file_name="netwatch_security_alerts.csv",
                    mime="text/csv"
                )

            else:
                st.success(
                    "No suspicious activity detected by the configured rules."
                )

            st.divider()

            # --------------------------------------------------
            # PACKET DETAILS
            # --------------------------------------------------

            st.subheader("Packet Details")

            st.dataframe(
                df,
                use_container_width=True,
                hide_index=True
            )

            # --------------------------------------------------
            # TOP SOURCE IP ADDRESSES
            # --------------------------------------------------

            st.subheader("Top Source IP Addresses")

            source_counts = (
                df["source_ip"]
                .dropna()
                .value_counts()
                .head(10)
                .reset_index()
            )

            source_counts.columns = ["Source IP", "Packets"]

            fig = px.bar(
                source_counts,
                x="Source IP",
                y="Packets",
                color="Packets",
                color_continuous_scale=[
                    "#FBCFE8",
                    "#DB2777",
                    "#831843"
                ],
                text="Packets",
                title="Top 10 Traffic Sources"
            )

            fig.update_layout(
                plot_bgcolor="#FFF7FB",
                paper_bgcolor="#FFF7FB",
                font_color="#831843",
                coloraxis_showscale=False,
                title_x=0.02
            )

            fig.update_traces(
                textposition="outside",
                marker_line_width=0
            )

            st.plotly_chart(fig, use_container_width=True)


            # --------------------------------------------------
            # TOP DESTINATION IP ADDRESSES
            # --------------------------------------------------

            st.subheader("Top Destination IP Addresses")

            destination_counts = (
                df["destination_ip"]
                .dropna()
                .value_counts()
                .head(10)
                .reset_index()
            )

            destination_counts.columns = [
                "Destination IP",
                "Packets"
            ]

            fig = px.bar(
                destination_counts,
                x="Destination IP",
                y="Packets",
                color="Packets",
                color_continuous_scale=[
                    "#E9D5FF",
                    "#A855F7",
                    "#6B21A8"
                ],
                text="Packets",
                title="Top 10 Traffic Destinations"
            )

            fig.update_layout(
                plot_bgcolor="#211832",
                paper_bgcolor="#171126",
                font_color="#F5EFFF",
                coloraxis_showscale=False,
                title_x=0.02
            )

            fig.update_traces(
                textposition="outside",
                marker_line_width=0
            )

            st.plotly_chart(
                fig,
                use_container_width=True
            )


            # --------------------------------------------------
            # NETWORK TRAFFIC OVER TIME
            # --------------------------------------------------

            st.subheader("Network Traffic Over Time")

            traffic_df = df.copy()

            traffic_df["timestamp"] = pd.to_datetime(
                traffic_df["timestamp"],
                utc=True
            )

            traffic_df = traffic_df.sort_values("timestamp")

            traffic_df["time_interval"] = (
                traffic_df["timestamp"].dt.floor("1s")
            )

            traffic_over_time = (
                traffic_df.groupby("time_interval")
                .agg(
                    packets=("packet_number", "count"),
                    bytes_transferred=("packet_size", "sum")
                )
                .reset_index()
            )

            fig = px.line(
                traffic_over_time,
                x="time_interval",
                y="packets",
                markers=True,
                title="Packet Volume Over Time",
                labels={
                    "time_interval": "Time (UTC)",
                    "packets": "Packet Count"
                }
            )

            fig.update_traces(
                line=dict(color="#D946EF", width=3),
                marker=dict(size=7)
            )

            fig.update_layout(
                plot_bgcolor="#211832",
                paper_bgcolor="#171126",
                font=dict(color="#E9D5FF"),
                title_x=0.02,
                xaxis=dict(
                    title="Time (UTC)",
                    showgrid=True,
                    gridcolor="#493365"
                ),
                yaxis=dict(
                    title="Packet Count",
                    showgrid=True,
                    gridcolor="#493365",
                    rangemode="tozero"
                ),
                hovermode="x unified"
            )

            st.plotly_chart(
                fig,
                use_container_width=True,
                key="traffic_over_time"
            )


            # --------------------------------------------------
            # SOURCE-DESTINATION COMMUNICATION HEATMAP
            # --------------------------------------------------

            st.subheader("Source-to-Destination Communication")

            communication_df = df.dropna(
                subset=["source_ip", "destination_ip"]
            )

            if not communication_df.empty:

                top_sources = (
                    communication_df["source_ip"]
                    .value_counts()
                    .head(10)
                    .index
                )

                top_destinations = (
                    communication_df["destination_ip"]
                    .value_counts()
                    .head(10)
                    .index
                )

                filtered_communication = communication_df[
                    communication_df["source_ip"].isin(top_sources)
                    & communication_df["destination_ip"].isin(top_destinations)
                ]

                communication_matrix = pd.crosstab(
                    filtered_communication["source_ip"],
                    filtered_communication["destination_ip"]
                )

                fig = px.imshow(
                    communication_matrix,
                    labels={
                        "x": "Destination IP",
                        "y": "Source IP",
                        "color": "Packet Count"
                    },
                    color_continuous_scale=[
                        "#291D40",
                        "#A855F7",
                        "#D946EF"
                    ],
                    aspect="auto",
                    title="Network Communication Matrix"
                )

                fig.update_layout(
                    plot_bgcolor="#211832",
                    paper_bgcolor="#171126",
                    font_color="#F5EFFF",
                    title_x=0.02
                )

            else:
                st.info(
                    "No source-to-destination IP communication data available."
                )

            
            # --------------------------------------------------
            # NETWORK COMMUNICATION GRAPH
            # --------------------------------------------------

            st.subheader("Network Communication Graph")

            graph_df = (
                df.dropna(subset=["source_ip", "destination_ip"])
                .groupby(["source_ip", "destination_ip"])
                .size()
                .reset_index(name="packets")
                .sort_values("packets", ascending=False)
                .head(20)
            )

            if not graph_df.empty:

                # Collect IP addresses from observed traffic
                nodes = sorted(set(
                    graph_df["source_ip"].tolist()
                    + graph_df["destination_ip"].tolist()
                ))

                # Arrange nodes in a circle
                positions = {}

                for index, node in enumerate(nodes):
                    angle = (
                        2 * math.pi * index / len(nodes)
                    )

                    positions[node] = (
                        math.cos(angle),
                        math.sin(angle)
                    )

                # Create communication edges
                edge_x = []
                edge_y = []

                for _, edge in graph_df.iterrows():

                    source = edge["source_ip"]
                    destination = edge["destination_ip"]

                    x0, y0 = positions[source]
                    x1, y1 = positions[destination]

                    edge_x.extend([x0, x1, None])
                    edge_y.extend([y0, y1, None])

                edge_trace = go.Scatter(
                    x=edge_x,
                    y=edge_y,
                    mode="lines",
                    line=dict(
                        width=1.5,
                        color="#A855F7"
                    ),
                    hoverinfo="skip"
                )

                # Create network nodes
                node_x = [
                    positions[node][0] for node in nodes
                ]

                node_y = [
                    positions[node][1] for node in nodes
                ]

                packet_totals = {}

                for node in nodes:
                    packet_totals[node] = int(
                        graph_df.loc[
                            (graph_df["source_ip"] == node)
                            | (graph_df["destination_ip"] == node),
                            "packets"
                        ].sum()
                    )

                node_trace = go.Scatter(
                    x=node_x,
                    y=node_y,
                    mode="markers+text",
                    text=nodes,
                    textposition="top center",
                    marker=dict(
                        size=20,
                        color="#D946EF",
                        line=dict(
                            color="#F5D0FE",
                            width=2
                        )
                    ),
                    customdata=[
                        packet_totals[node] for node in nodes
                    ],
                    hovertemplate=(
                        "IP: %{text}<br>"
                        "Observed packet pairs: %{customdata}"
                        "<extra></extra>"
                    )
                )

                fig = go.Figure(
                    data=[edge_trace, node_trace]
                )

                fig.update_layout(
                    title="Observed Network Communications",
                    plot_bgcolor="#171126",
                    paper_bgcolor="#171126",
                    font_color="#F5EFFF",
                    showlegend=False,
                    xaxis=dict(
                        visible=False
                    ),
                    yaxis=dict(
                        visible=False
                    ),
                    height=550,
                    margin=dict(
                        l=20,
                        r=20,
                        t=60,
                        b=20
                    )
                )

                st.plotly_chart(
                    fig,
                    use_container_width=True,
                    key="network_communication_graph"
                )

                st.caption(
                    "Edges represent source-to-destination "
                    "communication observed in the uploaded PCAP. "
                    "Only the 20 most frequent IP pairs are shown."
                )

            else:
                st.info(
                    "No communication pairs available for visualization."
                )

            traffic_col1, traffic_col2 = st.columns(2)

            traffic_col1.metric(
                "Total Traffic",
                f"{traffic_df['packet_size'].sum():,} bytes"
            )

            traffic_col2.metric(
                "Average Packet Size",
                f"{traffic_df['packet_size'].mean():.2f} bytes"
            )



            # Download extracted packet data
            csv_data = df.to_csv(index=False).encode("utf-8-sig")

            st.download_button(
                label="Download Analysis as CSV",
                data=csv_data,
                file_name="netwatch_traffic_analysis.csv",
                mime="text/csv"
            )

    except Exception as error:
        st.error(f"PCAP analysis failed: {error}")

else:
    st.info("Upload a PCAP file to begin network traffic analysis.")
    st.caption("Supported formats: .pcap and .pcapng. Empty or unsupported files cannot be analyzed.")
    st.metric("Packets Analyzed", 0)


st.divider()


# --------------------------------------------------
# NETWORK DISCOVERY
# --------------------------------------------------

st.header("Network Discovery & Scanning")

st.write(
    "Discover devices on your authorized private network."
)

target_network = st.text_input(
    "Authorized network range",
    value="192.168.0.0/24"
)

if st.button("Start Network Discovery"):

    try:
        # Validate network range before scanning
        ipaddress.ip_network(target_network.strip(), strict=False)

        with st.spinner("Discovering network devices..."):
            devices = scan_network(target_network.strip())

        st.session_state["discovered_devices"] = devices
        st.session_state["port_results"] = None

        st.success(f"Discovered {len(devices)} devices.")

    except Exception as error:
        st.error(f"Network scan failed: {error}")



devices = st.session_state.get("discovered_devices", [])

if devices:

    st.subheader("Device Inventory")

    device_df = pd.DataFrame(devices)

    total_devices = len(device_df)
    active_devices = len(
        device_df[device_df["status"] == "Up"]
    )
    known_vendors = device_df[
        (device_df["vendor"] != "Unknown")
        & (device_df["vendor"] != "Unavailable")
    ]["vendor"].nunique()

    col1, col2, col3 = st.columns(3)

    col1.metric("Total Devices", total_devices)
    col2.metric("Active Devices", active_devices)
    col3.metric("Identified Vendors", known_vendors)

    st.dataframe(
        device_df[
            [
                "ip_address",
                "hostname",
                "mac_address",
                "vendor",
                "status"
            ]
        ],
        use_container_width=True,
        hide_index=True
    )

    st.download_button(
        label="Download Device Inventory",
        data=device_df.to_csv(index=False).encode("utf-8-sig"),
        file_name="netwatch_device_inventory.csv",
        mime="text/csv"
    )



# Initially restrict port scanning to your own laptop.
# Update this IP only if your own laptop's authorized IP changes.
authorized_devices = [
    device["ip_address"]
    for device in devices
    if device["ip_address"] == "192.168.0.107"
]

if authorized_devices:

    selected_ip = st.selectbox(
        "Select authorized device",
        options=authorized_devices
    )

    if st.button("Scan Selected Device Ports"):

        try:
            with st.spinner(f"Scanning {selected_ip}..."):
                ports = scan_device_ports(selected_ip)

            st.session_state["port_results"] = ports

            st.success("Port scan completed.")

        except Exception as error:
            st.error(f"Port scan failed: {error}")

else:
    st.warning(
        "Your laptop was not discovered. "
        "Port scanning is disabled."
    )


# --------------------------------------------------
# PORT SCAN RESULTS
# --------------------------------------------------

ports = st.session_state.get("port_results", [])

if ports:
    st.subheader("Open Ports & Services")

    port_df = pd.DataFrame(ports)

    st.dataframe(
        port_df,
        use_container_width=True,
        hide_index=True
    )

elif st.session_state.get("port_results") == []:
    st.info("No open ports were found in the selected scan.")


st.divider()

st.header("Analysis History")

history = get_analysis_history()

if history:
    history_df = pd.DataFrame(history)

    st.dataframe(
        history_df,
        use_container_width=True,
        hide_index=True
    )

    selected_run_id = st.selectbox(
        "Select an Analysis ID",
        options=[item["id"] for item in history],
        format_func=lambda run_id: f"Analysis #{run_id}"
    )

    
    if selected_run_id:
        st.subheader(f"Alerts for Analysis #{selected_run_id}")

        historical_alerts = get_analysis_alerts(selected_run_id)

        if historical_alerts:
            selected_analysis = next(
                item for item in history
                if item["id"] == selected_run_id
            )

            # PDF Report Download
            pdf_report = create_pdf_report(
                analysis=selected_analysis,
                alerts=historical_alerts
            )

            st.download_button(
                label="Download PDF Security Report",
                data=pdf_report,
                file_name=f"netwatch_security_report_{selected_run_id}.pdf",
                mime="application/pdf",
                key=f"pdf_report_{selected_run_id}"
            )

            # CSV Report Download
            report_data = []

            for alert in historical_alerts:
                report_data.append({
                    "analysis_id": selected_run_id,
                    "file_name": selected_analysis["file_name"],
                    "analyzed_at": selected_analysis["analyzed_at"],
                    "packet_count": selected_analysis["packet_count"],
                    "alert_id": alert["alert_id"],
                    "alert_type": alert["alert_type"],
                    "severity": alert["severity"],
                    "risk_score": alert["risk_score"],
                    "risk_level": alert["risk_level"],
                    "source_ip": alert["source_ip"],
                    "destination_ip": alert["destination_ip"],
                    "description": alert["description"],
                    "evidence": json.dumps(alert["evidence"])
                })

            report_df = pd.DataFrame(report_data)

            st.download_button(
                label="Download Historical Report",
                data=report_df.to_csv(
                    index=False
                ).encode("utf-8-sig"),
                file_name=f"netwatch_analysis_{selected_run_id}.csv",
                mime="text/csv"
            )

            # Display Historical Alerts
            for alert in historical_alerts:
                with st.expander(
                    f"{alert['alert_id']} - {alert['alert_type']}"
                ):
                    st.write("Severity:", alert["severity"])
                    st.write("Risk Score:", alert["risk_score"])
                    st.write("Risk Level:", alert["risk_level"])
                    st.write("Source IP:", alert["source_ip"])
                    st.write("Destination IP:", alert["destination_ip"])
                    st.write("Description:", alert["description"])

                    st.write("Evidence:")
                    st.json(alert["evidence"])

                    mitre_info = alert.get("mitre")

                    if isinstance(mitre_info, dict):
                        st.divider()
                        st.markdown("### MITRE ATT&CK Mapping")

                        st.write("**Tactic:**", mitre_info["tactic"])
                        st.write("**Technique ID:**", mitre_info["technique_id"])
                        st.write("**Technique Name:**", mitre_info["technique_name"])
                        st.write("**Description:**", mitre_info["description"])

                    else:
                        st.caption("No MITRE ATT&CK mapping available.")

        else:
            st.info("No alerts found for this analysis.")
