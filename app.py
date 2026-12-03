
import streamlit as st
import pandas as pd

from core.packet_analyzer import analyze_pcap
from core.network_scanner import scan_network, scan_device_ports

st.set_page_config(
    page_title="NetWatch Pro",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ NetWatch Pro")
st.subheader("Network Intrusion and Anomaly Detection System")

st.write("Network Traffic Analysis")

uploaded_file = st.file_uploader(
    "Upload a PCAP file",
    type=["pcap", "pcapng"]
)

if "discovered_devices" not in st.session_state:
    st.session_state["discovered_devices"] = []

if "port_results" not in st.session_state:
    st.session_state["port_results"] = None

if uploaded_file is not None:

    try:
        file_bytes = uploaded_file.getvalue()

        with st.spinner("Analyzing network packets..."):
            df = analyze_pcap(file_bytes)

        if df.empty:
            st.warning("No packets found in this file.")

        else:
            st.success("PCAP analysis completed successfully!")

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
            col4.metric(
                "Protocols",
                df["protocol"].nunique()
            )

            st.divider()

            # Protocol distribution
            st.subheader("Protocol Distribution")

            protocol_counts = df["protocol"].value_counts()

            st.bar_chart(protocol_counts)

            # Packet information
            st.subheader("Packet Details")

            st.dataframe(
                df,
                use_container_width=True,
                hide_index=True
            )

            # Source IP analysis
            st.subheader("Top Source IP Addresses")

            source_counts = (
                df["source_ip"]
                .dropna()
                .value_counts()
            )

            st.bar_chart(source_counts)

            # Download extracted packet data
            csv_data = df.to_csv(index=False).encode("utf-8")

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

    st.metric("Packets Analyzed", 0)


st.divider()

st.header("Network Discovery & Scanning")

st.write("Discover devices on your authorized private network.")

target_network = st.text_input(
    "Authorized network range",
    value="192.168.0.0/24"
)

if st.button("Start Network Discovery"):

    try:
        with st.spinner("Discovering network devices..."):
            devices = scan_network(target_network)

        st.session_state["discovered_devices"] = devices

        st.session_state["port_results"] = None

        st.success(f"Discovered {len(devices)} devices.")

    except Exception as error:
        st.error(f"Network scan failed: {error}")


devices = st.session_state.get("discovered_devices", [])

if devices:

    st.subheader("Discovered Devices")

    device_df = pd.DataFrame(devices)

    st.dataframe(
        device_df,
        use_container_width=True,
        hide_index=True
    )

    # Initially restrict port scanning to your own laptop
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

    if st.button("Scan Selected Device Ports"):

        try:
            with st.spinner(f"Scanning {selected_ip}..."):
                ports = scan_device_ports(selected_ip)

            st.session_state["port_results"] = ports

            st.success("Port scan completed.")

        except Exception as error:
            st.error(f"Port scan failed: {error}")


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

