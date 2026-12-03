
import streamlit as st
import pandas as pd

from core.packet_analyzer import analyze_pcap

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
