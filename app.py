
import streamlit as st

# Page configuration
st.set_page_config(
    page_title="NetWatch Pro",
    page_icon="🛡️",
    layout="wide"
)

# Application title
st.title("🛡️ NetWatch Pro")

st.subheader("Network Intrusion and Anomaly Detection System")

st.write(
    "Welcome to NetWatch Pro. "
    "Your network security monitoring platform."
)

st.info("System initialized. Waiting for network analysis.")

# Initial dashboard metrics
col1, col2, col3, col4 = st.columns(4)

col1.metric("Packets Analyzed", "0")
col2.metric("Devices Discovered", "0")
col3.metric("Security Alerts", "0")
col4.metric("Critical Alerts", "0")

st.divider()

st.subheader("Network Monitoring")

st.write("No network analysis has been performed yet.")
