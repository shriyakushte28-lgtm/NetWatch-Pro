# NetWatch Pro

### Network Intrusion and Anomaly Detection System

NetWatch Pro is a Python-based network security monitoring and analysis application designed to analyze network traffic, identify suspicious activities, discover network devices, and generate security reports through an interactive Streamlit dashboard.


## Live Demo

**Try NetWatch Pro:** [Launch Live Application](https://shriyakushte28-lgtm-netwatch-pro-app-kszu62.streamlit.app/)

Explore the network traffic analysis dashboard, upload PCAP/PCAPNG files, investigate security alerts, and generate security assessment reports.

## Features

### 1. Network Traffic Analysis
- Upload and analyze PCAP and PCAPNG files.
- Extract packet-level information.
- Analyze network protocols and communication patterns.
- Visualize network traffic statistics.
- View top source and destination IP addresses.
- Explore packet details and network communication graphs.

### 2. Security Threat Detection
- Detect suspicious network activities.
- Identify unusual port-scanning behavior.
- Detect suspicious DNS requests.
- Analyze unusual network communication patterns.
- Generate security alerts with severity levels.
- Calculate risk scores for detected alerts.

### 3. Network Discovery and Scanning
- Discover devices on authorized private networks.
- Display IP addresses, hostnames, MAC addresses, vendors, and device status.
- Perform authorized port scanning on the configured device.
- Identify open ports and associated services.

### 4. Security Analysis and Reporting
- View security alerts and supporting evidence.
- Map relevant detections to MITRE ATT&CK techniques.
- Review historical network analyses.
- Export security alerts, traffic analysis, and device inventory as CSV files.
- Generate downloadable PDF security reports.

### 5. Interactive Dashboard
- Streamlit-based security dashboard.
- Network traffic visualizations.
- Security alert overview.
- Device inventory and scan results.
- Historical analysis records.

## Technology Stack

| Category | Technologies |
|---|---|
| Programming Language | Python |
| Dashboard | Streamlit |
| Packet Analysis | Scapy |
| Data Processing | Pandas |
| Data Visualization | Plotly |
| Network Scanning | Nmap |
| Database | SQLite |
| PDF Reporting | ReportLab |
| Testing | Pytest |

## Project Structure

```text
NetWatch-Pro/
│
├── core/
│   ├── network_scanner.py
│   └── packet_analyzer.py
│
├── detection/
│   ├── baseline_detection.py
│   ├── detection_engine.py
│   ├── mitre_mapping.py
│   └── risk_scoring.py
│
├── database/
│   └── db.py
│
├── reports/
│   └── pdf_report.py
│
├── tests/
│   ├── test_attack_detection.py
│   ├── test_baseline_detection.py
│   ├── test_database.py
│   ├── test_detection_engine.py
│   ├── test_mitre_mapping.py
│   ├── test_network_scanner.py
│   ├── test_packet_analyzer.py
│   ├── test_pdf_report.py
│   └── test_risk_scoring.py
│
├── app.py
├── requirements.txt
└── README.md
```

## Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/shriyakushte28-lgtm/NetWatch-Pro.git
cd NetWatch-Pro
```

### 2. Create a Virtual Environment

```bash
python -m venv venv
```

### 3. Activate the Virtual Environment

**Windows PowerShell:**

```powershell
.\venv\Scripts\Activate.ps1
```

### 4. Install Dependencies

```bash
python -m pip install -r requirements.txt
```

### 5. Install Nmap

Install Nmap separately and ensure it is accessible to the application through your system PATH.

### 6. Run the Application

```bash
streamlit run app.py
```

The application will open in your browser.

## Running Tests

Run the complete test suite using:

```bash
python -m pytest tests/ -v
```

## Usage

1. Launch the Streamlit application.
2. Upload a supported PCAP or PCAPNG file.
3. Review packet analysis and traffic visualizations.
4. Investigate generated security alerts and risk scores.
5. Discover devices on an authorized private network.
6. Perform permitted port scans on authorized devices.
7. Review historical analyses.
8. Download CSV or PDF security reports.

## Security and Responsible Usage

NetWatch Pro is intended for educational purposes, cybersecurity learning, and authorized network security assessment.

- Only analyze network traffic that you are authorized to inspect.
- Perform network discovery and port scanning only on networks and devices for which you have permission.
- Do not use this application to access or monitor unauthorized systems.

## Future Enhancements

- Advanced anomaly detection.
- Expanded security detection rules.
- Improved threat intelligence integration.
- Additional cloud and network monitoring capabilities.
- Enhanced dashboard reporting and analytics.

## Author

Developed as a cybersecurity project to explore network traffic analysis, intrusion detection, network monitoring, and security reporting.