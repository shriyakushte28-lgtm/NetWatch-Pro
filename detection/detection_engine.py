
import pandas as pd
from detection.mitre_mapping import map_alerts_to_mitre
from detection.baseline_detection import detect_baseline_anomalies

def detect_port_scans(
    packets_df,
    port_threshold=5
):
    """
    Detect possible port scanning activity.

    A source IP is flagged when it attempts to
    contact multiple unique destination ports
    on the same destination IP.
    """

    alerts = []

    if packets_df.empty:
        return alerts

    required_columns = {
        "source_ip",
        "destination_ip",
        "destination_port"
    }

    if not required_columns.issubset(packets_df.columns):
        raise ValueError("Packet data is missing required columns")

    tcp_packets = packets_df[
        (packets_df["protocol"] == "TCP")
        & packets_df["source_ip"].notna()
        & packets_df["destination_ip"].notna()
        & packets_df["destination_port"].notna()
    ]

    grouped = tcp_packets.groupby(
        ["source_ip", "destination_ip"]
    )

    for (source_ip, destination_ip), group in grouped:

        unique_ports = sorted(
            group["destination_port"].dropna().unique().tolist()
        )

        if len(unique_ports) >= port_threshold:

            alerts.append({
                "alert_type": "Possible Port Scan",
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "severity": "High",
                "description": (
                    f"Source {source_ip} contacted "
                    f"{len(unique_ports)} unique TCP ports "
                    f"on {destination_ip}."
                ),
                "evidence": {
                    "unique_ports": unique_ports,
                    "port_count": len(unique_ports),
                    "threshold": port_threshold
                }
            })

    return alerts


def detect_suspicious_dns(
    packets_df,
    domain_length_threshold=50,
    query_threshold=20
):
    """
    Detect potentially suspicious DNS activity using
    unusually long domain names and high query volume.
    """

    alerts = []

    if packets_df.empty:
        return alerts

    required_columns = {"source_ip", "dns_query"}

    if not required_columns.issubset(packets_df.columns):
        raise ValueError("Packet data is missing required columns")

    dns_packets = packets_df[
        packets_df["dns_query"].notna()
        & packets_df["source_ip"].notna()
    ].copy()

    if dns_packets.empty:
        return alerts

    # Detection 1: Unusually long DNS domain names
    dns_packets["domain_length"] = (
        dns_packets["dns_query"].astype(str).str.len()
    )

    long_domains = dns_packets[
        dns_packets["domain_length"] > domain_length_threshold
    ]

    for _, packet in long_domains.iterrows():
        alerts.append({
            "alert_type": "Unusually Long DNS Query",
            "source_ip": packet["source_ip"],
            "destination_ip": packet.get("destination_ip"),
            "severity": "Medium",
            "description": (
                f"DNS query has a domain length of "
                f"{packet['domain_length']} characters."
            ),
            "evidence": {
                "domain": packet["dns_query"],
                "domain_length": int(packet["domain_length"]),
                "threshold": domain_length_threshold
            }
        })

    # Detection 2: High DNS query volume per source IP
    query_counts = dns_packets.groupby("source_ip").size()

    for source_ip, count in query_counts.items():
        if count > query_threshold:
            alerts.append({
                "alert_type": "High DNS Query Volume",
                "source_ip": source_ip,
                "destination_ip": None,
                "severity": "Medium",
                "description": (
                    f"Source {source_ip} generated "
                    f"{count} DNS queries."
                ),
                "evidence": {
                    "query_count": int(count),
                    "threshold": query_threshold
                }
            })

    return alerts


def detect_unusual_connections(
    packets_df,
    destination_threshold=10,
    connection_threshold=30,
    time_window_seconds=60
):
    """
    Detect unusual connection patterns within a time window.

    Flags:
    1. A source contacting many unique destination IPs.
    2. A source generating many TCP/UDP packets.
    """

    alerts = []

    if packets_df.empty:
        return alerts

    required_columns = {
        "source_ip",
        "destination_ip",
        "protocol",
        "timestamp"
    }

    if not required_columns.issubset(packets_df.columns):
        raise ValueError("Packet data is missing required columns")

    traffic = packets_df[
        packets_df["protocol"].isin(["TCP", "UDP"])
        & packets_df["source_ip"].notna()
        & packets_df["destination_ip"].notna()
        & packets_df["timestamp"].notna()
    ].copy()

    if traffic.empty:
        return alerts

    traffic["timestamp"] = pd.to_datetime(
        traffic["timestamp"],
        format="ISO8601",
        utc=True,
        errors="coerce"
    )

    traffic = traffic.dropna(subset=["timestamp"])

    for source_ip, group in traffic.groupby("source_ip"):

        group = group.sort_values("timestamp").reset_index(drop=True)

        left = 0

        for right in range(len(group)):

            while (
                group.loc[right, "timestamp"]
                - group.loc[left, "timestamp"]
            ).total_seconds() > time_window_seconds:
                left += 1

            window = group.iloc[left:right + 1]

            unique_destinations = sorted(
                window["destination_ip"].unique().tolist()
            )

            packet_count = len(window)

            # Detection 1: Many unique destination IPs
            if len(unique_destinations) >= destination_threshold:
                alerts.append({
                    "alert_type": "Multiple Destination Connections",
                    "source_ip": source_ip,
                    "destination_ip": None,
                    "severity": "Medium",
                    "description": (
                        f"Source {source_ip} contacted "
                        f"{len(unique_destinations)} unique destination IPs "
                        f"within {time_window_seconds} seconds."
                    ),
                    "evidence": {
                        "unique_destinations": unique_destinations,
                        "destination_count": len(unique_destinations),
                        "time_window_seconds": time_window_seconds
                    }
                })
                break

            # Detection 2: High packet volume
            if packet_count >= connection_threshold:
                alerts.append({
                    "alert_type": "High Connection Volume",
                    "source_ip": source_ip,
                    "destination_ip": None,
                    "severity": "Medium",
                    "description": (
                        f"Source {source_ip} generated "
                        f"{packet_count} TCP/UDP packets within "
                        f"{time_window_seconds} seconds."
                    ),
                    "evidence": {
                        "packet_count": packet_count,
                        "time_window_seconds": time_window_seconds
                    }
                })
                break

    return alerts


def run_all_detections(packets_df):
    """
    Run all available detection modules and
    return a unified list of security alerts.
    """

    all_alerts = []

    if packets_df.empty:
        return all_alerts

    # 1. Port scan detection
    port_scan_alerts = detect_port_scans(packets_df)
    all_alerts.extend(port_scan_alerts)

    # 2. Suspicious DNS detection
    dns_alerts = detect_suspicious_dns(packets_df)
    all_alerts.extend(dns_alerts)

    # 3. Unusual connection detection
    connection_alerts = detect_unusual_connections(packets_df)
    all_alerts.extend(connection_alerts)

    # 4. Statistical baseline anomaly detection
    baseline_alerts = detect_baseline_anomalies(packets_df)
    all_alerts.extend(baseline_alerts)

    # Add unique alert IDs
    for alert_number, alert in enumerate(all_alerts, start=1):
        alert["alert_id"] = f"NW-{alert_number:04d}"

    # Add MITRE ATT&CK mappings
    all_alerts = map_alerts_to_mitre(all_alerts)

    return all_alerts


