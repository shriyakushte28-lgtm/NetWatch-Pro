
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.packet_analyzer import analyze_pcap
from detection.detection_engine import run_all_detections


pcap_path = Path("tests/attack_traffic.pcap")

with pcap_path.open("rb") as file:
    file_bytes = file.read()

packets_df = analyze_pcap(file_bytes)

print("\nTotal packets analyzed:", len(packets_df))

alerts = run_all_detections(packets_df)

print("\n========== SECURITY ALERTS ==========")

if not alerts:
    print("No suspicious activity detected.")

else:
    for alert in alerts:
        print("\nAlert ID:", alert["alert_id"])
        print("Type:", alert["alert_type"])
        print("Severity:", alert["severity"])
        print("Source IP:", alert["source_ip"])
        print("Description:", alert["description"])
        print("Evidence:", alert["evidence"])

print("\nTotal alerts generated:", len(alerts))
