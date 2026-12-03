import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.network_scanner import scan_network

devices = scan_network("192.168.0.0/24")

print("\nNETWATCH PRO - DISCOVERED DEVICES\n")

for device in devices:
    print(device)

print(f"\nTotal devices discovered: {len(devices)}")