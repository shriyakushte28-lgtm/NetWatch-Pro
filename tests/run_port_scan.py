import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.network_scanner import scan_device_ports

target = "192.168.0.107"

print(f"\nScanning authorized device: {target}\n")

ports = scan_device_ports(target)

if not ports:
    print("No open ports found.")

for port in ports:
    print(port)

print(f"\nOpen ports found: {len(ports)}")