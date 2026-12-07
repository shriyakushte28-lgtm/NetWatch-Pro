
from datetime import datetime
from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, wrpcap


packets = []
base_time = datetime(2026, 12, 8, 10, 0, 0).timestamp()


def add_packet(packet, offset):
    packet.time = base_time + offset
    packets.append(packet)


# 1. Simulated TCP port scanning
for i, port in enumerate([21, 22, 23, 80, 443]):
    packet = (
        Ether()
        / IP(src="192.168.1.50", dst="192.168.1.20")
        / TCP(sport=5000 + i, dport=port, flags="S")
    )
    add_packet(packet, i)


# 2. Simulated unusually long DNS query
long_domain = "a" * 60 + ".example.com"

packet = (
    Ether()
    / IP(src="192.168.1.51", dst="8.8.8.8")
    / UDP(sport=53000, dport=53)
    / DNS(rd=1, qd=DNSQR(qname=long_domain))
)
add_packet(packet, 10)


# 3. Simulated high DNS query volume
for i in range(21):
    packet = (
        Ether()
        / IP(src="192.168.1.52", dst="8.8.8.8")
        / UDP(sport=54000 + i, dport=53)
        / DNS(rd=1, qd=DNSQR(qname=f"host{i}.example.com"))
    )
    add_packet(packet, 11 + i)


# 4. Simulated connections to multiple destinations
for i in range(10):
    packet = (
        Ether()
        / IP(
            src="192.168.1.53",
            dst=f"192.168.2.{i + 1}"
        )
        / TCP(sport=55000 + i, dport=443, flags="S")
    )
    add_packet(packet, 35 + i)


# 5. Simulated high connection volume
for i in range(30):
    packet = (
        Ether()
        / IP(src="192.168.1.54", dst="192.168.1.60")
        / TCP(sport=56000 + i, dport=443, flags="S")
    )
    add_packet(packet, 45 + i * 0.5)


wrpcap("tests/attack_traffic.pcap", packets)

print("Attack simulation PCAP created successfully!")
print("Total packets:", len(packets))
