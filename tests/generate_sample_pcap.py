
from scapy.all import Ether, IP, TCP, UDP, ICMP, DNS, DNSQR, wrpcap

packets = [
    Ether() / IP(src="192.168.1.10", dst="192.168.1.20")
    / TCP(sport=5000, dport=443),

    Ether() / IP(src="192.168.1.20", dst="192.168.1.10")
    / UDP(sport=53, dport=53000)
    / DNS(qr=1, qd=DNSQR(qname="example.com")),

    Ether() / IP(src="192.168.1.15", dst="192.168.1.20")
    / ICMP(),

    Ether() / IP(src="192.168.1.10", dst="8.8.8.8")
    / UDP(sport=53001, dport=53)
    / DNS(rd=1, qd=DNSQR(qname="google.com"))
]

wrpcap("sample_traffic.pcap", packets)

print("Sample PCAP created successfully!")
