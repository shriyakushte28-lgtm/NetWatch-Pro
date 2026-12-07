
from datetime import datetime, timezone
from io import BytesIO

import pandas as pd
from scapy.all import PcapReader, IP, IPv6, TCP, UDP, ICMP, ARP, DNS, DNSQR


def analyze_pcap(file_bytes):
    packets_data = []

    with PcapReader(BytesIO(file_bytes)) as capture:

        for packet_number, packet in enumerate(capture, start=1):

            source_ip = None
            destination_ip = None
            source_port = None
            destination_port = None
            tcp_flags = None

            if IP in packet:
                source_ip = packet[IP].src
                destination_ip = packet[IP].dst

            elif IPv6 in packet:
                source_ip = packet[IPv6].src
                destination_ip = packet[IPv6].dst

            if TCP in packet:
                protocol = "TCP"
                source_port = packet[TCP].sport
                destination_port = packet[TCP].dport
                tcp_flags = str(packet[TCP].flags)

            elif UDP in packet:
                protocol = "UDP"
                source_port = packet[UDP].sport
                destination_port = packet[UDP].dport

            elif ICMP in packet:
                protocol = "ICMP"

            elif ARP in packet:
                protocol = "ARP"

            elif IP in packet:
                protocol = "Other IP"

            elif IPv6 in packet:
                protocol = "Other IPv6"

            else:
                protocol = "Other"

            dns_query = None

            if DNS in packet and packet[DNS].qd is not None:
                if DNSQR in packet:
                    dns_query = packet[DNSQR].qname.decode(
                        "utf-8", errors="replace"
                    ).rstrip(".")

            timestamp = datetime.fromtimestamp(
                float(packet.time),
                tz=timezone.utc
            ).isoformat()

            packets_data.append({
                "packet_number": packet_number,
                "timestamp": timestamp,
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "protocol": protocol,
                "source_port": source_port,
                "destination_port": destination_port,
                "packet_size": len(packet),
                "tcp_flags": tcp_flags,
                "dns_query": dns_query
            })

    return pd.DataFrame(packets_data)
