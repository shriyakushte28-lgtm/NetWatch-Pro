
from scapy.all import Ether, IP, TCP, wrpcap

from core.packet_analyzer import analyze_pcap


def test_packet_analyzer_reads_tcp_packets(tmp_path):

    # Create controlled network traffic
    test_packets = [
        Ether() / IP(
            src="192.168.1.10",
            dst="192.168.1.20"
        ) / TCP(sport=5000, dport=443),

        Ether() / IP(
            src="192.168.1.20",
            dst="192.168.1.10"
        ) / TCP(sport=443, dport=5000)
    ]

    # Save packets as a temporary PCAP file
    pcap_path = tmp_path / "test_traffic.pcap"
    wrpcap(str(pcap_path), test_packets)

    # Read PCAP bytes
    file_bytes = pcap_path.read_bytes()

    # Analyze packets
    df = analyze_pcap(file_bytes)

    # Verify results
    assert len(df) == 2
    assert df.iloc[0]["protocol"] == "TCP"
    assert df.iloc[0]["source_ip"] == "192.168.1.10"
    assert df.iloc[0]["destination_ip"] == "192.168.1.20"
    assert df.iloc[0]["source_port"] == 5000
    assert df.iloc[0]["destination_port"] == 443

    print("\nPCAP ANALYSIS TEST PASSED!")
