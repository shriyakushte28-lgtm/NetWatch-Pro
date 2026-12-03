
import pytest

from core.network_scanner import (
    validate_network,
    parse_nmap_xml
)


def test_validate_private_network():
    result = validate_network("192.168.0.0/24")
    assert result == "192.168.0.0/24"


def test_reject_public_network():
    with pytest.raises(ValueError):
        validate_network("8.8.8.0/24")


def test_parse_nmap_xml():

    xml_data = """
    <nmaprun>
        <host>
            <status state="up"/>
            <address addr="192.168.0.1" addrtype="ipv4"/>
            <address addr="AA:BB:CC:DD:EE:FF"
                     addrtype="mac"
                     vendor="Test Vendor"/>
            <hostnames>
                <hostname name="router" type="PTR"/>
            </hostnames>
        </host>
    </nmaprun>
    """

    devices = parse_nmap_xml(xml_data)

    assert len(devices) == 1
    assert devices[0]["ip_address"] == "192.168.0.1"
    assert devices[0]["hostname"] == "router"
    assert devices[0]["vendor"] == "Test Vendor"
