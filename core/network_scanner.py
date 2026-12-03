
import ipaddress
import shutil
import subprocess
import xml.etree.ElementTree as ET


def validate_network(target):
    """Allow only private networks containing at most 256 addresses."""

    network = ipaddress.ip_network(target, strict=False)

    if not network.is_private:
        raise ValueError("Only private network ranges are allowed.")

    if network.num_addresses > 256:
        raise ValueError("Network range is too large. Maximum: 256 addresses.")

    return str(network)


def scan_network(target):
    """Discover reachable devices using Nmap XML output."""

    target = validate_network(target)

    nmap_path = shutil.which("nmap")

    if not nmap_path:
        raise FileNotFoundError("Nmap is not installed or not in PATH.")

    command = [
        nmap_path,
        "-sn",
        "-oX",
        "-",
        target
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=120
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr or "Nmap scan failed.")

    return parse_nmap_xml(result.stdout)


def parse_nmap_xml(xml_data):
    """Convert Nmap XML results into Python dictionaries."""

    root = ET.fromstring(xml_data)
    devices = []

    for host in root.findall("host"):

        status = host.find("status")

        if status is None or status.get("state") != "up":
            continue

        ip_address = None
        mac_address = None
        vendor = "Unknown"

        for address in host.findall("address"):

            if address.get("addrtype") == "ipv4":
                ip_address = address.get("addr")

            elif address.get("addrtype") == "mac":
                mac_address = address.get("addr")
                vendor = address.get("vendor") or "Unknown"

        hostname_element = host.find("./hostnames/hostname")

        hostname = (
            hostname_element.get("name")
            if hostname_element is not None
            else "Unknown"
        )

        if ip_address:
            devices.append({
                "ip_address": ip_address,
                "hostname": hostname,
                "mac_address": mac_address or "Unavailable",
                "vendor": vendor,
                "status": "Up"
            })

    return devices


def scan_device_ports(target_ip):
    """Scan common TCP ports on an authorized device."""

    import ipaddress

    address = ipaddress.ip_address(target_ip)

    if not address.is_private:
        raise ValueError("Only private IP addresses are allowed.")

    nmap_path = shutil.which("nmap")

    if not nmap_path:
        raise FileNotFoundError("Nmap not found.")

    command = [
        nmap_path,
        "-sT",
        "-sV",
        "--top-ports",
        "20",
        "-oX",
        "-",
        str(address)
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=120
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr or "Port scan failed.")

    root = ET.fromstring(result.stdout)

    ports_found = []

    for port in root.findall(".//port"):

        state = port.find("state")

        if state is None or state.get("state") != "open":
            continue

        service = port.find("service")

        ports_found.append({
            "port": port.get("portid"),
            "protocol": port.get("protocol"),
            "service": service.get("name", "Unknown")
                if service is not None else "Unknown",
            "product": service.get("product", "Unknown")
                if service is not None else "Unknown",
            "version": service.get("version", "Unknown")
                if service is not None else "Unknown"
        })

    return ports_found

