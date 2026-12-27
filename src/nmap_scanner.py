
import subprocess
import shutil
import os
import xml.etree.ElementTree as ET
from src.evidence_manager import save_scan_evidence


def validate_target(target):
    target = target.strip()

    if not target:
        raise ValueError("Target cannot be empty.")

    import ipaddress
    import re

    try:
        ipaddress.ip_address(target)
        return target
    except ValueError:
        pass

    domain_pattern = (
        r"^(?=.{1,253}$)"
        r"(?:[a-zA-Z0-9]"
        r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
        r"[a-zA-Z]{2,63}$"
    )

    if not re.fullmatch(domain_pattern, target):
        raise ValueError("Invalid domain or IP address.")

    return target


def scan_ports(target):
    target = validate_target(target)

    nmap_path = shutil.which("nmap")

    if not nmap_path:
        possible_path = r"C:\Program Files (x86)\Nmap\nmap.exe"

        if os.path.exists(possible_path):
            nmap_path = possible_path
        else:
            raise FileNotFoundError("Nmap installation not found.")

    command = [
        nmap_path,
        "-sT",
        "-T2",
        "-F",
        "-Pn",
        "-n",
        "--open",
        "-oX",
        "-",
        target
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=180
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr)

    root = ET.fromstring(result.stdout)
    open_ports = []

    for port in root.findall(".//port"):
        state = port.find("state")

        if state is not None and state.get("state") == "open":
            service = port.find("service")

            open_ports.append({
                "port": port.get("portid"),
                "protocol": port.get("protocol"),
                "service": service.get("name") if service is not None else "unknown"
            })

    return open_ports


if __name__ == "__main__":
    try:
        target = "127.0.0.1"
        results = scan_ports(target)
        print("Open ports:", results)
        save_scan_evidence(target, results)
        print("Scan completed successfully.")

    except Exception as error:
        print("Error:", error)
