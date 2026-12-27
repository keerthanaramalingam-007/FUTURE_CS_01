
import socket
import ipaddress
import requests
from urllib.parse import urlparse

from urllib.parse import urlparse

from src.url_validator import validate_url
from src.header_analyzer import analyze_headers
from src.cookie_analyzer import analyze_cookies
from src.risk_classifier import classify_risk
from src.report_generator import generate_report


def check_public_website(hostname):
    """
    Allow only hostnames resolving to public IP addresses.
    Prevent accidental requests to private/internal networks.
    """

    try:
        addresses = socket.getaddrinfo(
            hostname, None, type=socket.SOCK_STREAM
        )

        if not addresses:
            return False

        for address in addresses:
            ip = ipaddress.ip_address(address[4][0])

            if not ip.is_global:
                return False

        return True

    except (socket.gaierror, ValueError):
        return False


def run_audit():

    print("\n======================================")
    print("         WEBSECURE AUDIT")
    print("   Website Vulnerability Assessment")
    print("======================================")

    url = input("\nEnter website URL: ").strip()

    # Step 1: Validate URL
    try:
        validate_url(url)
        parsed_url = urlparse(url)

        print("\n[+] URL validation successful.")

    except ValueError as error:
        print("\n[-] Invalid URL:", error)
        return

    # Step 2: Check public destination
    if not check_public_website(parsed_url.hostname):
        print("\n[-] Website does not resolve exclusively")
        print("    to public IP addresses. Audit stopped.")
        return

    # Step 3: Fetch HTTP response
    print("\n[+] Connecting to website...")

    response = None

    try:
        response = requests.get(
            url,
            timeout=10,
            allow_redirects=False,
            stream=True,
            headers={
                "User-Agent": "WebSecure-Audit/1.0"
            }
        )

        print("[+] Connection successful.")
        print("[+] HTTP Status:", response.status_code)

        if 300 <= response.status_code < 400:
            print(
                "[!] Redirect detected. "
                "Redirect destination will not be followed."
            )

    except requests.RequestException as error:
        print("\n[-] Connection failed:", error)
        return

    try:
        # Step 4: Analyze security headers
        print("\n[+] Analyzing security headers...")

        findings = analyze_headers(
            response.headers,
            parsed_url.scheme == "https"
        )

        # Step 5: Analyze cookies
        print("[+] Analyzing cookie security...")

        cookie_findings = analyze_cookies(response)

        findings.extend(cookie_findings)

        # Step 6: Classify risks
        print("[+] Classifying vulnerabilities...")

        risk_summary = classify_risk(findings)

        # Step 7: Display assessment
        print("\n======================================")
        print("           AUDIT RESULTS")
        print("======================================")

        print("Website:", url)
        print("Overall Risk:", risk_summary["overall_risk"])
        print("Total Findings:", risk_summary["total_findings"])
        print("High:", risk_summary["high"])
        print("Medium:", risk_summary["medium"])
        print("Low:", risk_summary["low"])

        print("\nDetailed Findings:")

        if not findings:
            print("No findings detected.")

        for index, finding in enumerate(findings, start=1):
            print(f"\n{index}. {finding['name']}")
            print("   Severity:", finding["severity"])
            print("   Status:", finding["status"])
            print("   Recommendation:", finding["recommendation"])

        # Step 8: Generate reports
        print("\n[+] Generating assessment reports...")

        generate_report(
            url,
            findings,
            risk_summary
        )

        print("\n======================================")
        print("       AUDIT COMPLETED")
        print("======================================")

    finally:
        response.close()


if __name__ == "__main__":
    run_audit()
