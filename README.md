# WebSecure-Audit

A Python-based website security assessment tool developed as part of the Future Interns Cyber Security Internship Task 1.

## Project Overview

WebSecure-Audit performs basic website security checks to identify potential security misconfigurations and generate assessment reports.

The project combines Python-based HTTP analysis, Nmap port scanning, and OWASP ZAP passive security observations.

## Features

- URL validation
- Public IP address validation
- HTTP response inspection
- Security header analysis
- Cookie security analysis
- Risk classification
- HTML and JSON report generation
- Nmap TCP port scanning
- JSON scan evidence collection
- OWASP ZAP passive security testing

## Technology Stack

- Python 3.10+
- Requests
- Nmap
- OWASP ZAP
- Java 21
- HTML and JSON
- Python unittest

## Project Structure

```text
WebSecure-Audit/
├── config/
├── evidence/
├── reports/
├── src/
│   ├── __init__.py
│   ├── main.py
│   ├── url_validator.py
│   ├── header_analyzer.py
│   ├── cookie_analyzer.py
│   ├── risk_classifier.py
│   ├── report_generator.py
│   ├── nmap_scanner.py
│   └── evidence_manager.py
├── templates/
├── tests/
│   └── test_nmap_scanner.py
├── README.md
└── requirements.txt
```

## Installation

1. Install Python 3.10 or newer.
2. Install Nmap and ensure it is available in PATH.
3. Install OWASP ZAP and the required Java runtime.
4. Open the project directory in VS Code.
5. Install the Python dependency:

```bash
pip install requests
```

## Usage

Run the website assessment application:

```bash
python -m src.main
```

Enter a website URL when prompted.

Run the Nmap scanner separately:

```bash
python -m src.nmap_scanner
```

Run automated tests:

```bash
python -m unittest discover -s tests -v
```

## Evidence and Reports

The project stores assessment artifacts in:

- `evidence/` – Nmap scan evidence and OWASP ZAP passive reports
- `reports/` – Generated website assessment reports

## Testing

The Nmap target validation unit tests have been executed successfully.

A local HTTP server was also used to test the website audit workflow and report generation.

OWASP ZAP passive analysis was performed against the local test server.

## Limitations

- This project performs basic security checks and is not a replacement for a comprehensive professional penetration test.
- Automated findings require manual verification.
- Nmap performs active network probing.
- ZAP passive alerts depend on observed HTTP traffic.
- Testing was performed against local systems during development.
- No exploitation or unauthorized testing is performed by the application.

## Ethical Use

Use WebSecure-Audit only against systems you own or have explicit permission to assess.

## Author

Cyber Security Internship Project – Future Interns

## Disclaimer

This tool is intended for educational and authorized security assessment purposes only.
