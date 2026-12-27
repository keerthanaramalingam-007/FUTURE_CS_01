
from config.settings import REQUIRED_HEADERS


def analyze_headers(headers, is_https):

    findings = []

    for header, details in REQUIRED_HEADERS.items():

        if header == "strict-transport-security" and not is_https:
            continue

        if header not in headers:

            findings.append({
                "category": "Security Headers",
                "name": details["name"],
                "severity": details["severity"],
                "status": "Missing",
                "description": details["description"],
                "recommendation": (
                    f"Review and configure the {header} header."
                )
            })

        else:

            findings.append({
                "category": "Security Headers",
                "name": details["name"],
                "severity": "Informational",
                "status": "Present",
                "description": (
                    f"The {header} header is present. "
                    "Its configuration needs review."
                ),
                "recommendation": "Review the header value."
            })

    return findings


if __name__ == "__main__":

    sample_headers = {
        "content-security-policy": "default-src 'self'",
        "x-content-type-options": "nosniff"
    }

    results = analyze_headers(sample_headers, True)

    for finding in results:
        print(
            finding["name"],
            "-",
            finding["status"],
            "-",
            finding["severity"]
        )
