
def analyze_cookies(response):

    findings = []

    # Retrieve cookies from HTTP response
    try:
        cookies = response.raw.headers.getlist("Set-Cookie")
    except (AttributeError, TypeError):
        cookies = []

    for cookie in cookies:

        # Normalize cookie attributes
        parts = [
            item.strip().lower()
            for item in cookie.split(";")
        ]

        attributes = {
            "Secure": "secure" in parts,
            "HttpOnly": "httponly" in parts,
            "SameSite": any(
                item.startswith("samesite=")
                for item in parts
            )
        }

        # Check missing attributes
        for attribute, present in attributes.items():

            if not present:

                severity = (
                    "Medium"
                    if attribute in ("Secure", "HttpOnly")
                    else "Low"
                )

                findings.append({
                    "category": "Cookie Security",
                    "name": f"Cookie missing {attribute}",
                    "severity": severity,
                    "status": "Missing",
                    "description": (
                        f"A returned cookie does not contain "
                        f"the {attribute} attribute."
                    ),
                    "recommendation": (
                        f"Review whether the {attribute} "
                        "attribute should be enabled."
                    )
                })

    return findings


# Standalone test
if __name__ == "__main__":

    class MockHeaders:
        def getlist(self, name):
            return [
                "sessionid=abc123; Path=/; HttpOnly",
                "theme=dark; Path=/; Secure; SameSite=Lax"
            ]

    class MockRaw:
        headers = MockHeaders()

    class MockResponse:
        raw = MockRaw()

    results = analyze_cookies(MockResponse())

    for finding in results:
        print(
            finding["name"],
            "|",
            finding["severity"],
            "|",
            finding["status"]
        )
