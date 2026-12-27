
def classify_risk(findings):

    severity_scores = {
        "High": 3,
        "Medium": 2,
        "Low": 1,
        "Informational": 0
    }

    total_score = 0
    high_count = 0
    medium_count = 0
    low_count = 0

    for finding in findings:

        severity = finding.get("severity", "Low")

        total_score += severity_scores.get(severity, 1)

        if severity == "High":
            high_count += 1

        elif severity == "Medium":
            medium_count += 1

        elif severity == "Low":
            low_count += 1

    # Determine overall risk
    if high_count > 0:
        overall_risk = "High"

    elif medium_count >= 2:
        overall_risk = "High"

    elif medium_count == 1 or low_count >= 3:
        overall_risk = "Medium"

    elif low_count > 0:
        overall_risk = "Low"

    else:
        overall_risk = "Informational"

    return {
        "overall_risk": overall_risk,
        "total_findings": len(findings),
        "high": high_count,
        "medium": medium_count,
        "low": low_count,
        "risk_score": total_score
    }


# Standalone test
if __name__ == "__main__":

    sample_findings = [
        {"severity": "Medium"},
        {"severity": "Medium"},
        {"severity": "Low"},
        {"severity": "Informational"}
    ]

    result = classify_risk(sample_findings)

    print("\nWEBSECURE AUDIT - RISK SUMMARY")
    print("--------------------------------")

    for key, value in result.items():
        print(f"{key.replace('_', ' ').title()}: {value}")
