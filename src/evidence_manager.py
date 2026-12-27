
import os
import json
from datetime import datetime


def save_scan_evidence(target, results):
    try:
        evidence_dir = os.path.join(
            os.path.dirname(os.path.dirname(__file__)),
            "evidence"
        )

        os.makedirs(evidence_dir, exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"scan_{timestamp}.json"
        filepath = os.path.join(evidence_dir, filename)

        evidence = {
            "target": target,
            "scan_date": datetime.now().isoformat(),
            "results": results
        }

        with open(filepath, "w", encoding="utf-8") as file:
            json.dump(evidence, file, indent=4)

        print(f"Evidence saved successfully: {filepath}")
        return filepath

    except (OSError, TypeError, ValueError) as error:
        print(f"Error saving evidence: {error}")
        return None
