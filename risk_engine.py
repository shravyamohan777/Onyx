
import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"


SEVERITY_SCORES = {
    "Critical": 10,
    "High": 8,
    "Medium": 5,
    "Low": 2,
    "Negligible": 1,
    "Unknown": 0
}




def calculate_risk(match):

    vulnerability = match.get("vulnerability", {})
    artifact = match.get("artifact", {})

    vulnerability_id = vulnerability.get("id", "Unknown")
    package = artifact.get("name", "Unknown")
    installed_version = artifact.get("version", "Unknown")
    severity = vulnerability.get("severity", "Unknown")

    # Extract CVSS score
    cvss_records = vulnerability.get("cvss", [])

    cvss_scores = [
        item.get("metrics", {}).get("baseScore")
        for item in cvss_records
        if isinstance(item.get("metrics", {}).get("baseScore"), (int, float))
    ]

    cvss_score = max(cvss_scores) if cvss_scores else None

    # Extract EPSS probability and percentile
    epss_records = vulnerability.get("epss", [])

    valid_epss = [
        item for item in epss_records
        if isinstance(item.get("epss"), (int, float))
    ]

    epss_record = max(
        valid_epss,
        key=lambda item: item["epss"],
        default=None
    )

    epss_probability = (
        epss_record.get("epss") if epss_record else None
    )

    epss_percentile = (
        epss_record.get("percentile") if epss_record else None
    )

    # Calculate ONYX composite risk score
    if cvss_score is not None and epss_probability is not None:

        risk_score = (
            0.6 * cvss_score * 10
            + 0.4 * epss_probability * 100
        )

    elif cvss_score is not None:

        risk_score = cvss_score * 10

    elif epss_probability is not None:

        risk_score = epss_probability * 100

    else:

        fallback_scores = {
            "Critical": 95,
            "High": 80,
            "Medium": 55,
            "Low": 25,
            "Negligible": 5
        }

        risk_score = fallback_scores.get(severity, 0)

    risk_score = round(min(max(risk_score, 0), 100), 2)

    # Assign priority
    if risk_score >= 85:
        priority = "Critical"
    elif risk_score >= 65:
        priority = "High"
    elif risk_score >= 40:
        priority = "Medium"
    else:
        priority = "Low"

    # Extract remediation information
    fix = vulnerability.get("fix", {})

    fixed_versions = fix.get("versions", [])

    fix_available = (
        fix.get("state") == "fixed"
        or bool(fixed_versions)
        or bool(fix.get("available"))
    )

    return {
        "vulnerability_id": vulnerability_id,
        "package": package,
        "installed_version": installed_version,
        "severity": severity,
        "cvss_score": cvss_score,
        "epss_probability": epss_probability,
        "epss_percentile": epss_percentile,
        "grype_risk": vulnerability.get("risk"),
        "fix_available": fix_available,
        "fixed_versions": fixed_versions,
        "risk_score": risk_score,
        "priority": priority
    }


def generate_recommendation(finding):

    package = finding["package"]
    fixed_versions = finding["fixed_versions"]

    if fixed_versions:
        recommended_version = fixed_versions[0]

        return (
            f"Upgrade {package} from "
            f"{finding['installed_version']} "
            f"to version {recommended_version} "
            f"or a compatible later patched version."
        )

    return (
        f"No fixed version is currently listed. "
        f"Review the security advisory for {package} "
        f"and consider replacing or isolating the dependency."
    )



def generate_risk_report():

    input_file = REPORT_DIR / "vulnerabilities.json"
    output_file = REPORT_DIR / "risk_report.json"

    with open(input_file, "r") as file:
        data = json.load(file)

    matches = data.get("matches", [])

    findings = []

    for match in matches:
        finding = calculate_risk(match)

        finding["recommendation"] = generate_recommendation(
            finding
        )

        findings.append(finding)

    findings.sort(
        key=lambda item: item["risk_score"],
        reverse=True
    )

    report = {
        "total_findings": len(findings),
        "findings": findings
    }

    with open(output_file, "w") as file:
        json.dump(report, file, indent=4)

    print("\nONYX Risk Analysis Completed!")
    print(f"Total findings: {len(findings)}")

    for finding in findings[:10]:
        print(
            f"{finding['package']} | "
            f"{finding['vulnerability_id']} | "
            f"{finding['priority']} | "
            f"Score: {finding['risk_score']}"
        )
if __name__ == "__main__":
    generate_risk_report()