
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, flash, Response
import csv
import io
from pathlib import Path
import json

from scanner import scan_project
from risk_engine import generate_risk_report
from dependency_analyzer import analyze_dependencies

app = Flask(__name__)

print("TEMPLATE FOLDER:", app.template_folder)
print("APP LOCATION:", Path(__file__).resolve())

app.secret_key = "onyx-local-development-key"

BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"
HISTORY_FILE = REPORT_DIR / "scan_history.json"


def load_report():

    report_file = REPORT_DIR / "risk_report.json"

    if not report_file.exists():
        return []

    with open(report_file, "r") as file:
        data = json.load(file)

    return data.get("findings", [])


def save_scan_history(project, findings):

    REPORT_DIR.mkdir(exist_ok=True)

    history_dir = REPORT_DIR / "history"
    history_dir.mkdir(exist_ok=True)

    history = []

    if HISTORY_FILE.exists():
        with open(HISTORY_FILE, "r") as file:
            history = json.load(file)

    counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0
    }

    for finding in findings:
        severity = finding.get("severity", "Unknown")

        if severity in counts:
            counts[severity] += 1

    scan_id = datetime.now().strftime("%Y%m%d_%H%M%S_%f")

    report_filename = f"scan_{scan_id}.json"
    report_path = history_dir / report_filename

    with open(report_path, "w") as file:
        json.dump({"findings": findings}, file, indent=4)

    scan_record = {
        "scan_id": scan_id,
        "project": project.name,
        "date": datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
        "total": len(findings),
        "counts": counts,
        "report_file": report_filename
    }

    history.insert(0, scan_record)

    with open(HISTORY_FILE, "w") as file:
        json.dump(history, file, indent=4)


@app.route("/")
def dashboard():

    findings = load_report()

    counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0
    }

    for finding in findings:
        severity = finding.get("severity", "Unknown")

        if severity in counts:
            counts[severity] += 1

    return render_template(
        "index.html",
        findings=findings,
        total=len(findings),
        critical=counts["Critical"],
        high=counts["High"],
        medium=counts["Medium"],
        low=counts["Low"]
    )


@app.route("/scan", methods=["POST"])
def scan():

    project_path = request.form.get("project_path", "").strip()

    try:
        project = Path(project_path).expanduser().resolve()
        project.relative_to(BASE_DIR)

        if not project.is_dir():
            raise ValueError("Project directory does not exist.")

        if project == BASE_DIR or project == REPORT_DIR:
            raise ValueError("Please select a project folder.")

        # Run vulnerability scan and generate SBOM
        scan_project(project)

        # Generate vulnerability risk report
        generate_risk_report()

        # Analyze direct and transitive dependencies
        dependency_results = analyze_dependencies(
            REPORT_DIR / "sbom.json",
            project
        )

        # Save dependency analysis
        dependency_report_path = REPORT_DIR / "dependency_report.json"

        with open(dependency_report_path, "w") as file:
            json.dump(dependency_results, file, indent=4)

        # Save scan history
        findings = load_report()
        save_scan_history(project, findings)

        flash("Security scan completed successfully!", "success")

    except ValueError as error:
        flash(str(error), "error")

    except Exception:
        app.logger.exception("Scan failed")
        flash("Scan failed. Check the terminal for details.", "error")

    return redirect(url_for("dashboard"))


@app.route("/download-report")
def download_report():

    findings = load_report()

    output = io.StringIO()

    fieldnames = [
        "vulnerability_id",
        "package",
        "installed_version",
        "severity",
        "cvss_score",
        "epss_probability",
        "epss_percentile",
        "grype_risk",
        "risk_score",
        "priority",
        "fix_available",
        "fixed_versions",
        "recommendation"
    ]

    writer = csv.DictWriter(output, fieldnames=fieldnames)

    writer.writeheader()

    for finding in findings:

        row = finding.copy()

        row["fixed_versions"] = ", ".join(
            row.get("fixed_versions", [])
        )

        writer.writerow({
            field: row.get(field, "")
            for field in fieldnames
        })

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition":
            "attachment; filename=onyx-vulnerability-report.csv"
        }
    )


@app.route("/history")
def scan_history():

    history = []

    if HISTORY_FILE.exists():
        with open(HISTORY_FILE, "r") as file:
            history = json.load(file)

    return render_template(
        "history.html",
        history=history
    )


@app.route("/dependencies")
def dependencies():

    dependency_report_path = REPORT_DIR / "dependency_report.json"

    if dependency_report_path.exists():
        with open(dependency_report_path, "r") as file:
            dependency_data = json.load(file)
    else:
        dependency_data = {
            "total_packages": 0,
            "direct_dependencies": 0,
            "transitive_dependencies": 0,
            "unclassified_dependencies": 0,
            "dependencies": []
        }

    # Temporary diagnostic checks
    template_path = Path(app.root_path) / "templates" / "dependencies.html"

    print("ACTUAL TEMPLATE:", template_path)
    print("FILE EXISTS:", template_path.exists())
    print("HAS NAV:", "<nav>" in template_path.read_text())

    return render_template(
        "dependencies.html",
        data=dependency_data
    )


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
