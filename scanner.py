
import subprocess
import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"


def run_command(command):
    result = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr)

    return result.stdout


def scan_project(project_path):
    project = Path(project_path).resolve()

    if not project.is_dir():
        raise ValueError("Invalid project directory")

    REPORT_DIR.mkdir(exist_ok=True)

    sbom_path = REPORT_DIR / "sbom.json"
    vulnerability_path = REPORT_DIR / "vulnerabilities.json"

    # Generate SBOM using Syft
    run_command([
        "syft",
        f"dir:{project}",
        "-o",
        f"cyclonedx-json={sbom_path}"
    ])

    # Scan SBOM using Grype
    output = run_command([
        "grype",
        f"sbom:{sbom_path}",
        "-o",
        "json"
    ])

    # Save vulnerability results
    vulnerability_path.write_text(output)

    return json.loads(output)


if __name__ == "__main__":
    results = scan_project(BASE_DIR / "sample_project")

    matches = results.get("matches", [])

    print(f"\nONYX scan completed!")
    print(f"Total vulnerability matches: {len(matches)}")
