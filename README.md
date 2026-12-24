
# ONYX
### Software Supply Chain Security & Vulnerability Risk Analyzer

ONYX is a Python-based security analysis tool designed to inspect software dependencies, generate Software Bills of Materials (SBOMs), and identify known vulnerabilities in third-party packages.

It combines Syft and Grype with a custom risk-scoring engine to provide a consolidated view of dependency risks through a Flask-based web dashboard.

## Features

- **SBOM Generation:** Generates CycloneDX SBOMs using Syft.
- **Vulnerability Detection:** Uses Grype to identify known vulnerabilities in software dependencies.
- **Risk Prioritization:** Calculates custom risk scores using CVSS and EPSS data.
- **Dependency Analysis:** Identifies direct, transitive, and unclassified dependencies.
- **Interactive Dashboard:** Displays vulnerability findings with severity summaries, charts, search, filtering, and sorting.
- **Scan History:** Maintains records of previous scans.
- **Report Export:** Exports vulnerability findings as CSV files.

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, Flask |
| Frontend | HTML, CSS, JavaScript |
| SBOM Generation | Syft |
| Vulnerability Scanning | Grype |
| Risk Assessment | Custom Python risk engine |
| SBOM Format | CycloneDX JSON |
| Version Control | Git, GitHub |

## How It Works

1. The user selects a local software project directory.
2. Syft scans the project and generates a CycloneDX SBOM.
3. Grype analyzes the SBOM for known vulnerabilities.
4. The risk engine evaluates vulnerability information using CVSS and EPSS data.
5. The dependency analyzer classifies packages based on the available dependency information.
6. Flask presents the results through the ONYX dashboard.

## Project Structure

```text
Onyx/
│
├── app.py
├── scanner.py
├── risk_engine.py
├── dependency_analyzer.py
├── requirements.txt
├── README.md
├── .gitignore
│
├── sample_project/
│   └── requirements.txt
│
├── templates/
│   ├── index.html
│   ├── history.html
│   └── dependencies.html
│
└── static/
    └── style.css
```

## Installation and Setup

### Prerequisites

- Python 3.10 or later
- Syft
- Grype
- pip

### 1. Clone the repository

```bash
git clone https://github.com/shravyamohan777/Onyx.git
cd Onyx
```

### 2. Install Syft and Grype

Install both tools using their official installation instructions:

- Syft: https://github.com/anchore/syft
- Grype: https://github.com/anchore/grype

### 3. Create a virtual environment

```bash
python -m venv venv
```

Activate it on macOS/Linux:

```bash
source venv/bin/activate
```

On Windows:

```bash
venv\Scripts\activate
```

### 4. Install Python dependencies

```bash
pip install -r requirements.txt
```

### 5. Run ONYX

```bash
python app.py
```

Open the following address in your browser:

```text
http://127.0.0.1:5000
```

## Current Scope and Limitations

- Dependency classification currently uses `requirements.txt` and the available CycloneDX dependency graph.
- Vulnerability detection depends on the vulnerability data available to Grype.
- Risk scores are custom ONYX prioritization scores and are not official CVSS scores.
- The application currently analyzes local project directories.

## Future Improvements

- Support for additional package ecosystems and lockfiles.
- Software license analysis.
- Improved dependency risk visualization.
- Automated security testing.
- Enhanced scan comparison and reporting.

## Disclaimer

ONYX is an educational cybersecurity project intended for local software supply-chain security analysis. Its findings should be reviewed and validated before being used for production security decisions.
## Screenshots

### Main Dashboard
The ONYX dashboard provides an overview of detected vulnerabilities and their severity distribution.

![ONYX Dashboard](screenshots/dashboard.png)

### Vulnerability Findings
Detailed vulnerability analysis with CVSS, EPSS, custom risk scores, fix availability and remediation recommendations.

![Vulnerability Findings](screenshots/findings.png)

### Dependency Analysis
Displays direct, transitive and unclassified dependencies identified during the scan.

![Dependency Analysis](screenshots/dependencies.png)

### Scan History
Maintains a record of previous security scans and their results.

![Scan History](screenshots/history.png)