
import json
import re
from pathlib import Path
from collections import defaultdict, deque


def normalize_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def read_direct_dependencies(project_path):
    requirements_file = Path(project_path) / "requirements.txt"
    direct_dependencies = set()

    if not requirements_file.exists():
        return direct_dependencies

    with open(requirements_file, "r") as file:
        for line in file:
            line = line.strip()

            if not line or line.startswith("#") or line.startswith("-"):
                continue

            match = re.match(
                r"^([A-Za-z0-9][A-Za-z0-9._-]*)",
                line
            )

            if match:
                direct_dependencies.add(
                    normalize_name(match.group(1))
                )

    return direct_dependencies


def analyze_dependencies(sbom_path, project_path):

    with open(sbom_path, "r") as file:
        sbom = json.load(file)

    components = sbom.get("components", [])
    relationships = sbom.get("dependencies", [])

    direct_names = read_direct_dependencies(project_path)

    packages = {}

    for component in components:
        if component.get("type") != "library":
            continue

        name = component.get("name", "Unknown")
        version = component.get("version", "Unknown")
        purl = component.get("purl")

        if not purl:
            continue

        packages[purl] = {
            "name": name,
            "version": version,
            "purl": purl
        }

    graph = defaultdict(list)

    for relationship in relationships:
        parent = relationship.get("ref", "").split("?")[0]

        for child in relationship.get("dependsOn", []):
            child = child.split("?")[0]
            graph[parent].append(child)

    def get_package(ref):
        return packages.get(ref)

    direct_refs = set()

    for ref, package in packages.items():
        if normalize_name(package["name"]) in direct_names:
            direct_refs.add(ref)

    transitive_refs = set()

    for direct_ref in direct_refs:
        visited = set()
        queue = deque(graph.get(direct_ref, []))

        while queue:
            current = queue.popleft()

            if current in visited:
                continue

            visited.add(current)

            if current not in direct_refs:
                transitive_refs.add(current)

            queue.extend(graph.get(current, []))

    findings = []

    for ref, package in packages.items():

        if ref in direct_refs:
            dependency_type = "Direct"

        elif ref in transitive_refs:
            dependency_type = "Transitive"

        else:
            dependency_type = "Unclassified"

        findings.append({
            "package": package["name"],
            "version": package["version"],
            "dependency_type": dependency_type,
            "purl": package["purl"]
        })

    findings.sort(
        key=lambda item: (
            item["dependency_type"],
            item["package"].lower()
        )
    )

    return {
        "total_packages": len(findings),
        "direct_dependencies": sum(
            item["dependency_type"] == "Direct"
            for item in findings
        ),
        "transitive_dependencies": sum(
            item["dependency_type"] == "Transitive"
            for item in findings
        ),
        "unclassified_dependencies": sum(
            item["dependency_type"] == "Unclassified"
            for item in findings
        ),
        "dependencies": findings
    }
