"""Compare Wagtail study states using saved inventories and scanner reports."""

import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from study import build_graph, canonical_aliases, compare_graphs, matches_installed_package


STATE = re.compile(r"^[LW](?:B|[678][0-9])$")
RELEASES = ("6.3", "6.4", "7.0", "7.1", "7.2", "7.3", "7.4", "8.0", "8.1")
DB_BUILT = "2026-12-11T06:24:32Z"
GRYPE_VERSION = "0.122.1"


def read_json(file):
    return json.loads(file.read_bytes()) if file.is_file() and file.stat().st_size else None


def sha256(file):
    with file.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def csv_table(file, rows):
    if not rows:
        file.write_text("", encoding="utf-8")
        return
    with file.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]), delimiter=";")
        writer.writeheader()
        writer.writerows(rows)


def find_installations(roots):
    inputs = {}
    for root in roots:
        if manifest := read_json(root / "SHA256.json"):
            for name, digest in manifest.items():
                file = (root / name).resolve()
                if not file.is_relative_to(root) or sha256(file) != digest:
                    raise ValueError(f"Evidence checksum mismatch: {name}")
        for child in root.iterdir():
            if child.is_dir() and STATE.fullmatch(child.name):
                if child.name in inputs:
                    raise ValueError(f"Duplicate state in {child} and {inputs[child.name]}")
                inputs[child.name] = child
    return inputs


def write_json(file, data):
    file.write_text(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def require_comparable(report, expected_built):
    descriptor = report["descriptor"]
    if descriptor["version"] != GRYPE_VERSION:
        raise ValueError(f"Unexpected Grype version: {descriptor['version']}")
    status = descriptor["db"]["status"]
    if status["built"] != expected_built or not status["valid"]:
        raise ValueError(f"Unexpected or invalid Grype DB: {status}")


def normalize_package_version(package, version):
    try:
        version = Version(version)
    except InvalidVersion:
        pass
    return canonicalize_name(package), version


def os_packages(inventory, platform):
    if platform == "Debian":
        return {
            (name, architecture): version
            for name, version, architecture in inventory["packages"]
        }
    return {package["PackageName"]: package["State"] for package in inventory["packages"]}


def compare_os_inventories(before, after, platform):
    previous = os_packages(before, platform)
    current = os_packages(after, platform)
    previous_build = before.get("os", before.get("os_release"))
    current_build = after.get("os", after.get("os_release"))

    return {
        "added": sorted(current.keys() - previous.keys()),
        "removed": sorted(previous.keys() - current.keys()),
        "changed": [
            (package, previous[package], current[package])
            for package in sorted(previous.keys() & current.keys())
            if previous[package] != current[package]
        ],
        "system_build_changed": previous_build != current_build,
    }


def os_findings(system, state, report):
    if system == "Windows":
        info = (state or {}).get("updates", {})
        if info.get("status") != "OK":
            return info.get("status", "NO_DATA"), None, None
        return "OK", {(item["id"], item["revision"]) for item in info["items"]}, info["catalog_sha256"]
    if report is None:
        return "NO_DATA", None, None
    dedup = {(m["artifact"]["name"], m["vulnerability"]["id"]) for m in report["matches"]
             if m["artifact"]["type"] == "deb"}
    return "OK", dedup, report["descriptor"]["db"]["status"]["built"]


def compare_findings(before, after):
    return {
        "appeared": sorted(after - before),
        "persisted": sorted(before & after),
        "disappeared": sorted(before - after),
    }


def finding_key(match, aliases):
    package = canonicalize_name(match["artifact"]["name"])
    advisory = aliases[match["vulnerability"]["id"]]
    return package, advisory


def installation_files(installation):
    files = {}
    for item in installation.get("install", ()):
        package = item["metadata"]
        download = item["download_info"]
        path = unquote(urlsplit(download["url"]).path)
        files[canonicalize_name(package["name"])] = {
            "version": package["version"],
            "file": Path(path).name,
            "sha256": download.get("archive_info", {}).get("hashes", {}).get("sha256"),
        }
    return files


def native_binary_rows(state_name, platform, libraries):
    loaded_paths = {
        os.path.normcase(str(path).replace("\\", "/"))
        for path in libraries["all_loaded_after_jpeg"]
    }
    if platform == "Windows":
        loaded_paths = {path.lower() for path in loaded_paths}

    rows = []
    for package, record in libraries["native_files"].items():
        if not record:
            continue
        for file in record["files"]:
            path = file["installed_path"].replace("\\", "/")
            if platform == "Windows":
                path = path.lower()
            rows.append(
                {
                    "id": state_name,
                    "package": package,
                    "version": record["version"],
                    "record_path": file["record_path"],
                    "sha256": file["sha256"],
                    "observed_loaded_after_jpeg": path in loaded_paths,
                    "jpeg_codec_api_version": libraries["jpeg_codec"],
                }
            )
    return rows


def release_id(prefix, release):
    return prefix + release.replace(".", "")


def pairwise_comparisons(graphs, findings):
    adjacent_pairs = [
        (release_id(prefix, before), release_id(prefix, after))
        for prefix in "LW"
        for before, after in zip(RELEASES, RELEASES[1:])
    ]
    platform_pairs = [(release_id("L", release), release_id("W", release)) for release in RELEASES]

    comparisons = {}
    for kind, pairs in (("adjacent", adjacent_pairs), ("platform", platform_pairs)):
        for before, after in pairs:
            if before not in graphs or after not in graphs:
                continue

            comparison = {"kind": kind, **compare_graphs(graphs[before], graphs[after])}
            if before in findings and after in findings:
                comparison["python_findings"] = compare_findings(findings[before], findings[after])
            comparisons[f"{before}-{after}"] = comparison

    return comparisons


def comparison_matrices(graphs, findings):
    installation_ids = [release_id(prefix, release) for prefix in "LW" for release in RELEASES]
    finding_rows = []
    package_rows = []

    for package, advisory in sorted(set().union(*findings.values())):
        row = {"package": package, "id": advisory}
        for name in installation_ids:
            row[name] = int((package, advisory) in findings[name]) if name in findings else None
        finding_rows.append(row)

    all_packages = {package for graph in graphs.values() for package in graph["nodes"]}
    for package in sorted(all_packages):
        row = {"package": package}
        for name in installation_ids:
            package_node = graphs.get(name, {}).get("nodes", {}).get(package, {})
            row[name] = package_node.get("version")
        package_rows.append(row)

    return finding_rows, package_rows


def finding_history(findings):
    rows = []
    for prefix, platform in (("L", "Debian"), ("W", "Windows")):
        observed = {}
        for release in RELEASES:
            name = release_id(prefix, release)
            if name in findings:
                observed[release] = findings[name]

        complete = len(observed) == len(RELEASES)
        for finding in sorted(set().union(*observed.values())):
            appearances = [release for release, keys in observed.items() if finding in keys]
            series = "".join("1" if finding in keys else "0" for keys in observed.values())
            package, advisory = finding
            rows.append(
                {
                    "platform": platform,
                    "package": package,
                    "id": advisory,
                    "states_with_data": len(observed),
                    "first_observed_in": appearances[0],
                    "last_observed_in": appearances[-1],
                    "states_with_finding": len(appearances),
                    "returns_after_absence": bool(re.search(r"10+1", series)) if complete else None,
                    "present_in_every_release": len(appearances) == len(RELEASES) if complete else None,
                }
            )

    return rows


def compare_installation_files(wheels):
    rows = []
    for release in RELEASES:
        debian = wheels.get(release_id("L", release), {})
        windows = wheels.get(release_id("W", release), {})
        for package in sorted(debian.keys() & windows.keys()):
            left, right = debian[package], windows[package]
            if normalize_package_version(package, left["version"]) != normalize_package_version(
                package, right["version"]
            ):
                continue

            debian_hash, windows_hash = left["sha256"], right["sha256"]
            rows.append(
                {
                    "wagtail": release,
                    "package": package,
                    "version": left["version"],
                    "debian_file": left["file"],
                    "windows_file": right["file"],
                    "debian_sha256": debian_hash,
                    "windows_sha256": windows_hash,
                    "same_bytes": debian_hash == windows_hash if debian_hash and windows_hash else None,
                }
            )
    return rows


def analyze(inputs, reports, output, expected_built, evidence_stage):
    work = {}
    for name, state in inputs.items():
        python_scan = reports / f"{name}-python.json"
        os_scan = reports / f"{name}-os.json"
        entry = {
            "inspection": read_json(state / "inspect.json"), "sbom": read_json(state / "sbom.json"),
            "python_scan": read_json(python_scan) or read_json(state / "grype.json"),
            "os": read_json(state / "os.json"), "os_scan": read_json(os_scan),
        }
        for report in (entry["python_scan"], entry["os_scan"]):
            if report is not None:
                require_comparable(report, expected_built)
        work[name] = entry
    raw = {name: entry["python_scan"]["matches"] for name, entry in work.items()
           if entry["python_scan"] is not None}
    aliases = canonical_aliases(raw)
    graphs = {}
    findings = {}
    rows = []
    binary_rows = []
    os_deltas = {}
    wheels = {}
    evidence = {"stage": evidence_stage, "db_built": expected_built, "states": {}}
    for prefix, system, unit in (("L", "Debian", "package+advisory"), ("W", "Windows", "missing_update")):
        base_name = f"{prefix}B"
        baseline = work.get(base_name, {})
        base_os = baseline.get("os")
        _, base_finding, base_catalog = os_findings(system, base_os, baseline.get("os_scan"))
        for release in ("BASE", *RELEASES):
            name = base_name if release == "BASE" else release_id(prefix, release)
            current = work.get(name, {})
            row = {
                "id": name, "platform": system, "wagtail": release,
                "evidence_stage": evidence_stage, "python_inventory": "NO_DATA", "graph_packages": None,
                "direct": None, "transitive_only": None, "edges": None, "sbom_missing": None,
                "sbom_extra": None, "grype": "NO_DATA", "raw_matches": None, "all_groups": None,
                "installed_python_groups": None, "os_inventory": "NO_DATA", "os_added": None,
                "os_removed": None, "os_changed": None, "os_check": "NO_DATA",
                "os_unit": unit, "os_total": None, "os_inherited": None, "os_new": None, "os_gone": None,
                "functionality": None,
            }
            meta = read_json(inputs[name].parent / "environment.json") if name in inputs else None
            status = (meta or {}).get("states", {}).get(name, {})
            row["functionality"] = status.get("site")
            if (inspection := current.get("inspection")) is not None:
                graph = build_graph(inspection)
                graphs[name] = graph
                row.update(python_inventory="OK", graph_packages=len(graph["nodes"]),
                           direct=sum(p["direct"] for p in graph["nodes"].values()),
                           edges=len(graph["edges"]))
                row["transitive_only"] = row["graph_packages"] - row["direct"] - 1
                write_json(output / f"{name}-graph.json", graph)
                if (sbom := current.get("sbom")) is not None:
                    installed = {normalize_package_version(p["metadata"]["name"], p["metadata"]["version"])
                                 for p in inspection["installed"]}
                    observed = {normalize_package_version(p["name"], p["version"])
                                for p in sbom["artifacts"] if p["type"] == "python"}
                    row.update(sbom_missing=len(installed - observed), sbom_extra=len(observed - installed))
                if name in raw:
                    all_groups = {finding_key(match, aliases) for match in raw[name]}
                    findings[name] = {
                        finding_key(match, aliases)
                        for match in raw[name]
                        if matches_installed_package(match["artifact"], graph)
                    }
                    row.update(grype="OK" if raw[name] else "OK_ZERO",
                               raw_matches=len(raw[name]), all_groups=len(all_groups),
                               installed_python_groups=len(findings[name]))
            os_data = current.get("os")
            if os_data is not None:
                row["os_inventory"] = "OK"
                if base_os is not None and release != "BASE":
                    diff = compare_os_inventories(base_os, os_data, system)
                    os_deltas[name] = diff
                    row.update(os_added=len(diff["added"]), os_removed=len(diff["removed"]),
                               os_changed=len(diff["changed"]))
            check, reported, catalog = os_findings(system, os_data, current.get("os_scan"))
            row["os_check"] = check
            if status.get("os_inventory") == "NOT_RUN":
                row.update(os_inventory="NOT_RUN", os_check="NOT_RUN")
            if reported is not None:
                row.update(os_total=len(reported), os_check="OK" if reported else "OK_ZERO")
                if base_finding is not None and release != "BASE" and base_catalog == catalog:
                    row.update(os_inherited=len(reported & base_finding), os_new=len(reported - base_finding),
                               os_gone=len(base_finding - reported))
            if name in inputs:
                if installation := read_json(inputs[name] / "install.json"):
                    wheels[name] = installation_files(installation)
                if libraries := read_json(inputs[name] / "libraries.json"):
                    binary_rows.extend(native_binary_rows(name, system, libraries))
                evidence["states"][name] = {"files": {
                    file.name: sha256(file) for file in sorted(inputs[name].glob("*.json"))
                }}
            rows.append(row)
    comparisons = pairwise_comparisons(graphs, findings)
    finding_rows, package_rows = comparison_matrices(graphs, findings)
    for name, file_rows in (
        ("summary", rows), ("finding-matrix", finding_rows), ("package-matrix", package_rows),
        ("native-binaries", binary_rows), ("finding-history", finding_history(findings)),
        ("installation-files", compare_installation_files(wheels)),
    ):
        csv_table(output / f"{name}.csv", file_rows)
    for name, data in (("pairwise-comparisons", comparisons), ("os-differences", os_deltas), ("input-provenance", evidence)):
        write_json(output / f"{name}.json", data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", nargs="+", type=lambda path: Path(path).resolve())
    parser.add_argument("--output", required=True, type=lambda path: Path(path).resolve())
    parser.add_argument("--stage", choices=["new", "previous-partial"], required=True)
    parser.add_argument("--reports", required=True, type=Path, help="Directory of saved Grype JSON reports")
    parser.add_argument("--db-built", default=DB_BUILT)
    config = parser.parse_args()
    if not config.reports.is_dir():
        parser.error("The Grype reports directory does not exist")
    inputs = find_installations(config.inputs)
    if not inputs:
        parser.error("No study state directories were found")
    config.output.mkdir(parents=True, exist_ok=False)
    analyze(inputs, config.reports, config.output, config.db_built, config.stage)


if __name__ == "__main__":
    main()
