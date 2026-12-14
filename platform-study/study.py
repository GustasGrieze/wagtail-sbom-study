"""Build dependency graphs and reconcile vulnerability findings."""

from collections import defaultdict, deque

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version


ROOT_PACKAGE = "wagtail"


def shortest_paths(edges):
    """Return the shortest path from Wagtail to each reachable package."""
    children = defaultdict(list)
    for edge in edges:
        children[edge["source"]].append(edge["target"])

    paths = {ROOT_PACKAGE: [ROOT_PACKAGE]}
    pending = deque([ROOT_PACKAGE])

    while pending:
        package = pending.popleft()
        for child in children[package]:
            if child not in paths:
                paths[child] = [*paths[package], child]
                pending.append(child)

    return paths


def build_graph(inspection):
    """Recover the dependencies of Wagtail from a saved pip inspection."""
    packages = {
        canonicalize_name(entry["metadata"]["name"]): entry["metadata"]
        for entry in inspection["installed"]
    }
    environment = inspection["environment"]
    requested_extras = defaultdict(set)
    processed_extras = {}
    pending = deque([ROOT_PACKAGE])
    edges_by_declaration = {}
    issues = []

    while pending:
        package = pending.popleft()
        active_extras = frozenset(requested_extras[package])
        if processed_extras.get(package) == active_extras:
            continue
        processed_extras[package] = active_extras

        metadata = packages.get(package)
        if metadata is None:
            issues.append({"missing_package": package})
            continue

        for declaration in metadata.get("requires_dist", []):
            requirement = Requirement(declaration)
            if requirement.marker is not None and not any(
                requirement.marker.evaluate({**environment, "extra": extra})
                for extra in active_extras | {""}
            ):
                continue

            target = canonicalize_name(requirement.name)
            installed_version = packages.get(target, {}).get("version")
            version_satisfies = installed_version is not None and (
                not requirement.specifier
                or requirement.specifier.contains(installed_version)
            )
            edges_by_declaration[package, target, declaration] = {
                "source": package,
                "target": target,
                "constraint": str(requirement.specifier),
                "declaration": declaration,
                "target_version": installed_version,
                "satisfies": version_satisfies,
            }

            # A later dependency can request more extras for an already-visited package.
            previous_extras = set(requested_extras[target])
            requested_extras[target].update(requirement.extras)
            if target not in processed_extras or requested_extras[target] != previous_extras:
                pending.append(target)

    edges = [edges_by_declaration[key] for key in sorted(edges_by_declaration)]
    paths = shortest_paths(edges)
    direct_dependencies = {
        edge["target"] for edge in edges if edge["source"] == ROOT_PACKAGE
    }
    nodes = {}
    for package in sorted(processed_extras.keys() & packages.keys() & paths.keys()):
        path = paths[package]
        nodes[package] = {
            "version": packages[package]["version"],
            "extras": sorted(requested_extras[package]),
            "path": path,
            "depth": len(path) - 1,
            "direct": package in direct_dependencies,
        }

    return {
        "nodes": nodes,
        "edges": edges,
        "issues": issues,
        "unreachable": sorted(packages.keys() - nodes.keys()),
    }


def compare_graphs(before, after):
    """Compare package versions, dependency relationships and constraints."""
    before_nodes, after_nodes = before["nodes"], after["nodes"]
    before_constraints = {
        (edge["source"], edge["target"], edge["constraint"])
        for edge in before["edges"]
    }
    after_constraints = {
        (edge["source"], edge["target"], edge["constraint"])
        for edge in after["edges"]
    }
    before_relationships = {(source, target) for source, target, _ in before_constraints}
    after_relationships = {(source, target) for source, target, _ in after_constraints}

    version_changes = []
    for package in sorted(before_nodes.keys() & after_nodes.keys()):
        previous_version = before_nodes[package]["version"]
        current_version = after_nodes[package]["version"]
        if previous_version != current_version:
            version_changes.append(
                {"package": package, "before": previous_version, "after": current_version}
            )

    return {
        "added_packages": sorted(after_nodes.keys() - before_nodes.keys()),
        "removed_packages": sorted(before_nodes.keys() - after_nodes.keys()),
        "version_changes": version_changes,
        "added_relationships": sorted(after_relationships - before_relationships),
        "removed_relationships": sorted(before_relationships - after_relationships),
        "removed_constraints": sorted(before_constraints - after_constraints),
        "added_constraints": sorted(after_constraints - before_constraints),
    }


def canonical_aliases(reports):
    """Use a CVE identifier when a group of linked advisories contains one."""
    parents = {}

    def find_root(identifier):
        parents.setdefault(identifier, identifier)
        while parents[identifier] != identifier:
            parents[identifier] = parents[parents[identifier]]
            identifier = parents[identifier]
        return identifier

    for matches in reports.values():
        for match in matches:
            identifier = match["vulnerability"]["id"]
            find_root(identifier)
            for related in match.get("relatedVulnerabilities", []):
                parents[find_root(related["id"])] = find_root(identifier)

    groups = defaultdict(list)
    for identifier in parents:
        groups[find_root(identifier)].append(identifier)

    aliases = {}
    for identifiers in groups.values():
        canonical_id = min(identifiers, key=lambda value: (not value.startswith("CVE-"), value))
        aliases.update(dict.fromkeys(identifiers, canonical_id))

    return aliases


def versions_equal(first, second):
    try:
        return Version(first) == Version(second)
    except InvalidVersion:
        return first == second


def matches_installed_package(artifact, graph):
    """Check a Grype artifact against the Python packages in the dependency graph."""
    package = graph["nodes"].get(canonicalize_name(artifact["name"]))
    return (
        artifact["type"] == "python"
        and package is not None
        and versions_equal(artifact["version"], package["version"])
    )
