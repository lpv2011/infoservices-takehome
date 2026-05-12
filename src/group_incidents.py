from __future__ import annotations

import argparse
from collections import defaultdict
from typing import Any

from common import add_common_args, load_config, read_json, resolve_project_path, write_json


SEVERITY_RANK = {
    "low": 1,
    "medium": 2,
    "high": 3,
}


def unique_preserve_order(values: list[Any]) -> list[Any]:
    seen = set()
    output = []

    for value in values:
        key = str(value)
        if key not in seen:
            seen.add(key)
            output.append(value)

    return output


def severity_max(items: list[dict[str, Any]]) -> str:
    if not items:
        return "low"

    return max(
        (str(item.get("severity", "low")) for item in items),
        key=lambda severity: SEVERITY_RANK.get(severity, 0),
    )


def confidence_for_group(items: list[dict[str, Any]]) -> float:
    if not items:
        return 0.0

    confidences = [float(item.get("confidence", 0.0)) for item in items]
    max_confidence = max(confidences)
    avg_confidence = sum(confidences) / len(confidences)

    # Reward groups that combine multiple related entities, but cap confidence.
    diversity_bonus = min(0.08, max(0, len(items) - 1) * 0.02)

    return round(min(0.99, (max_confidence * 0.7) + (avg_confidence * 0.3) + diversity_bonus), 4)


def collect_mitre(items: list[dict[str, Any]]) -> list[dict[str, str]]:
    mappings = []

    for item in items:
        for mapping in item.get("mitre_mappings", []):
            mappings.append(
                {
                    "technique_id": mapping.get("technique_id", ""),
                    "technique_name": mapping.get("technique_name", ""),
                }
            )

    deduped = []
    seen = set()

    for mapping in mappings:
        key = mapping["technique_id"]
        if key and key not in seen:
            seen.add(key)
            deduped.append(mapping)

    return deduped


def collect_entities(items: list[dict[str, Any]]) -> dict[str, list[str]]:
    users = []
    hosts = []

    for item in items:
        entity_id = str(item.get("entity_id", ""))
        entity_type = str(item.get("entity_type", ""))

        if entity_type == "user":
            users.append(entity_id)
        elif entity_type == "host":
            hosts.append(entity_id)

    return {
        "users": sorted(unique_preserve_order(users)),
        "hosts": sorted(unique_preserve_order(hosts)),
    }


def collect_evidence(items: list[dict[str, Any]], limit: int = 12) -> list[str]:
    evidence = []

    for item in items:
        entity_id = item.get("entity_id", "unknown")
        for statement in item.get("evidence", []):
            evidence.append(f"{entity_id}: {statement}")

    return unique_preserve_order(evidence)[:limit]


def collect_recommended_actions(items: list[dict[str, Any]]) -> list[str]:
    actions = []

    for item in items:
        actions.extend(item.get("recommended_actions", []))

    if not actions:
        actions = [
            "Review related entity timelines.",
            "Validate activity against expected business behavior.",
        ]

    return unique_preserve_order(actions)[:8]


def infer_group_stage(items: list[dict[str, Any]]) -> str:
    stages = [str(item.get("likely_attack_stage", "unknown")) for item in items]
    joined = " ".join(stages).lower()

    if "command_and_control" in joined or "exfiltration" in joined:
        if "lateral" in joined:
            return "lateral_movement_to_command_and_control_or_exfiltration"
        return "command_and_control_or_exfiltration"

    if "lateral" in joined and "credential" in joined:
        return "credential_access_or_lateral_movement"

    if "lateral" in joined:
        return "lateral_movement"

    if "execution" in joined:
        return "execution"

    if "discovery" in joined:
        return "discovery"

    return "unknown"


def related_hosts_from_raw_snippets(item: dict[str, Any]) -> set[str]:
    """
    Extract host-looking IDs from raw snippets.

    This is intentionally simple and deterministic. It helps connect a suspicious
    user triage item to affected hosts without relying on labels.
    """
    hosts = set()

    for snippet in item.get("raw_evidence_snippets", []):
        tokens = str(snippet).replace("=", " ").replace(",", " ").split()
        for token in tokens:
            if token.startswith("C") and len(token) >= 5:
                hosts.add(token)

    return hosts


def build_relationship_graph(triage_items: list[dict[str, Any]]) -> dict[str, set[str]]:
    """
    Create lightweight relationships between users and hosts using raw evidence snippets.
    """
    graph: dict[str, set[str]] = defaultdict(set)

    for item in triage_items:
        entity_id = str(item.get("entity_id", ""))
        entity_type = str(item.get("entity_type", ""))

        if entity_type == "user":
            for host in related_hosts_from_raw_snippets(item):
                graph[entity_id].add(host)
                graph[host].add(entity_id)

        elif entity_type == "host":
            for snippet in item.get("raw_evidence_snippets", []):
                tokens = str(snippet).replace("=", " ").replace(",", " ").split()
                for token in tokens:
                    if token.startswith("U") and len(token) >= 5:
                        graph[entity_id].add(token)
                        graph[token].add(entity_id)

    return graph


def connected_component(seed: str, graph: dict[str, set[str]], allowed_entities: set[str]) -> set[str]:
    visited = set()
    stack = [seed]

    while stack:
        node = stack.pop()
        if node in visited or node not in allowed_entities:
            continue

        visited.add(node)

        for neighbor in graph.get(node, set()):
            if neighbor in allowed_entities and neighbor not in visited:
                stack.append(neighbor)

    return visited


def group_by_relationships(triage_items: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """
    First-pass grouping by shared user/host relationships from evidence snippets.
    """
    entity_to_item = {
        str(item["entity_id"]): item
        for item in triage_items
    }
    allowed_entities = set(entity_to_item)
    graph = build_relationship_graph(triage_items)

    groups = []
    assigned = set()

    for entity_id in sorted(allowed_entities):
        if entity_id in assigned:
            continue

        component = connected_component(entity_id, graph, allowed_entities)

        if len(component) > 1:
            group = [entity_to_item[item_id] for item_id in sorted(component)]
            groups.append(group)
            assigned.update(component)

    leftovers = [
        item
        for item in triage_items
        if str(item["entity_id"]) not in assigned
    ]

    return groups + [[item] for item in leftovers]


def should_merge_by_mitre_or_stage(group_a: list[dict[str, Any]], group_b: list[dict[str, Any]]) -> bool:
    ids_a = {
        mapping["technique_id"]
        for item in group_a
        for mapping in item.get("mitre_mappings", [])
    }
    ids_b = {
        mapping["technique_id"]
        for item in group_b
        for mapping in item.get("mitre_mappings", [])
    }

    shared_mitre = ids_a.intersection(ids_b)

    stages_a = {str(item.get("likely_attack_stage", "")) for item in group_a}
    stages_b = {str(item.get("likely_attack_stage", "")) for item in group_b}
    shared_stage = stages_a.intersection(stages_b)

    # Merge singleton host groups that clearly share C2/exfil or discovery context.
    if shared_mitre.intersection({"T1041", "T1105", "T1087", "T1046"}):
        return True

    if any("command_and_control" in stage for stage in shared_stage):
        return True

    if any("discovery" in stage for stage in shared_stage):
        return True

    return False


def merge_contextual_groups(groups: list[list[dict[str, Any]]]) -> list[list[dict[str, Any]]]:
    """
    Second-pass grouping by similar MITRE mapping/stage.
    """
    merged: list[list[dict[str, Any]]] = []

    for group in groups:
        placed = False

        for existing in merged:
            if should_merge_by_mitre_or_stage(existing, group):
                existing.extend(group)
                placed = True
                break

        if not placed:
            merged.append(group)

    # Deduplicate items inside each group.
    output = []
    for group in merged:
        seen = set()
        deduped = []
        for item in group:
            entity_id = str(item["entity_id"])
            if entity_id not in seen:
                seen.add(entity_id)
                deduped.append(item)
        output.append(deduped)

    return output


def build_incident(incident_number: int, items: list[dict[str, Any]]) -> dict[str, Any]:
    entities = collect_entities(items)
    mappings = collect_mitre(items)
    severity = severity_max(items)
    confidence = confidence_for_group(items)
    stage = infer_group_stage(items)
    evidence = collect_evidence(items)
    actions = collect_recommended_actions(items)

    grouping_reasons = []

    if entities["users"] and entities["hosts"]:
        grouping_reasons.append("Suspicious users and hosts were connected through shared raw evidence snippets.")

    technique_ids = [mapping["technique_id"] for mapping in mappings]
    if technique_ids:
        grouping_reasons.append(f"Entities share related MITRE ATT&CK context: {', '.join(technique_ids)}.")

    if len(items) > 1:
        grouping_reasons.append("Multiple suspicious entities had related stages or overlapping investigation context.")
    else:
        grouping_reasons.append("Single suspicious entity retained as a standalone incident for analyst review.")

    return {
        "incident_id": f"INC-{incident_number:03d}",
        "severity": severity,
        "confidence": confidence,
        "entities": entities,
        "likely_attack_stage": stage,
        "mitre_mappings": mappings,
        "evidence": evidence,
        "grouping_reasons": grouping_reasons,
        "recommended_actions": actions,
        "source_entities": [
            {
                "entity_id": item.get("entity_id"),
                "entity_type": item.get("entity_type"),
                "ml_score": item.get("ml_score"),
                "severity": item.get("severity"),
                "confidence": item.get("confidence"),
            }
            for item in items
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Group suspicious entities into incidents.")
    add_common_args(parser)
    parser.add_argument("--triage", required=True, help="AI triage JSON path.")
    parser.add_argument("--output", required=True, help="Output incidents JSON path.")
    args = parser.parse_args()

    # Load config for consistency and future grouping thresholds.
    load_config(args.config)

    triage_data = read_json(args.triage)
    triage_items = triage_data.get("triage", [])

    if not isinstance(triage_items, list):
        raise ValueError("Triage JSON must contain a list under key 'triage'.")

    triage_items = [
        item
        for item in triage_items
        if float(item.get("confidence", 0.0)) > 0
    ]

    relationship_groups = group_by_relationships(triage_items)
    contextual_groups = merge_contextual_groups(relationship_groups)

    # Sort highest severity/confidence first.
    contextual_groups = sorted(
        contextual_groups,
        key=lambda group: (
            SEVERITY_RANK.get(severity_max(group), 0),
            confidence_for_group(group),
            len(group),
        ),
        reverse=True,
    )

    incidents = [
        build_incident(index + 1, group)
        for index, group in enumerate(contextual_groups)
    ]

    output = {
        "generation_method": "deterministic_relationship_and_context_grouping",
        "incident_count": len(incidents),
        "grouping_strategy": [
            "Shared user/host relationships extracted from raw evidence snippets.",
            "Similar MITRE ATT&CK mappings.",
            "Similar likely attack stages.",
            "Severity based on maximum entity severity.",
            "Confidence based on max and average entity confidence with small diversity bonus.",
        ],
        "incidents": incidents,
    }

    write_json(output, args.output)

    print(f"Wrote incidents to: {resolve_project_path(args.output)}")
    print(f"Incident count: {len(incidents)}")


if __name__ == "__main__":
    main()