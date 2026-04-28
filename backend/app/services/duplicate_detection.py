from __future__ import annotations

from collections import defaultdict

from app.services.rule_utils import stable_rule_key


def detect_duplicate_rules(rules: list[dict]) -> list[dict]:
    groups: dict[tuple[str, ...], list[dict]] = defaultdict(list)
    for rule in rules:
        groups[stable_rule_key(rule, include_action=True)].append(rule)

    duplicates: list[dict] = []
    for group in groups.values():
        if len(group) > 1:
            duplicates.append(
                {
                    "rules": group,
                    "rule_ids": [rule["rule_id"] for rule in group],
                    "evidence": "Rules share the same action, source, destination, protocol, and service/port.",
                }
            )
    return duplicates


def detect_conflicting_rules(rules: list[dict]) -> list[dict]:
    groups: dict[tuple[str, ...], list[dict]] = defaultdict(list)
    for rule in rules:
        groups[stable_rule_key(rule, include_action=False)].append(rule)

    conflicts: list[dict] = []
    for group in groups.values():
        actions = {rule.get("action") for rule in group}
        if len(actions) > 1:
            conflicts.append(
                {
                    "rules": group,
                    "rule_ids": [rule["rule_id"] for rule in group],
                    "evidence": "Rules match the same traffic but use different actions.",
                }
            )
    return conflicts
