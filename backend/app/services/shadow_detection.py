from __future__ import annotations

from app.services.rule_utils import protocol_covers, service_covers, value_covers


def rule_covers(earlier_rule: dict, later_rule: dict) -> bool:
    return (
        value_covers(earlier_rule.get("source"), later_rule.get("source"))
        and value_covers(earlier_rule.get("destination"), later_rule.get("destination"))
        and protocol_covers(earlier_rule.get("protocol"), later_rule.get("protocol"))
        and service_covers(earlier_rule, later_rule)
    )


def detect_shadowed_rules(rules: list[dict]) -> list[dict]:
    shadows: list[dict] = []
    for later_index, later_rule in enumerate(rules):
        for earlier_rule in rules[:later_index]:
            if rule_covers(earlier_rule, later_rule):
                shadows.append(
                    {
                        "shadowed_rule": later_rule,
                        "shadowing_rule": earlier_rule,
                        "evidence": (
                            f"Rule {later_rule['rule_id']} is fully covered by earlier rule "
                            f"{earlier_rule['rule_id']} based on source, destination, protocol, and service."
                        ),
                    }
                )
                break
    return shadows
