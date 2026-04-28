from __future__ import annotations


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def build_remediation_plan(findings: list[dict]) -> list[dict]:
    plan: list[dict] = []
    sorted_findings = sorted(findings, key=lambda finding: SEVERITY_ORDER.get(finding["severity"], 9))
    for index, finding in enumerate(sorted_findings, start=1):
        plan.append(
            {
                "priority": index,
                "severity": finding["severity"],
                "finding_type": finding["finding_type"],
                "affected_rule_ids": finding["affected_rule_ids"],
                "action": finding["recommended_fix"],
                "validation": "Re-run FirewallLens and confirm the finding is closed, then review live firewall hit counts.",
            }
        )
    return plan
