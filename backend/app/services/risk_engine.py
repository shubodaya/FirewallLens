from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from app.services.duplicate_detection import detect_conflicting_rules, detect_duplicate_rules
from app.services.rule_utils import (
    ADMIN_PORTS,
    DATABASE_PORTS,
    INSECURE_PORTS,
    SENSITIVE_PORTS,
    contains_any,
    days_since,
    extract_ports,
    has_broad_network,
    is_allow,
    is_any,
    is_internal_destination,
    is_public_source,
    service_is_any,
)
from app.services.shadow_detection import detect_shadowed_rules


SEVERITY_SCORE = {"low": 25, "medium": 50, "high": 75, "critical": 95}
SEVERITY_COUNTS = {"critical": 0, "high": 0, "medium": 0, "low": 0}


def _finding(
    finding_type: str,
    title: str,
    severity: str,
    affected_rule_ids: list[str],
    evidence: str,
    explanation: str,
    impact: str,
    recommended_fix: str,
    safer_example_rule: str | None = None,
    confidence: float = 0.9,
) -> dict[str, Any]:
    return {
        "finding_id": "",
        "finding_type": finding_type,
        "title": title,
        "severity": severity,
        "affected_rule_ids": affected_rule_ids,
        "evidence": evidence,
        "explanation": explanation,
        "impact": impact,
        "recommended_fix": recommended_fix,
        "safer_example_rule": safer_example_rule,
        "confidence": confidence,
    }


def _safer_example(rule: dict, source: str = "10.20.30.0/24", destination: str | None = None, port: str | None = None) -> str:
    dst = destination or rule.get("destination") or "10.10.10.10/32"
    service_port = port or rule.get("port") or "443"
    return (
        f"allow source={source} destination={dst} protocol={rule.get('protocol') or 'tcp'} "
        f"port={service_port} logging=true description='Approved business access, owner, ticket, review date'"
    )


def _rule_findings(rule: dict, now: datetime) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    rule_id = str(rule["rule_id"])
    action_is_allow = is_allow(rule.get("action"))
    ports = extract_ports(rule.get("service"), rule.get("port"))
    broad_source = has_broad_network(rule.get("source"))
    broad_destination = has_broad_network(rule.get("destination"))

    if action_is_allow and is_any(rule.get("source")) and is_any(rule.get("destination")) and service_is_any(rule):
        findings.append(
            _finding(
                "any_any_allow",
                "Any-to-any allow rule",
                "critical",
                [rule_id],
                "Rule allows any source to any destination on any service.",
                "This rule bypasses least privilege and can unintentionally permit unrestricted traffic.",
                "A compromise anywhere in the permitted path can pivot broadly across the environment.",
                "Replace with explicit source, destination, protocol, and port requirements or remove the rule.",
                _safer_example(rule, source="10.20.30.0/24", destination="10.10.10.25/32", port="443"),
                0.98,
            )
        )

    if action_is_allow and broad_source and not (is_any(rule.get("source")) and is_any(rule.get("destination")) and service_is_any(rule)):
        findings.append(
            _finding(
                "overly_broad_source",
                "Overly broad source",
                "high",
                [rule_id],
                f"Source `{rule.get('source')}` is any, default route, or broader than /16.",
                "Broad source scopes make it difficult to prove who can initiate traffic.",
                "Attackers or unmanaged systems may reach sensitive services if another control fails.",
                "Restrict the source to approved subnets, management networks, VPN pools, or named host objects.",
                _safer_example(rule),
            )
        )

    if action_is_allow and broad_destination and not (is_any(rule.get("source")) and is_any(rule.get("destination")) and service_is_any(rule)):
        findings.append(
            _finding(
                "overly_broad_destination",
                "Overly broad destination",
                "high",
                [rule_id],
                f"Destination `{rule.get('destination')}` is any, default route, or broader than /16.",
                "Broad destination scopes increase blast radius and weaken change-control evidence.",
                "A single rule can accidentally expose multiple applications or network zones.",
                "Limit destination to the exact application hosts, VIPs, or destination subnets required.",
                _safer_example(rule, destination="10.10.10.25/32"),
            )
        )

    if action_is_allow and broad_source and (contains_any(ports, ADMIN_PORTS | DATABASE_PORTS) or service_is_any(rule)):
        sensitive_label = "any service" if service_is_any(rule) else f"ports {', '.join(map(str, sorted(ports & (ADMIN_PORTS | DATABASE_PORTS))))}"
        findings.append(
            _finding(
                "exposed_administrative_service",
                "Broad exposure of administrative or database service",
                "critical",
                [rule_id],
                f"Broad source `{rule.get('source')}` can reach {sensitive_label}.",
                "Administrative and database services should be restricted to tightly controlled management paths.",
                "Credential attacks, lateral movement, remote administration abuse, or direct data-store exposure may result.",
                "Restrict access to VPN, PAM, bastion, or management subnets and require logging.",
                _safer_example(rule, source="10.50.0.0/24"),
                0.95,
            )
        )

    if action_is_allow and contains_any(ports, INSECURE_PORTS | {139, 445}):
        exposed_smb = contains_any(ports, {139, 445}) and broad_source
        insecure_mgmt = contains_any(ports, INSECURE_PORTS)
        if exposed_smb or insecure_mgmt:
            findings.append(
                _finding(
                    "insecure_service",
                    "Insecure service permitted",
                    "high",
                    [rule_id],
                    f"Rule permits service/ports `{rule.get('service')}` / `{rule.get('port')}`.",
                    "Clear-text or broadly exposed legacy services are common paths for credential theft and exploitation.",
                    "Sensitive credentials, file shares, or management sessions may be exposed to untrusted networks.",
                    "Use encrypted alternatives, restrict scope, and remove SMB/FTP/Telnet exposure unless explicitly justified.",
                    _safer_example(rule, port="443"),
                )
            )

    if action_is_allow and is_public_source(rule.get("source")) and is_internal_destination(rule.get("destination")) and contains_any(ports, SENSITIVE_PORTS):
        findings.append(
            _finding(
                "risky_inbound_exposure",
                "Risky inbound exposure to internal destination",
                "high",
                [rule_id],
                f"Public or broad source `{rule.get('source')}` reaches internal destination `{rule.get('destination')}` on sensitive ports.",
                "Inbound exposure to internal address space should be mediated through hardened ingress controls.",
                "Internet-originated probing or exploitation may reach internal workloads directly.",
                "Publish the service through approved edge controls and narrow the source to known counterparties where possible.",
                _safer_example(rule, source="203.0.113.10/32"),
            )
        )

    if not rule.get("enabled", True):
        findings.append(
            _finding(
                "disabled_rule",
                "Disabled rule retained in policy",
                "low",
                [rule_id],
                "Rule is marked disabled.",
                "Disabled policy entries add review noise and may be re-enabled without current justification.",
                "Policy clutter slows incident review and increases change-control ambiguity.",
                "Remove disabled rules after confirming they are no longer required.",
                None,
                0.85,
            )
        )

    stale_reasons: list[str] = []
    hit_count = rule.get("hit_count")
    if hit_count == 0:
        stale_reasons.append("hit_count is 0")
    age = days_since(rule.get("last_used"), now=now)
    if age is not None and age > 90:
        stale_reasons.append(f"last_used is {age} days old")
    if stale_reasons:
        findings.append(
            _finding(
                "stale_rule",
                "Stale or unused rule",
                "medium" if action_is_allow else "low",
                [rule_id],
                "; ".join(stale_reasons),
                "Rules with no recent usage should be reviewed before they become permanent exceptions.",
                "Unused access increases attack surface and makes firewall reviews harder to defend.",
                "Validate with firewall logs and business owners, then disable or remove if no longer required.",
            )
        )

    if action_is_allow and not rule.get("logging", False) and (broad_source or broad_destination or contains_any(ports, SENSITIVE_PORTS) or service_is_any(rule)):
        findings.append(
            _finding(
                "missing_logging",
                "Missing logging on risky allow rule",
                "medium",
                [rule_id],
                "Logging is disabled or absent on an allow rule with broad or sensitive access.",
                "High-risk allow rules need logging for detection, troubleshooting, and audit evidence.",
                "Security teams may miss abuse or be unable to reconstruct incidents involving this path.",
                "Enable session logging or equivalent firewall logging and send events to central monitoring.",
            )
        )

    missing_docs = []
    if not str(rule.get("name") or "").strip():
        missing_docs.append("name")
    if not str(rule.get("description") or "").strip():
        missing_docs.append("description")
    if missing_docs:
        findings.append(
            _finding(
                "missing_documentation",
                "Missing rule documentation",
                "low",
                [rule_id],
                f"Missing fields: {', '.join(missing_docs)}.",
                "Firewall rules should explain ownership, business purpose, and review context.",
                "Undocumented rules are harder to approve, troubleshoot, or safely remove.",
                "Add a clear name, owner, ticket/change reference, business justification, and review date.",
            )
        )

    return findings


def _relationship_findings(rules: list[dict]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for duplicate in detect_duplicate_rules(rules):
        findings.append(
            _finding(
                "duplicate_rule",
                "Duplicate rule set",
                "medium",
                duplicate["rule_ids"],
                duplicate["evidence"],
                "Duplicate rules make policy order harder to reason about and can hide outdated entries.",
                "Redundant rules increase operational complexity and may preserve access after a cleanup.",
                "Keep the newest approved rule with the best documentation and remove the duplicates.",
            )
        )

    for conflict in detect_conflicting_rules(rules):
        findings.append(
            _finding(
                "conflicting_rule",
                "Conflicting rule actions",
                "high",
                conflict["rule_ids"],
                conflict["evidence"],
                "Conflicting actions for the same traffic depend on firewall order and may not match design intent.",
                "Teams can misunderstand whether access is actually permitted or denied.",
                "Resolve the intended outcome, remove the losing rule, and document rule order requirements.",
            )
        )

    for shadow in detect_shadowed_rules(rules):
        shadowed = shadow["shadowed_rule"]
        shadowing = shadow["shadowing_rule"]
        findings.append(
            _finding(
                "shadowed_rule",
                "Shadowed rule",
                "medium",
                [str(shadowed["rule_id"]), str(shadowing["rule_id"])],
                shadow["evidence"],
                "The later rule may never be evaluated because an earlier broader rule already matches the traffic.",
                "Shadowed rules create false assurance and can conceal overly permissive access.",
                "Move the specific rule above the broad rule if it is required, or remove it if redundant.",
            )
        )
    return findings


def _score_rules(rules: list[dict], findings: list[dict]) -> None:
    scores: dict[str, list[int]] = defaultdict(list)
    additive: dict[str, int] = defaultdict(int)
    for finding in findings:
        base_score = SEVERITY_SCORE[finding["severity"]]
        for rule_id in finding["affected_rule_ids"]:
            scores[str(rule_id)].append(base_score)
            if finding["severity"] in {"medium", "low"}:
                additive[str(rule_id)] += 5

    for rule in rules:
        rule_id = str(rule["rule_id"])
        if not scores[rule_id]:
            rule["risk_score"] = 10 if is_allow(rule.get("action")) else 5
        else:
            rule["risk_score"] = min(100, max(scores[rule_id]) + additive[rule_id])


def _executive_summary(summary: dict) -> str:
    critical = summary["severity_counts"]["critical"]
    high = summary["severity_counts"]["high"]
    if critical:
        posture = "critical exposure requiring immediate policy review"
    elif high:
        posture = "high-risk rules that should be remediated through least-privilege tightening"
    elif summary["total_findings"]:
        posture = "moderate hygiene and policy-order issues"
    else:
        posture = "a clean baseline with no detected high-risk policy issues"
    return (
        f"FirewallLens analysed {summary['total_rules']} rules and identified {summary['total_findings']} findings. "
        f"The policy shows {posture}. Prioritize critical and high findings first, then remove duplicates, stale rules, "
        "and documentation gaps through normal change control."
    )


def analyse_rules(rules: list[dict]) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    normalised_rules = [dict(rule) for rule in rules]
    findings: list[dict[str, Any]] = []
    for rule in normalised_rules:
        findings.extend(_rule_findings(rule, now))
    findings.extend(_relationship_findings(normalised_rules))

    for index, finding in enumerate(findings, start=1):
        finding["finding_id"] = f"F-{index:04d}"

    _score_rules(normalised_rules, findings)
    severity_counts = dict(SEVERITY_COUNTS)
    for finding in findings:
        severity_counts[finding["severity"]] += 1
    average_score = (
        round(sum(rule.get("risk_score", 0) for rule in normalised_rules) / len(normalised_rules), 1)
        if normalised_rules
        else 0
    )
    summary = {
        "total_rules": len(normalised_rules),
        "total_findings": len(findings),
        "severity_counts": severity_counts,
        "average_risk_score": average_score,
    }
    summary["executive_summary"] = _executive_summary(summary)
    return {"rules": normalised_rules, "findings": findings, "summary": summary}
