from __future__ import annotations

import csv
import io
import json
from typing import Any

from app.services.rule_utils import normalize_action, normalize_text, parse_bool, parse_int


FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "rule_id": ("rule_id", "id", "rule id", "ruleid", "policy id", "policyid", "sequence", "seq", "number", "no."),
    "name": ("name", "rule name", "policy name", "object name"),
    "action": ("action", "permit/deny", "decision", "rule action"),
    "source_zone": ("source_zone", "source zone", "src zone", "from zone", "from"),
    "source": ("source", "src", "srcaddr", "source address", "source ip", "source network", "source subnet"),
    "destination_zone": ("destination_zone", "destination zone", "dst zone", "to zone", "to"),
    "destination": (
        "destination",
        "dst",
        "dstaddr",
        "destination address",
        "destination ip",
        "destination network",
        "dest",
    ),
    "service": ("service", "application", "app", "service object", "services"),
    "protocol": ("protocol", "proto", "ip protocol"),
    "port": ("port", "ports", "dst port", "destination port", "service port", "tcp/udp port"),
    "enabled": ("enabled", "status", "active", "disabled"),
    "logging": ("logging", "log", "log enabled", "logging enabled"),
    "description": ("description", "comment", "comments", "notes", "documentation"),
    "hit_count": ("hit_count", "hits", "hit count", "hitcount", "usage", "packets"),
    "last_used": ("last_used", "last used", "last hit", "last_seen", "last seen"),
    "created_by": ("created_by", "created by", "owner", "requestor", "requester"),
    "created_date": ("created_date", "created date", "created", "date created", "created_at"),
}

DEFAULT_RULE = {
    "rule_id": "",
    "name": "",
    "action": "allow",
    "source_zone": "",
    "source": "any",
    "destination_zone": "",
    "destination": "any",
    "service": "any",
    "protocol": "any",
    "port": "any",
    "enabled": True,
    "logging": False,
    "description": "",
    "hit_count": None,
    "last_used": "",
    "created_by": "",
    "created_date": "",
    "risk_score": 0,
}


def _clean_header(value: str) -> str:
    return " ".join(str(value or "").replace("_", " ").replace("-", " ").strip().lower().split())


def _build_header_map(headers: list[str]) -> dict[str, str]:
    cleaned = {_clean_header(header): header for header in headers}
    mapping: dict[str, str] = {}
    for canonical, aliases in FIELD_ALIASES.items():
        for alias in aliases:
            key = _clean_header(alias)
            if key in cleaned:
                mapping[canonical] = cleaned[key]
                break
    return mapping


def _normalise_row(row: dict[str, Any], index: int) -> dict[str, Any]:
    mapping = _build_header_map(list(row.keys()))
    rule = dict(DEFAULT_RULE)
    for canonical in DEFAULT_RULE:
        if canonical in {"risk_score"}:
            continue
        source_column = mapping.get(canonical)
        if source_column is not None:
            rule[canonical] = normalize_text(row.get(source_column))

    rule["rule_id"] = rule["rule_id"] or str(index)
    rule["name"] = rule["name"]
    rule["action"] = normalize_action(rule["action"])
    rule["source"] = rule["source"] or "any"
    rule["destination"] = rule["destination"] or "any"
    rule["service"] = rule["service"] or "any"
    rule["protocol"] = rule["protocol"] or "any"
    rule["port"] = rule["port"] or "any"
    enabled_raw = row.get(mapping["enabled"]) if "enabled" in mapping else None
    logging_raw = row.get(mapping["logging"]) if "logging" in mapping else None
    if "enabled" in mapping and _clean_header(mapping["enabled"]) == "disabled":
        rule["enabled"] = not parse_bool(enabled_raw, default=False)
    else:
        rule["enabled"] = parse_bool(enabled_raw, default=True)
    rule["logging"] = parse_bool(logging_raw, default=False)
    rule["hit_count"] = parse_int(rule["hit_count"])
    rule["risk_score"] = 0
    return rule


def _parse_json(raw_text: str) -> list[dict[str, Any]]:
    payload = json.loads(raw_text)
    if isinstance(payload, dict):
        payload = payload.get("rules", payload.get("policies", []))
    if not isinstance(payload, list):
        raise ValueError("JSON input must be a list of firewall rules or an object with a rules array.")
    return [_normalise_row({str(k): v for k, v in item.items()}, index) for index, item in enumerate(payload, start=1)]


def _parse_csv(raw_text: str) -> list[dict[str, Any]]:
    sample = raw_text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample)
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(raw_text), dialect=dialect)
    if not reader.fieldnames:
        raise ValueError("CSV input must include a header row.")
    rows = [_normalise_row(row, index) for index, row in enumerate(reader, start=1)]
    if not rows:
        raise ValueError("No firewall rules were found in the submitted input.")
    return rows


def parse_rules(raw_text: str, vendor: str = "generic") -> list[dict[str, Any]]:
    text = normalize_text(raw_text)
    if not text:
        raise ValueError("No firewall rules were provided.")
    if text[0] in "[{":
        return _parse_json(text)
    return _parse_csv(text)
