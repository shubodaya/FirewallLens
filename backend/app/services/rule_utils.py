from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Iterable


ANY_VALUES = {"", "any", "all", "*", "0.0.0.0/0", "::/0", "internet", "external"}
ALLOW_ACTIONS = {"allow", "permit", "accept", "pass", "allowed"}
DENY_ACTIONS = {"deny", "drop", "block", "reject"}

SERVICE_PORTS = {
    "ssh": {22},
    "rdp": {3389},
    "telnet": {23},
    "ftp": {20, 21},
    "http": {80},
    "https": {443},
    "smb": {139, 445},
    "winrm": {5985, 5986},
    "mysql": {3306},
    "postgres": {5432},
    "postgresql": {5432},
    "mssql": {1433},
    "sqlserver": {1433},
    "oracle": {1521},
}

ADMIN_PORTS = {22, 23, 443, 3389, 5985, 5986, 8080, 8443}
DATABASE_PORTS = {3306, 5432, 1433, 1521}
SENSITIVE_PORTS = ADMIN_PORTS | DATABASE_PORTS | {139, 445, 20, 21, 80}
INSECURE_PORTS = {20, 21, 23, 80}


def normalize_text(value: object) -> str:
    return str(value or "").strip()


def normalize_token(value: object) -> str:
    return re.sub(r"\s+", "", normalize_text(value).lower())


def normalize_action(value: object) -> str:
    token = normalize_token(value)
    if token in ALLOW_ACTIONS:
        return "allow"
    if token in DENY_ACTIONS:
        return "deny"
    return token or "allow"


def parse_bool(value: object, default: bool = False) -> bool:
    if value is None:
        return default
    token = normalize_token(value)
    if token in {"true", "yes", "y", "1", "enabled", "enable", "on", "log", "logged"}:
        return True
    if token in {"false", "no", "n", "0", "disabled", "disable", "off", "none"}:
        return False
    return default


def parse_int(value: object) -> int | None:
    text = normalize_text(value).replace(",", "")
    if not text:
        return None
    try:
        return int(float(text))
    except ValueError:
        return None


def split_values(value: str) -> list[str]:
    text = normalize_text(value)
    if not text:
        return []
    return [part.strip() for part in re.split(r"[;,]", text) if part.strip()]


def is_any(value: object) -> bool:
    text = normalize_token(value)
    if text in ANY_VALUES:
        return True
    parts = split_values(str(value or ""))
    return bool(parts) and all(normalize_token(part) in ANY_VALUES for part in parts)


def is_allow(action: object) -> bool:
    return normalize_action(action) == "allow"


def _extract_port_range(text: str) -> set[int]:
    ports: set[int] = set()
    for start, end in re.findall(r"\b(\d{1,5})\s*-\s*(\d{1,5})\b", text):
        start_int = int(start)
        end_int = int(end)
        if 0 < start_int <= end_int <= 65535 and end_int - start_int <= 200:
            ports.update(range(start_int, end_int + 1))
    return ports


def extract_ports(*values: object) -> set[int]:
    ports: set[int] = set()
    for value in values:
        text = normalize_text(value).lower()
        if not text:
            continue
        for service, mapped_ports in SERVICE_PORTS.items():
            if re.search(rf"\b{re.escape(service)}\b", text):
                ports.update(mapped_ports)
        ports.update(_extract_port_range(text))
        for number in re.findall(r"\b\d{1,5}\b", text):
            port = int(number)
            if 0 < port <= 65535:
                ports.add(port)
    return ports


def service_is_any(rule: dict) -> bool:
    if extract_ports(rule.get("service"), rule.get("port")):
        return False
    return is_any(rule.get("service")) or is_any(rule.get("port"))


def service_key(rule: dict) -> str:
    ports = sorted(extract_ports(rule.get("service"), rule.get("port")))
    protocol = normalize_token(rule.get("protocol")) or "any"
    if service_is_any(rule):
        return f"{protocol}:any"
    if ports:
        return f"{protocol}:{','.join(str(port) for port in ports)}"
    return f"{protocol}:{normalize_token(rule.get('service')) or normalize_token(rule.get('port')) or 'any'}"


def parse_networks(value: object) -> list[ipaddress._BaseNetwork]:
    networks: list[ipaddress._BaseNetwork] = []
    for part in split_values(normalize_text(value)):
        if normalize_token(part) in ANY_VALUES:
            continue
        try:
            if "/" in part:
                networks.append(ipaddress.ip_network(part, strict=False))
            else:
                networks.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            continue
    return networks


def has_broad_network(value: object, threshold: int = 16) -> bool:
    if is_any(value):
        return True
    for network in parse_networks(value):
        if network.version == 4 and network.prefixlen < threshold:
            return True
        if network.version == 6 and network.prefixlen < 48:
            return True
    return False


def is_public_source(value: object) -> bool:
    if is_any(value):
        return True
    networks = parse_networks(value)
    if not networks:
        token = normalize_text(value).lower()
        return token in {"internet", "wan", "outside", "external"}
    return any(not (net.is_private or net.is_loopback or net.is_link_local) for net in networks)


def is_internal_destination(value: object) -> bool:
    networks = parse_networks(value)
    return bool(networks) and all(net.is_private for net in networks)


def value_covers(earlier: object, later: object) -> bool:
    if is_any(earlier):
        return True
    if is_any(later):
        return False
    earlier_networks = parse_networks(earlier)
    later_networks = parse_networks(later)
    if earlier_networks and later_networks:
        return all(any(child.subnet_of(parent) for parent in earlier_networks) for child in later_networks)
    return normalize_token(earlier) == normalize_token(later)


def protocol_covers(earlier: object, later: object) -> bool:
    earlier_token = normalize_token(earlier) or "any"
    later_token = normalize_token(later) or "any"
    return earlier_token in {"any", "ip", "all", "*"} or earlier_token == later_token


def service_covers(earlier_rule: dict, later_rule: dict) -> bool:
    if service_is_any(earlier_rule):
        return True
    if service_is_any(later_rule):
        return False
    if not protocol_covers(earlier_rule.get("protocol"), later_rule.get("protocol")):
        return False
    earlier_ports = extract_ports(earlier_rule.get("service"), earlier_rule.get("port"))
    later_ports = extract_ports(later_rule.get("service"), later_rule.get("port"))
    if earlier_ports and later_ports:
        return later_ports.issubset(earlier_ports)
    return service_key(earlier_rule) == service_key(later_rule)


def stable_rule_key(rule: dict, include_action: bool = True) -> tuple[str, ...]:
    pieces = [
        normalize_token(rule.get("source")),
        normalize_token(rule.get("destination")),
        service_key(rule),
    ]
    if include_action:
        pieces.insert(0, normalize_action(rule.get("action")))
    return tuple(pieces)


def parse_date(value: object) -> datetime | None:
    text = normalize_text(value)
    if not text:
        return None
    formats = ["%Y-%m-%d", "%Y/%m/%d", "%d/%m/%Y", "%m/%d/%Y", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"]
    for fmt in formats:
        try:
            return datetime.strptime(text[:19], fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def days_since(value: object, now: datetime | None = None) -> int | None:
    parsed = parse_date(value)
    if parsed is None:
        return None
    baseline = now or datetime.now(timezone.utc)
    return (baseline - parsed.astimezone(timezone.utc)).days


def contains_any(values: Iterable[int], candidates: set[int]) -> bool:
    return bool(set(values) & candidates)
