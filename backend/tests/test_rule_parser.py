from app.services.rule_parser import parse_rules


def test_csv_parser_maps_common_headers():
    csv_text = """Policy ID,Policy Name,Action,SrcAddr,DstAddr,Service,Proto,Dst Port,Status,Log,Comments,Hits,Last Used
10,Web App,permit,10.1.1.0/24,10.2.2.10,HTTPS,tcp,443,enabled,yes,Approved path,120,2026-04-01
"""

    rules = parse_rules(csv_text)

    assert rules[0]["rule_id"] == "10"
    assert rules[0]["name"] == "Web App"
    assert rules[0]["action"] == "allow"
    assert rules[0]["source"] == "10.1.1.0/24"
    assert rules[0]["destination"] == "10.2.2.10"
    assert rules[0]["logging"] is True
    assert rules[0]["hit_count"] == 120


def test_json_parser_accepts_rules_array():
    rules = parse_rules(
        """{"rules":[{"id":"1","action":"deny","source":"any","destination":"10.0.0.1","service":"SSH","port":"22"}]}"""
    )

    assert rules[0]["rule_id"] == "1"
    assert rules[0]["action"] == "deny"
    assert rules[0]["port"] == "22"
