from app.services.risk_engine import analyse_rules
from app.services.rule_parser import parse_rules


def analyse(csv_text: str) -> dict:
    return analyse_rules(parse_rules(csv_text))


def finding_types(result: dict) -> set[str]:
    return {finding["finding_type"] for finding in result["findings"]}


def test_any_any_allow_detection_and_scoring():
    result = analyse(
        """rule_id,name,action,source,destination,service,protocol,port,enabled,logging,description
1,Emergency allow,allow,any,any,any,any,any,true,false,
"""
    )

    assert "any_any_allow" in finding_types(result)
    assert result["rules"][0]["risk_score"] >= 95
    assert result["summary"]["severity_counts"]["critical"] >= 1


def test_exposed_rdp_and_ssh_detection():
    result = analyse(
        """rule_id,name,action,source,destination,service,protocol,port,enabled,logging,description
1,Internet SSH,allow,0.0.0.0/0,10.1.1.10,SSH,tcp,22,true,false,Temporary access
2,Internet RDP,allow,any,10.1.1.20,RDP,tcp,3389,true,false,Temporary access
"""
    )

    findings = [finding for finding in result["findings"] if finding["finding_type"] == "exposed_administrative_service"]
    assert len(findings) == 2
    assert all(finding["severity"] == "critical" for finding in findings)


def test_duplicate_rule_detection():
    result = analyse(
        """rule_id,name,action,source,destination,service,protocol,port,enabled,logging,description
1,App HTTPS,allow,10.1.1.0/24,10.2.2.10,HTTPS,tcp,443,true,true,Approved
2,App HTTPS duplicate,allow,10.1.1.0/24,10.2.2.10,HTTPS,tcp,443,true,true,Approved duplicate
"""
    )

    duplicate = next(finding for finding in result["findings"] if finding["finding_type"] == "duplicate_rule")
    assert duplicate["affected_rule_ids"] == ["1", "2"]


def test_shadowed_rule_detection():
    result = analyse(
        """rule_id,name,action,source,destination,service,protocol,port,enabled,logging,description
1,Broad allow,allow,any,10.0.0.0/8,any,any,any,true,true,Legacy broad access
10,Specific HTTPS,allow,192.168.1.0/24,10.0.1.5,HTTPS,tcp,443,true,true,Specific access
"""
    )

    shadowed = next(finding for finding in result["findings"] if finding["finding_type"] == "shadowed_rule")
    assert shadowed["affected_rule_ids"] == ["10", "1"]


def test_stale_rule_detection():
    result = analyse(
        """rule_id,name,action,source,destination,service,protocol,port,enabled,logging,description,hit_count,last_used
1,Old vendor path,allow,10.5.5.0/24,10.6.6.10,HTTPS,tcp,443,true,true,Old path,0,2024-01-01
"""
    )

    assert "stale_rule" in finding_types(result)


def test_missing_logging_and_documentation_detection():
    result = analyse(
        """rule_id,name,action,source,destination,service,protocol,port,enabled,logging,description
1,,allow,any,10.10.10.10,HTTPS,tcp,443,true,false,
"""
    )

    types = finding_types(result)
    assert "missing_logging" in types
    assert "missing_documentation" in types


def test_clean_rule_receives_low_risk_score():
    result = analyse(
        """rule_id,name,action,source,destination,service,protocol,port,enabled,logging,description,hit_count,last_used
1,CRM HTTPS,allow,10.10.20.0/24,10.30.10.15,HTTPS,tcp,443,true,true,Approved owner CHG-1,20,2026-04-01
"""
    )

    assert result["rules"][0]["risk_score"] < 40
