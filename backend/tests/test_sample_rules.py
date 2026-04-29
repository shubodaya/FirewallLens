from pathlib import Path

import pytest

from app.services.risk_engine import analyse_rules
from app.services.rule_parser import parse_rules


SAMPLE_DIR = Path(__file__).resolve().parents[1] / "app" / "sample_rules"

EXPECTED_SAMPLE_FINDINGS = {
    "risky_any_any.csv": {"any_any_allow", "overly_broad_source", "overly_broad_destination"},
    "exposed_admin_services.csv": {"exposed_administrative_service", "insecure_service"},
    "duplicate_rules.csv": {"duplicate_rule", "conflicting_rule"},
    "shadowed_rules.csv": {"shadowed_rule"},
    "stale_poor_documentation.csv": {"stale_rule", "disabled_rule", "missing_documentation", "missing_logging"},
    "database_exposure.csv": {"exposed_administrative_service", "overly_broad_source", "risky_inbound_exposure"},
    "dmz_web_application_policy.csv": {"exposed_administrative_service", "insecure_service", "risky_inbound_exposure"},
}


@pytest.mark.parametrize("sample_file", sorted(EXPECTED_SAMPLE_FINDINGS))
def test_risky_samples_parse_and_produce_expected_findings(sample_file: str):
    rules = parse_rules((SAMPLE_DIR / sample_file).read_text())
    result = analyse_rules(rules)
    finding_types = {finding["finding_type"] for finding in result["findings"]}

    assert 8 <= len(rules) <= 15
    assert EXPECTED_SAMPLE_FINDINGS[sample_file].issubset(finding_types)


def test_clean_baseline_parse_and_remains_low_risk():
    rules = parse_rules((SAMPLE_DIR / "clean_baseline.csv").read_text())
    result = analyse_rules(rules)

    assert 8 <= len(rules) <= 15
    assert result["summary"]["total_findings"] == 0
    assert result["summary"]["average_risk_score"] <= 10


def test_sample_risk_scores_are_distinct_enough_for_demos():
    averages = {}
    for sample_file in SAMPLE_DIR.glob("*.csv"):
        result = analyse_rules(parse_rules(sample_file.read_text()))
        averages[sample_file.name] = result["summary"]["average_risk_score"]

    assert len(averages) == 8
    assert len(set(averages.values())) >= 6
    assert averages["risky_any_any.csv"] > averages["clean_baseline.csv"]
    assert averages["database_exposure.csv"] > averages["clean_baseline.csv"]
