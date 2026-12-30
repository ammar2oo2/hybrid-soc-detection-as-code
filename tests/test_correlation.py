"""One alarm when several rules fire on one machine: right in every case, and every changed part of the query is noticed."""
import copy
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).parents[1]
sys.path.insert(0, str(REPO / "lab"))
import correlate  # noqa: E402

COR = REPO / "correlation/COR-001-several-rules-on-one-machine"
MONITOR, CASES = (json.loads((COR / f).read_text(encoding="utf-8")) for f in ("monitor.json", "cases.json"))


def test_every_case_is_right_under_every_assumption():
    assert correlate.wrong(MONITOR, CASES) == [] and len(CASES["suspicious"]) >= 3 and len(CASES["benign"]) >= 3


@pytest.mark.parametrize("old,new", [("-10m", "-5m"), ("-10m", "-9m"), ("-10m", "-11m"), ("-10m", "-15m"), (">= 3", ">= 2"), (">= 3", ">= 4"), ('"wazuh.space.name": "custom"', '"wazuh.space.name": "standard"'),
                                     ('"field": "wazuh.agent.name"', '"field": "wazuh.space.name"'), ('"field": "wazuh.rule.title"', '"field": "wazuh.agent.name"'),
                                     ('"field": "wazuh.rule.title"', '"field": "wazuh.rule.id"')])
def test_every_changed_part_gives_a_wrong_answer(old, new):
    text = json.dumps(MONITOR)
    assert text.count(old) == 1
    assert correlate.wrong(json.loads(text.replace(old, new)), CASES)


def test_without_the_filter_wazuhs_own_rules_would_count():
    monitor = copy.deepcopy(MONITOR)
    filters = monitor["inputs"][0]["search"]["query"]["query"]["bool"]["filter"]
    filters.pop(1)
    assert correlate.wrong(monitor, CASES) == ["Wazuh's own rules, which fire often, do not count"]


@pytest.mark.parametrize("old,new", [("cardinality", "value_count"), ("bucket_level_monitor", "query_level_monitor"), ("params.rules >= 3", "params.rules > 3"), ("wazuh-findings-v5-*", "wazuh-events-v5-*"), ('"size": 1000', '"size": 0'),
                                     ('"enabled": true', '"enabled": false'), ('"interval": 1', '"interval": 5'), ('"parent_bucket_path": "machines"', '"parent_bucket_path": "other"'), ('"filter"', '"should"')])
def test_what_the_check_does_not_know_is_an_error(old, new):
    text = json.dumps(MONITOR)
    assert old in text
    with pytest.raises((ValueError, KeyError)):
        correlate.read(json.loads(text.replace(old, new)))


def test_two_conditions_on_one_field_are_an_error():
    monitor = copy.deepcopy(MONITOR)
    monitor["inputs"][0]["search"]["query"]["query"]["bool"]["filter"].insert(1, {"term": {"wazuh.space.name": "standard"}})
    with pytest.raises(ValueError, match="two conditions"):
        correlate.read(monitor)


@pytest.mark.parametrize("change", [{"suspicious": []}, {"benign": []}, {"suspicious": CASES["benign"]}, {"benign": CASES["suspicious"]}])
def test_empty_or_mixed_up_cases_are_an_error(change):
    with pytest.raises(ValueError, match="both kinds"):
        correlate.wrong(MONITOR, CASES | change)


def test_the_recorded_case_matches_the_incident_report():
    report = (REPO / "docs/incidents/2026-12-26-domain-controller.md").read_text(encoding="utf-8")
    case = CASES["suspicious"][0]
    rows = [r.split("|") for r in report.splitlines() if r.startswith("| 16:08") and "**DET-" in r]
    start = float(rows[0][1].strip()[6:])
    assert [[round(float(r[1].strip()[6:]) - start), "SOC-DC", r[5].strip().strip("*")] for r in rows] == case["alerts"]


def test_the_program_says_that_it_is_not_wazuh(capsys, monkeypatch, tmp_path):
    assert correlate.main() == 0 and "That is not Wazuh" in capsys.readouterr().out
    monkeypatch.setattr(correlate, "FOLDER", tmp_path)
    assert correlate.main() == 1  # nothing checked is not a pass
