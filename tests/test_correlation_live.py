"""The live test of COR-001: every wrong or missing answer of Wazuh must fail it."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "lab"))
import correlation_test as ct  # noqa: E402
import run_correlation as rc  # noqa: E402

OPEN, SHUT = ({"state": s, "machine": "lab-server", "error": None} for s in ("ACTIVE", "COMPLETED"))
GOOD = {"rules": 8, "findings": 8, "without_machine": 0, "dry_run": ["lab-server"], "dry_run_one_more_than_all_rules": [], "first_alarm": True, "after_four_more_runs": [OPEN],
        "closed": True, "after_closing": [SHUT], "two_rules": ["DET-001", "DET-002"], "after_two_rules": [SHUT], "second_alarm": True,
        "three_rules": ["DET-001", "DET-002", "DET-003"], "at_the_end": [SHUT, OPEN]}


def test_the_planned_answers_pass():
    assert all(ct.checks(GOOD).values())


@pytest.mark.parametrize("change", [{"findings": 7}, {"without_machine": 1}, {"dry_run": []}, {"dry_run": ["lab-server", "x"]}, {"dry_run_one_more_than_all_rules": ["lab-server"]}, {"first_alarm": False},
                                    {"after_four_more_runs": [OPEN, OPEN]}, {"after_four_more_runs": []}, {"after_four_more_runs": [OPEN | {"error": "no field"}]}, {"closed": False}, {"after_closing": [OPEN]},
                                    {"two_rules": ["DET-001"]}, {"after_two_rules": [SHUT, OPEN]}, {"second_alarm": False}, {"at_the_end": [OPEN]}, {"three_rules": ["DET-001", "DET-002"]}])
def test_every_other_answer_fails(change):
    assert not all(ct.checks(GOOD | change).values())


@pytest.mark.parametrize("key", GOOD)
def test_a_missing_answer_is_an_error(key):
    with pytest.raises(KeyError):
        ct.checks({k: v for k, v in GOOD.items() if k != key})


def test_open_and_closed_alarms_are_counted_together():
    closed = {"_id": "a", "_source": {"state": "COMPLETED", "agg_alert_content": {"bucket_keys": ["m"]}}}
    opened = {"id": "b", "state": "ACTIVE", "agg_alert_content": {"bucket_keys": ["m"]}}
    api = type("A", (), {"call": lambda self, method, path, body=None: {"hits": {"hits": [closed]}} if "history" in path else {"alerts": [opened]}})()
    assert {i: a["state"] for i, a in rc.alarms(api, "x").items()} == {"a": "COMPLETED", "b": "ACTIVE"}


def test_a_history_that_stays_off_is_an_error():
    api = type("A", (), {"call": lambda self, *a: {"persistent": {}}})()
    with pytest.raises(RuntimeError, match="history"):
        rc.keep_closed_alarms(api)


def test_an_error_inside_a_dry_run_is_not_silence():
    api = type("A", (), {"call": lambda self, *a: {"error": None, "input_results": {}, "trigger_results": {"t": {"error": "no such field", "agg_result_buckets": {}}}}})()
    with pytest.raises(RuntimeError, match="no such field"):
        rc.dry(api, {})
