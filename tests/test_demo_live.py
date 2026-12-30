"""The judge of the Linux demo run must be able to fail."""
import copy
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "lab"))
import demo_test  # noqa: E402

GOOD = {"system": "Ubuntu 24.04.4 LTS", "reachable": [], "one_rule": {"exit_code": 0, "said": "x"},
        "demo": {"exit_code": 0, "said": "64 of 64 handwritten events judged correctly, each against all 8 rules.\nEvery deliberately broken rule was caught."}}


def test_a_good_run_counts():
    assert demo_test.judge(GOOD) == []


@pytest.mark.parametrize("change,says", [
    (lambda r: r.update(system="Windows"), "Ubuntu"), (lambda r: r.update(reachable=["1.1.1.1"]), "offline"), (lambda r: r["demo"].update(exit_code=1), "ended with 1"),
    (lambda r: r["one_rule"].update(exit_code=2), "ended with 2"), (lambda r: r["demo"].update(said="63 of 64"), "everything")])
def test_a_bad_run_does_not(change, says):
    r = copy.deepcopy(GOOD)
    change(r)
    assert any(says in x for x in demo_test.judge(r))
