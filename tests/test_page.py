"""The offline page: only recorded results, event text stays text, and nothing is loaded from anywhere."""
import base64
import hashlib
import json
import re
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).parents[1]
sys.path.insert(0, str(REPO / "tools"))
import collect_evidence  # noqa: E402
import explain  # noqa: E402

RULE = {"id": "DET-900", "title": "Test", "level": "low", "tactic": ["TA0001", "One"], "technique": ["T1000.001", "Two"],
        "detection": {"condition": "a", "a": {"x": "1"}}, "broken": {"condition": "a", "a": {"x": "2"}}}
ATTACK = "</script><script>alert(1)</script><img src=x onerror=alert(1)><!--"


@pytest.fixture
def page(tmp_path, monkeypatch):
    d = tmp_path / "detections" / "DET-900-x"
    d.mkdir(parents=True)
    (d / "rule.json").write_text(json.dumps(RULE | {"title": ATTACK}), encoding="utf-8")
    (d / "events.json").write_text(json.dumps({"suspicious": [ATTACK, "two", "three"], "benign": ["\u2028 & \" ' <", "five", "six"]}), encoding="utf-8")
    newest = tmp_path / "newest.json"  # a live record that fits the invented rule, so that the page is built at all
    newest.write_text(json.dumps({"recorded": "2026-01-01", "checks": [{"check": "detections", "passed": True, "evidence": "1 detections, 6 events, each judged against every rule"}]}
                                 | {"tested content": explain.offline.content(explain.wazuh.load(tmp_path / "detections"))}))
    monkeypatch.setattr(explain, "NEWEST", newest)
    monkeypatch.setattr(explain, "REPO", tmp_path)
    return explain.build()


def test_hostile_event_text_stays_data(page):
    assert page.count("<script") == page.count("</script>") == 1 and "<img" not in page and "<!--" not in page
    data = json.loads(re.search(r"^const D = (.*);$", page, re.M)[1])
    assert data["detections"][0]["events"]["suspicious"] == [ATTACK, "two", "three"]


def test_the_page_uses_no_unsafe_rendering_and_no_network(page):
    script = re.search(r"<script>(.*?)</script>", page, re.S)[1]
    code = script.replace(re.search(r"^const D = .*$", script, re.M)[0], "")
    for risky in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "Function(", "setAttribute(\"on", "fetch(", "XMLHttpRequest", "localStorage", "cookie", "postMessage"):
        assert risky not in code
    assert not re.search(r"(?:src|href|action)\s*=|https?://|@import|url\(", page.replace(json.dumps(ATTACK)[1:-1].replace("<", "\\u003c"), ""))


def test_the_policy_names_the_exact_script_and_style(page):
    policy = re.search(r'Content-Security-Policy" content="([^"]*)"', page)[1]
    for tag in ("style", "script"):
        body = re.search(rf"<{tag}>(.*?)</{tag}>", page, re.S)[1]
        assert f"{tag}-src 'sha256-{base64.b64encode(hashlib.sha256(body.encode()).digest()).decode()}'" in policy
    assert "unsafe" not in policy and policy.count("'sha256-") == 2
    assert all(x in policy for x in ("default-src 'none'", "base-uri 'none'", "form-action 'none'"))


def test_a_second_script_in_the_template_is_refused(tmp_path, monkeypatch):
    t = tmp_path / "t.html"
    t.write_text(explain.TEMPLATE.read_text(encoding="utf-8").replace("</body>", "<script>1</script></body>"), encoding="utf-8")
    monkeypatch.setattr(explain, "TEMPLATE", t)
    with pytest.raises(RuntimeError):
        explain.build()


def test_failed_run_is_never_shown(tmp_path, monkeypatch):
    (tmp_path / "20260101T000000-lab.json").write_text(json.dumps({"passed": True}))
    (tmp_path / "20260102T000000-lab.json").write_text(json.dumps({"passed": False}))
    monkeypatch.setattr(collect_evidence, "RUNS", tmp_path)
    with pytest.raises(SystemExit, match="did not pass"):
        collect_evidence.newest("lab")
    with pytest.raises(SystemExit, match="no endpoint"):
        collect_evidence.newest("endpoint")


def test_results_from_two_machines_are_never_mixed():
    with pytest.raises(SystemExit, match="different servers"):
        collect_evidence.build({"machine": "a"}, {"server": "b"}, {}, {})


def test_page_is_self_contained_and_event_text_stays_text(tmp_path, monkeypatch):
    f = tmp_path / "e.json"
    f.write_text(json.dumps({"x": "</script><script>alert(1)</script>"}))
    monkeypatch.setattr(explain, "EVIDENCE", f)
    page = explain.build()
    assert page.count("</script>") == 1 and "alert(1)" in page
    assert "default-src 'none'" in page and "http://" not in page and "https://" not in page and "innerHTML" not in page


@pytest.mark.parametrize("a,b", [("abc1234+changes", "abc1234+changes"), ("abc1234", "def5678"), ("abc1234", None), ("abc1234, changed during the run",) * 2])
def test_evidence_needs_one_clean_commit(a, b):
    with pytest.raises(SystemExit, match="same clean commit"):
        collect_evidence.build({"machine": "s", "commit": a}, {"server": "s", "commit": b}, {}, {})
