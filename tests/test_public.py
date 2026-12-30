"""What an outside reviewer sees first must work with plain Python, tell the truth and stay safe."""
import json
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).parents[1]
sys.path[:0] = [str(REPO), str(REPO / "tools")]
import demo  # noqa: E402
import explain  # noqa: E402

FOLDERS = sorted(p.name for p in (REPO / "detections").iterdir())


@pytest.fixture
def alone(tmp_path):
    """Only what the demo needs, in an empty folder: no tests, tools, documents or Git."""
    for part in ("detections", "lab", "cloud"):
        shutil.copytree(REPO / part, tmp_path / part, ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy(REPO / "demo.py", tmp_path)
    for f in ("docs/evidence/domain-server.json", "docs/evidence/cloud-kql.json", *(f"tools/{n}" for n in ("kql.py", "check_detections.py", "https_only.py"))):
        (tmp_path / f).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO / f, tmp_path / f)
    return tmp_path


def run(folder: Path, *args: str) -> subprocess.CompletedProcess:
    """-I and -S: no installed packages, no settings from this computer."""
    return subprocess.run([sys.executable, "-I", "-S", "-B", str(folder / "demo.py"), *args], capture_output=True, text=True, encoding="utf-8", timeout=30, cwd=folder)


def test_the_demo_needs_nothing_but_python(alone):
    out = run(alone)
    assert out.returncode == 0 and "64 of 64 handwritten events judged correctly, each against all 8 rules." in out.stdout and out.stdout.isascii()
    assert "does not show: Wazuh itself" in out.stdout and "handwritten" in out.stdout and "Exactly these rules and handwritten events were judged by the real Wazuh" in out.stdout
    assert "34 of 34 cases were right" in out.stdout and "Never run in Microsoft Sentinel" in out.stdout


@pytest.mark.parametrize("change", ["rule", "broken copy", "event"])
def test_the_demo_can_fail(alone, change):
    folder = next((alone / "detections").glob("DET-004-*"))
    f = folder / ("events.json" if change == "event" else "rule.json")
    data = json.loads(f.read_text(encoding="utf-8"))
    if change == "rule":
        data["detection"]["selection"]["event.code"] = ["9999"]
    elif change == "broken copy":
        data["broken"] = data["detection"]
    else:
        data["benign"][0] = data["suspicious"][0].replace("12:00:", "12:01:")
    f.write_text(json.dumps(data), encoding="utf-8")
    out = run(alone)
    assert out.returncode == 1 and "FAIL  DET-004" in out.stdout and "The demo FAILED" in out.stdout and "was caught." not in out.stdout


@pytest.mark.parametrize("change", ["rule", "event", "decoder", "no record"])
def test_the_demo_never_borrows_a_live_result_for_changed_content(alone, change):
    """Each change still gives right answers offline. Only the claim about the real engine must go."""
    folder = next((alone / "detections").glob("DET-004-*"))
    if change == "decoder":
        f, old, new = alone / "lab/wazuh.py", '{"host.name": "$_win.System.Computer.#text"}, ', ""
    elif change == "rule":
        f, old, new = folder / "rule.json", '"1102",', '"1102",\n    "9999",'
    else:
        f, old, new = folder / "events.json", "alice-test", "dora-test"
    if change == "no record":
        (alone / "docs/evidence/domain-server.json").unlink()
    else:
        text = f.read_text(encoding="utf-8")
        assert old in text
        f.write_text(text.replace(old, new), encoding="utf-8")
    out = run(alone)
    assert out.returncode == 0 and "Exactly these" not in out.stdout and ("CHANGED since" in out.stdout) is (change != "no record")


@pytest.mark.parametrize("folder", FOLDERS)
def test_every_detection_can_be_shown(folder, capsys):
    assert demo.show(demo.wazuh.load(REPO / "detections"), folder[:7])
    said = capsys.readouterr().out
    assert "WRONG" not in said and folder in said and said.count("ALERT, right") >= 3


def test_the_demo_never_borrows_a_cloud_result_for_a_changed_query(alone):
    f = next((alone / "cloud").glob("DET-009-*")) / "query.kql"
    f.write_text(f.read_text(encoding="utf-8").replace("min_accounts = 10", "min_accounts = 3"), encoding="utf-8")
    out = run(alone)
    assert out.returncode == 0 and "no recorded test covers exactly these queries" in out.stdout and "34 of 34" not in out.stdout


def test_an_unknown_detection_is_an_error(capsys):
    assert not demo.show(demo.wazuh.load(REPO / "detections"), "DET-999") and "DET-001" in capsys.readouterr().out


def test_the_readme_is_complete_and_its_numbers_are_true():
    text, detections = (REPO / "README.md").read_text(encoding="utf-8"), demo.wazuh.load(REPO / "detections")
    assert "python demo.py" in text and f"judges {len(demo.wazuh.expected(detections))} test events with {len(detections)} rules" in text
    rows = dict(re.findall(r"^\| \[(DET-\d{3})\]\((?:detections|cloud)/[\w-]+/README\.md\) \|.*\| (T[\d.]+) \|$", text, re.M))
    import kql
    assert rows == {d["id"]: d["technique"][0] for d in [*detections, *kql.load()]} and len(rows) == 10


def test_a_plain_pytest_never_loads_the_live_lab_programs():
    """They end in _test.py, which pytest would collect by default. They start virtual machines."""
    settings = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["pytest"]["ini_options"]
    assert settings["testpaths"] == ["tests"] and settings["python_files"] == ["test_*.py"] and list((REPO / "lab").glob("*_test.py"))


def test_the_page_refuses_rules_that_the_real_engine_never_judged():
    newest, detections = json.loads(explain.NEWEST.read_text(encoding="utf-8")), demo.wazuh.load(REPO / "detections")
    assert explain.judged(newest, detections) == 64
    with pytest.raises(RuntimeError, match="does not cover"):
        explain.judged(newest, detections[:-1])
    detections[0]["events"]["benign"][0] += " "
    with pytest.raises(RuntimeError, match="does not cover"):  # the counts are the same, the content is not
        explain.judged(newest, detections)


def test_ci_can_only_read_and_runs_fixed_versions():
    """Also: no secrets, and no trigger that would run a stranger's code with more rights."""
    files = sorted((REPO / ".github/workflows").glob("*.y*ml"))
    assert files
    for f in files:
        text = f.read_text(encoding="utf-8")
        flow = yaml.safe_load(text)
        assert flow["permissions"] == {"contents": "read"} and "secrets." not in text and "pull_request_target" not in text
        for job in flow["jobs"].values():
            assert "permissions" not in job and job["timeout-minutes"] <= 15
            for step in job["steps"]:
                assert "uses" not in step or re.fullmatch(r"actions/[\w-]+@[0-9a-f]{40}", step["uses"])
                assert "checkout" not in step.get("uses", "") or step["with"]["persist-credentials"] is False
                assert "${{" not in step.get("run", "")
