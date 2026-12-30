"""The cloud detections in a real KQL engine: every case right, every part of the queries needed, and no silent "no"."""
import json
import os
import re
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

REPO = Path(__file__).parents[1]
sys.path.insert(0, str(REPO / "tools"))
import kql  # noqa: E402

RULES = {r["id"]: r for r in kql.load()}
WHY = kql.available()
engine = pytest.mark.skipif(bool(WHY), reason=WHY or "ready")
SPRAY, ROLE = RULES["DET-009"], RULES["DET-010"]


def failed(rule: dict, old: str, new: str) -> set[str]:
    """Cases that get a wrong answer after one change to the query."""
    assert rule["query"].count(old) == 1, old
    return {j["case"] for j in kql.judge(rule | {"query": rule["query"].replace(old, new)}) if j["got"] != j["expected"]}


def test_the_files_are_well_formed_and_hold_only_invented_data():
    assert kql.problems(list(RULES.values())) == [] and sorted(RULES) == ["DET-009", "DET-010"]


@pytest.mark.parametrize("change", [lambda c: c.update(rows=[c["rows"][0] | {"IPAddress": "8.8.8.8"}]), lambda c: c.update(name="x@" + "real-company.com"), lambda c: c.update(expected=[])])
def test_a_bad_case_is_refused(change):
    rule = json.loads(json.dumps(SPRAY))
    change(rule["cases"]["suspicious"][0])
    assert kql.problems([rule])


@engine
@pytest.mark.parametrize("rule", RULES.values(), ids=RULES)
def test_every_case_is_right_and_the_broken_copy_finds_nothing(rule):
    good, broken = kql.judge(rule), kql.judge(rule, "broken")
    assert [g for g in good if g["got"] != g["expected"]] == [] and len(good) >= 7
    assert all(b["got"] == [] for b in broken) and rule["query"] != rule["broken"]


@engine
@pytest.mark.parametrize("old,new,case", [
    ("min_accounts = 10", "min_accounts = 9", "only nine accounts refused"),
    ("min_accounts = 10", "min_accounts = 11", "exactly ten accounts, spread over 59 minutes and across a full hour"),
    ("window = 1h", "window = 50m", "exactly ten accounts, spread over 59 minutes and across a full hour"),
    ("window = 1h", "window = 2h", "the refusals are more than an hour old"),
    ("and TimeGenerated <= ago(window)", "and TimeGenerated <= datetime(2026-12-01 08:13)", "exactly ten accounts, spread over 59 minutes and across a full hour"),
    ("min(HitTime)", "max(HitTime)", "two accounts fall, names in mixed case, one tries again later"),
    (', "50053", "50034")', ")", "locked and unknown accounts count too, and the second factor stops the sign-in"),
    ("tolower(UserPrincipalName)", "UserPrincipalName", "two accounts fall, names in mixed case, one tries again later"),
    ("not(TryWorks) and TryTime <= HitTime", "not(TryWorks)", "the refusals come after the good sign-in"),
    ("| where RefusedAccounts >= 3 * WorkingAccounts", "| where true", "an office after a password change: twelve mistype, five others sign in"),
    ("(HitTime + window)", "HitTime", "an office after a password change: twelve mistype, five others sign in"),
    ("RefusedAccounts = dcountif(TryAccount, ", "RefusedAccounts = countif(", "one person mistypes fifteen times"),
    ("project TimeGenerated, IPAddress, Account", 'project TimeGenerated, IPAddress = "any", Account', "the good sign-in comes from another address"),
])
def test_every_condition_of_the_spray_query_is_needed(old, new, case):
    assert case in failed(SPRAY, old, new)


@engine
@pytest.mark.parametrize("old,new,case", [
    ('Category =~ "RoleManagement" and ', "", "another kind of record that mentions the role"),
    (' and Result =~ "success"', "", "the assignment failed"),
    ('| where AADOperationType in~ ("Assign", "AssignEligibleRole")', "| where true", "the second record of an activation, written by PIM itself"),
    (', "AssignEligibleRole"', "", "made eligible by an application"),
    ('| where ActivityDisplayName has_any ("Add member to role", "Add eligible member to role")', "| where true", "another activity with the same type"),
    ("Property.newValue", "Property.oldValue", "the role was only the old value"),
    ("Role in~ (", "Role !in~ (", "a role without power"),
    ("Role in~ (", "Role in (", "other letter case, and two accounts in one record"),
    (", tostring(InitiatedBy.app.displayName)", ', ""', "made eligible by an application"),
    (", tostring(Target.displayName)", ', ""', "an application receives the role"),
    ("join kind=leftanti Approved", "join kind=leftouter Approved", "an approved change, in other letter case, in the first and the last minute"),
    ("TimeGenerated >= ValidFrom and ", "", "approved, but a minute too early and a minute too late"),
    (" and TimeGenerated <= ValidUntil", "", "approved, but a minute too early and a minute too late"),
    ("TimeGenerated >= ValidFrom", "TimeGenerated > ValidFrom", "an approved change, in other letter case, in the first and the last minute"),
    ("TimeGenerated <= ValidUntil", "TimeGenerated < ValidUntil", "an approved change, in other letter case, in the first and the last minute"),
    ("RoleKey = tolower(Role), TypeKey = tolower(AssignmentType)", 'RoleKey = "global administrator", TypeKey = tolower(AssignmentType)', "approved, but a stronger role was given"),
    ("on ActorKey, AccountKey, RoleKey, TypeKey\n| where", "on AccountKey, RoleKey, TypeKey\n| where", "approved, but someone else gave it"),
    ("on ActorKey, AccountKey, RoleKey, TypeKey\n| where", "on ActorKey, RoleKey, TypeKey\n| where", "an unexpected change, next to an approved one"),
    ("on ActorKey, AccountKey, RoleKey, TypeKey\n| where", "on ActorKey, AccountKey, RoleKey\n| where", "only an eligible role was approved, a permanent one was given"),
    ("Approved on TimeGenerated, ActorKey, AccountKey, RoleKey, TypeKey", "Approved on TimeGenerated", "one record with an approved and an unexpected account"),
    ("Approved on TimeGenerated, ActorKey", "Approved on ActorKey", "the same change again after the agreed time"),
    ("AccountKey = tolower(tostring(Target.userPrincipalName))", "AccountKey = tolower(Account)", "an application with the name of an approved person"),
    ("AccountKey = tolower(Account), RoleKey", "AccountKey = Account, RoleKey", "an approved change, in other letter case, in the first and the last minute"),
])
def test_every_condition_of_the_role_query_is_needed(old, new, case):
    assert case in failed(ROLE, old, new)


@engine
@pytest.mark.parametrize("case,kind,entry,guard", [
    ("an application receives the role", "permanent", {"Actor": "admin-test@example.com", "Role": "Application Administrator"}, " and isnotempty(AccountKey)"),
    ("made eligible by an application", "eligible", {"Account": "carol-test@example.com", "Role": "Privileged Role Administrator"}, "isnotempty(ActorKey) and "),
])
def test_a_line_with_an_empty_field_approves_nothing(case, kind, entry, guard):
    """An application has no sign-in name, so an empty field in the list would fit every application."""
    rows = {"AuditLogs": next(c for c in ROLE["cases"]["suspicious"] if c["name"] == case)["rows"],
            "ApprovedRoleChanges": [{"ValidFrom": "2026-12-01T00:00:00", "ValidUntil": "2026-12-02T00:00:00", "AssignmentType": kind, **entry}]}
    assert len(kql.ask(ROLE["query"], rows)) == 1 and ROLE["query"].count(guard) == 1
    assert kql.ask(ROLE["query"].replace(guard, ""), rows) == []


@engine
@pytest.mark.parametrize("field", ["ValidFrom", "ValidUntil", "AssignmentType", "Role"])
def test_a_line_without_a_time_a_role_or_a_type_approves_nothing(field):
    case = ROLE["cases"]["benign"][-1]
    assert case["approved"] and kql.answer(ROLE, [case]) == []
    assert len(kql.answer(ROLE, [case | {"approved": [{k: v for k, v in a.items() if k != field} for a in case["approved"]]}])) == 2


def attempt(minutes_ago: float, user: int, code: str) -> dict:
    return {"TimeGenerated": (datetime.now(UTC) - timedelta(minutes=minutes_ago)).isoformat(), "UserPrincipalName": f"u{user}@example.com", "IPAddress": "203.0.113.9", "ResultType": code}


@engine
@pytest.mark.parametrize("code,signed_in", [("0", True), *((c, False) for c in ("50055", "50072", "50074", "50076", "50079", "50158", "53000", "53001", "53003"))])
def test_every_code_that_means_a_right_password_is_found(code, signed_in):
    got = kql.ask(SPRAY["query"], {"SigninLogs": [*(attempt(100 - i, i, "50126") for i in range(10)), attempt(80, 99, code)]})
    assert [(r["HitAccount"], r["SignedIn"]) for r in got] == [("u99@example.com", signed_in)]


@engine
@pytest.mark.parametrize("code,counts", [("50126", True), ("50053", True), ("50034", True), ("50057", False), ("70011", False)])
def test_only_refused_passwords_count_as_tries(code, counts):
    assert bool(kql.ask(SPRAY["query"], {"SigninLogs": [*(attempt(100 - i, i, code) for i in range(10)), attempt(80, 99, "0")]})) is counts


@engine
def test_a_fresh_hit_waits_until_its_hour_is_over():
    """Otherwise a scheduled run takes an office for an attack, because the colleagues have not signed in yet."""
    rows = lambda age: [*(attempt(age + 20 - i, i, "50126") for i in range(12)), attempt(age, 99, "0")]  # noqa: E731
    assert kql.ask(SPRAY["query"], {"SigninLogs": rows(30)}) == [] and len(kql.ask(SPRAY["query"], {"SigninLogs": rows(65)})) == 1


@engine
@pytest.mark.parametrize("role", re.findall(r'"([\w ]+ Administrator)"', ROLE["query"]))
def test_every_listed_role_is_found_and_spelled_like_microsoft(role):
    record = json.loads(json.dumps(ROLE["cases"]["suspicious"][0]["rows"][0]).replace("Global Administrator", role))
    assert [r["Role"] for r in kql.ask(ROLE["query"], {"AuditLogs": [record]})] == [role]
    # Names as in Microsoft's list of built-in roles, read on 2026-12-25.
    assert role in {"Global Administrator", "Privileged Role Administrator", "Privileged Authentication Administrator", "Application Administrator", "Cloud Application Administrator",
                    "Security Administrator", "Exchange Administrator"}


@engine
def test_the_engine_loads_no_network_or_compression_part():
    kql.judge(SPRAY)
    import System  # type: ignore[import-not-found]
    loaded = {str(a.GetName().Name) for a in System.AppDomain.CurrentDomain.GetAssemblies()}
    assert "KustoLoco.Core" in loaded and not [n for n in loaded if re.search(r"Compression|Quic|System\.Net\.", n)]


@engine
@pytest.mark.parametrize("change", ["replaced library", "added library", "changed package"])
def test_a_changed_engine_is_noticed_before_it_judges(tmp_path, monkeypatch, change):
    for f in [*kql.STORE.glob("*.nupkg"), *kql.LIB.glob("*.dll")]:
        to = tmp_path / f.relative_to(kql.STORE)
        to.parent.mkdir(exist_ok=True)
        to.write_bytes(f.read_bytes())
    monkeypatch.setattr(kql, "STORE", tmp_path)
    monkeypatch.setattr(kql, "LIB", tmp_path / "lib")
    assert kql.engine_problems() == []
    target = {"replaced library": tmp_path / "lib/KustoLoco.Core.dll", "added library": tmp_path / "lib/extra.dll"}.get(change, next(tmp_path.glob("kustoloco*.nupkg")))
    target.write_bytes(b"something else")
    assert kql.engine_problems() and kql.available()


@engine
def test_the_engine_says_when_a_query_is_wrong():
    for query in ("SigninLogs | where NoSuchColumn == 1", "SigninLogs | nosuch", "NoSuchTable | count"):
        with pytest.raises(kql.Unproven):
            kql.ask(query, {})
    assert kql.ask("SigninLogs | count", {}) == [{"Count": 0}]


@engine
def test_times_are_not_shifted_and_text_stays_text():
    row = {"TimeGenerated": "2026-12-01T09:30:00", "UserPrincipalName": 'a"\\ ] | take 0 //', "IPAddress": "x", "ResultType": "0"}
    got = kql.ask('SigninLogs | where TimeGenerated == datetime(2026-12-01 09:30) | project H = (TimeGenerated - datetime(2026-12-01)) / 1h, U = UserPrincipalName', {"SigninLogs": [row]})
    assert got == [{"H": 9.5, "U": row["UserPrincipalName"]}]


@pytest.mark.parametrize("query", ['let a = dynamic(["0"]); T | where R in (a)', 'T | where R in~ (dynamic(["0"]))', "T | where R has_any (names)", "T | where R !in (a)"])
def test_a_comparison_that_the_engine_gets_silently_wrong_is_refused(query):
    with pytest.raises(kql.Unproven, match="named list"):
        kql.ask(query, {})
    assert not kql.BLIND.search('R in ("0", "1") and S has_any ("a b", "c")')


@engine
def test_the_engine_opens_no_connection():
    kql.judge(ROLE)
    said = subprocess.run(["netstat", "-ano"] if os.name == "nt" else ["ss", "-tunp"], capture_output=True, text=True, timeout=30).stdout
    assert said and not re.search(rf"\s{os.getpid()}\s*$|pid={os.getpid()},", said, re.M)


def test_the_recorded_report_covers_exactly_these_files():
    record = json.loads(kql.RECORD.read_text(encoding="utf-8"))
    assert record["passed"] and record["tested content"] == kql.content(list(RULES.values()))


def test_a_changed_package_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(kql, "STORE", tmp_path)
    monkeypatch.setattr(kql, "LIB", tmp_path / "lib")
    monkeypatch.setattr(kql.https_only, "download", lambda url, f, limit: f.write_bytes(b"something else"))
    with pytest.raises(kql.Unproven, match="pinned checksum"):
        kql.fetch()
    assert not list((tmp_path / "lib").iterdir()) and kql.available().startswith("the KQL engine is not downloaded")


def test_all_packages_are_pinned_and_come_from_one_place():
    assert len(kql.pins()) == 14 and all(re.fullmatch(r"[0-9a-f]{64}", p["sha256"]) and p["url"].startswith("https://api.nuget.org/v3-flatcontainer/") for p in kql.pins())
