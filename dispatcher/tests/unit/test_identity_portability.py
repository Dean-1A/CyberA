import importlib.util
import json
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "identity_portability.py"
spec = importlib.util.spec_from_file_location("identity_portability", SCRIPT)
portability = importlib.util.module_from_spec(spec)
spec.loader.exec_module(portability)

SECRET = "fixture-secret-cookie-value"


def snapshot(directory, project, account, version, *, http, browser, head=True):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"{version}.json").write_text(json.dumps({
        "project_id": project, "site": "https://fixture.test", "account": account,
        "version": version, "created_at": "2026-11-22T00:00:00Z",
        "http_portable": http, "browser_portable": browser,
        "state": {"cookies": [{"name": "sid", "value": SECRET}]},
        "authorization": "Bearer " + SECRET,
    }))
    if head:
        name = "head-" + ("a" if account == "A" else "b") * 64 + ".json"
        (directory / name).write_text(json.dumps({"version": version}))


def test_reports_current_and_historic_ratios_without_secrets(tmp_path, capsys):
    one, two = "proj_" + "1" * 32, "proj_" + "2" * 32
    first = tmp_path / "0" / ("x" * 64) / "identities"
    snapshot(first, one, "A", "00000000-0000-0000-0000-000000000001", http=True, browser=True, head=False)
    snapshot(first, one, "A", "00000000-0000-0000-0000-000000000002", http=False, browser=True)
    snapshot(first, one, "B", "00000000-0000-0000-0000-000000000003", http=True, browser=False)
    (first / "grants" / "g").mkdir(parents=True)
    (first / "grants" / "g" / "receipt-x.json").write_text("{}")
    second = tmp_path / "1" / ("y" * 64) / "identities"
    snapshot(second, two, "A", "00000000-0000-0000-0000-000000000004", http=True, browser=True)
    (second / ("head-" + "c" * 64 + ".json")).write_text("{bad")

    result = portability.report(portability.scan([str(tmp_path)]))
    rows = {row["project_id"]: row for row in result["projects"]}
    assert rows[one]["current"] == {
        "snapshots": 2, "http_portable": 1, "browser_portable": 1,
        "http_portable_ratio": 0.5, "browser_portable_ratio": 0.5,
    }
    assert rows[one]["all_versions"]["snapshots"] == 3
    assert rows[two]["current"]["http_portable_ratio"] == 1.0
    assert result["total_current"]["snapshots"] == 3
    assert sum(row["unreadable_files"] for row in result["projects"]) == 1

    assert portability.main([str(tmp_path), "--json"]) == 0
    assert portability.main([str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert SECRET not in out and "TOTAL\t3\t66.7%\t66.7%\t4" in out


def test_empty_roots_report_no_ratio(tmp_path):
    result = portability.report(portability.scan([str(tmp_path)]))
    assert result["projects"] == []
    assert result["total_current"]["http_portable_ratio"] is None
