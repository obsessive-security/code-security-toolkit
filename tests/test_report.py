import json
from pathlib import Path

import pytest

from osvtool import cli
from osvtool.report import build_report, compare_judges

FAKE = Path(__file__).parent / "fake_judges" / "fake_judge.py"


def attempt(runs, id_, nn, judge, outcome, cost=0.1, dur=10.0):
    d = runs / "judges" / id_
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{nn:02d}-{judge}.json").write_text(json.dumps(
        {"attempt": nn, "judge": judge, "outcome": outcome, "cost_usd": cost, "duration_s": dur}))


def manifest(ds, id_, status, vuln_class=None, cwes=(), attempts=(), fixes=()):
    d = ds / id_
    d.mkdir(parents=True, exist_ok=True)
    (d / "manifest.json").write_text(json.dumps({
        "id": id_, "status": status, "vuln_class": vuln_class, "cwe_ids": list(cwes),
        "judge_cost_usd": 0.2, "judge_attempts": [{"judge": j, "outcome": o} for j, o in attempts],
        "fixes": [{"fix_source": src, "commit": sha, "files": [
            {"path": p, "hunks": [{"hunk_hash": h} for h in hs]} for p, hs in files]}
            for src, sha, files in fixes]}))


@pytest.fixture
def data(tmp_path):
    runs, ds = tmp_path / "runs", tmp_path / "ds"
    # A: claude refused, codex accepted (rotation). B, C: claude accepted. D: claude refused x1, all fail
    attempt(runs, "A", 1, "claude", "refused", cost=0.05, dur=4)
    attempt(runs, "A", 2, "codex", "accepted", cost=None, dur=20)
    attempt(runs, "B", 1, "claude", "accepted", cost=0.3, dur=30)
    attempt(runs, "C", 1, "claude", "accepted", cost=0.1, dur=10)
    attempt(runs, "D", 1, "claude", "refused", cost=0.0, dur=2)
    attempt(runs, "D", 2, "codex", "error", cost=None, dur=1)
    manifest(ds, "A", "fixed", "deserialization", ["CWE-502"], [("claude", "refused"), ("codex", "accepted")],
             [("commit_ref", "s" * 40, [("X.java", ["h1"])])])
    manifest(ds, "B", "fixed", "xss", ["CWE-79"], [("claude", "accepted")],
             [("commit_ref", "s" * 40, [("X.java", ["h1", "h2"])])])
    manifest(ds, "C", "fixed", "xss", ["CWE-79"], [("claude", "accepted")],
             [("tag_diff", "t" * 40, [("Y.java", ["h3"])])])
    manifest(ds, "D", "judge_failed", None, ["CWE-502"], [("claude", "refused"), ("codex", "error")])
    return runs, ds


def test_report_counts(data):
    r = build_report(*data)
    assert r["outcomes"]["claude"] == {"refused": 2, "accepted": 2}
    assert r["outcomes"]["codex"] == {"accepted": 1, "error": 1}
    assert r["status"] == {"fixed": 3, "judge_failed": 1}
    assert r["refusal_rate"]["by_cwe"]["claude"]["CWE-502"] == {"attempts": 2, "refused": 2, "rate": 1.0}
    assert r["refusal_rate"]["by_cwe"]["claude"]["CWE-79"]["rate"] == 0.0
    assert r["refusal_rate"]["by_vuln_class"]["claude"]["unknown"]["refused"] == 1
    assert r["cost"]["by_judge"]["claude"]["mean_cost_usd"] == pytest.approx(0.1125)
    assert r["cost"]["by_judge"]["claude"]["median_duration_s"] == pytest.approx(7.0)
    assert r["cost"]["by_judge"]["codex"]["mean_cost_usd"] is None
    assert r["cost"]["by_fix_source"]["commit_ref"]["advisories"] == 2
    assert r["rotated"] == ["A", "D"]
    shared = r["shared_commit_disagreements"]
    assert len(shared) == 1 and shared[0]["commit"] == "s" * 40 and sorted(shared[0]["ids"]) == ["A", "B"]


def test_cli_json(data, capsys):
    runs, ds = data
    assert cli.main(["judge-report", "--runs-dir", str(runs), "--dataset", str(ds), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["status"]["fixed"] == 3
    assert cli.main(["judge-report", "--runs-dir", str(runs), "--dataset", str(ds)]) == 0
    out = capsys.readouterr().out
    assert "claude" in out and "rotation" in out


def test_compare_judges(tmp_path, monkeypatch):
    ds = tmp_path / "ds"
    d = ds / "GHSA-1"
    d.mkdir(parents=True)
    (d / "osv.json").write_text('{"id": "GHSA-1"}')
    (d / "candidates.json").write_text('{"candidates": []}')
    for name in ("CLAUDE", "CODEX", "AGY"):
        monkeypatch.setenv(f"OSVTOOL_JUDGE_{name}_BIN", str(FAKE))
    monkeypatch.setenv("FAKE_AGY_MODE", "refuse")
    rep = compare_judges(ds, ["GHSA-1"], ["claude", "codex", "agy"], {}, "P", 30, None,
                         tmp_path / "runs", tmp_path / "repos")
    row = rep["advisories"][0]
    assert row["id"] == "GHSA-1"
    assert row["judges"]["claude"]["status"] == "no_fix_found" and row["judges"]["agy"]["outcome"] == "refused"
    assert row["agree_status"] is True  # among accepted judges
    assert list((tmp_path / "runs" / "compare").glob("*/judges/GHSA-1/*-claude.json"))
    assert not (d / "manifest.json").exists() and not (d / "decision.json").exists()
