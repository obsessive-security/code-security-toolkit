import json
import shutil
from pathlib import Path

import pytest

from osvtool import runner

FAKE = Path(__file__).parent / "fake_judges" / "fake_judge.py"
URL = "https://github.com/o/r"
DEAD = "https://github.com/o/dead"


def adv(ds, id_, refs=(), withdrawn=False, pkg="org.x:r", modified="2024-01-01T00:00:00Z"):
    d = ds / id_
    d.mkdir(parents=True, exist_ok=True)
    osv = {"id": id_, "modified": modified, "summary": "s", "details": "d",
           "affected": [{"package": {"ecosystem": "Maven", "name": pkg}}],
           "references": [{"type": t, "url": u} for t, u in refs]}
    if withdrawn:
        osv["withdrawn"] = "2024-02-01T00:00:00Z"
    (d / "osv.json").write_text(json.dumps(osv))
    return d


@pytest.fixture
def world(tmp_path, make_repo, github_alias, monkeypatch):
    src, shas = make_repo([{"files": {"A.java": "class A {}\n"}},
                           {"files": {"A.java": "class A { int x; }\n"}, "message": "fix"}])
    github_alias(URL, src)
    github_alias(DEAD, tmp_path / "nope")
    ds = tmp_path / "ds"
    adv(ds, "GHSA-fix", [("WEB", f"{URL}/commit/{shas[1]}")])
    adv(ds, "GHSA-wd", [("WEB", f"{URL}/commit/{shas[1]}")], withdrawn=True)
    adv(ds, "MAL-2024-1")
    adv(ds, "GHSA-dead", [("PACKAGE", DEAD)])
    prompt = tmp_path / "ANALYZE.md"
    prompt.write_text("Judge this advisory.")
    for name in ("CLAUDE", "CODEX", "AGY"):
        monkeypatch.setenv(f"OSVTOOL_JUDGE_{name}_BIN", str(FAKE))
        monkeypatch.setenv(f"FAKE_{name}_MODE", "auto")
    calls = tmp_path / "calls.jsonl"
    monkeypatch.setenv("FAKE_CALLS_FILE", str(calls))

    def run(*extra, dataset=ds):
        argv = ["--dataset", str(dataset), "--repos-dir", str(tmp_path / "repos"),
                "--runs-dir", str(tmp_path / "runs"), "--prompt", str(prompt), "--timeout", "30",
                "--workers", "1", *extra]
        return runner.main(argv)

    def ncalls():
        return len(calls.read_text().splitlines()) if calls.exists() else 0

    run.ds, run.ncalls, run.tmp, run.monkeypatch = ds, ncalls, tmp_path, monkeypatch
    return run


def statuses(ds):
    return {d.name: json.loads((d / "manifest.json").read_text())["status"]
            for d in sorted(ds.iterdir()) if (d / "manifest.json").exists()}


def test_full_run_and_skip(world, capsys):
    assert world() == 0
    assert statuses(world.ds) == {"GHSA-dead": "resolve_error", "GHSA-fix": "fixed",
                                  "GHSA-wd": "skipped_withdrawn", "MAL-2024-1": "skipped_malicious"}
    m = json.loads((world.ds / "GHSA-fix" / "manifest.json").read_text())
    assert m["judge"] == "claude" and m["judge_attempts"][0]["outcome"] == "accepted"
    assert m["prompt_hash"] and (world.ds / "GHSA-fix" / "decision.json").exists()
    assert (world.ds / "GHSA-fix" / "code").is_dir()
    out = capsys.readouterr().out
    assert "fixed" in out and "commit_ref" in out
    logs = list((world.tmp / "runs").glob("*.jsonl"))
    lines = [json.loads(x) for x in logs[0].read_text().splitlines()]
    assert {x["type"] for x in lines} == {"run", "attempt", "final"}
    n = world.ncalls()
    assert n == 1
    assert world() == 0
    assert world.ncalls() == n  # nothing re-judged


def test_retry_failed_and_modified(world):
    world.monkeypatch.setenv("FAKE_CLAUDE_MODE", "refuse")
    world.monkeypatch.setenv("FAKE_CODEX_MODE", "refuse")
    world.monkeypatch.setenv("FAKE_AGY_MODE", "refuse")
    world("--judges", "claude,codex,agy")
    assert statuses(world.ds)["GHSA-fix"] == "judge_failed"
    m = json.loads((world.ds / "GHSA-fix" / "manifest.json").read_text())
    assert [a["outcome"] for a in m["judge_attempts"]] == ["refused"] * 3
    assert world.ncalls() == 3
    for name in ("CLAUDE", "CODEX", "AGY"):
        world.monkeypatch.setenv(f"FAKE_{name}_MODE", "auto")
    world()
    assert world.ncalls() == 3  # judge_failed not retried without the flag
    world("--retry-failed")
    assert world.ncalls() == 4 and statuses(world.ds)["GHSA-fix"] == "fixed"
    adv(world.ds, "GHSA-fix", [("WEB", f"{URL}/commit/"
                                + json.loads((world.ds / "GHSA-fix" / "candidates.json").read_text())
                                ["candidates"][0]["commit"])], modified="2025-01-01T00:00:00Z")
    world()
    assert world.ncalls() == 5


def test_budget_status(world):
    world.monkeypatch.setenv("FAKE_CLAUDE_MODE", "budget")
    world("--ids", "GHSA-fix")
    assert statuses(world.ds) == {"GHSA-fix": "agent_budget_exceeded"}


def test_timeout_status(world):
    """A judge timeout is a resource limit like the budget cap (spec: "Exceeding either sets
    agent_budget_exceeded"), not a judge failure."""
    world.monkeypatch.setenv("FAKE_CLAUDE_MODE", "hang")
    world("--ids", "GHSA-fix", "--timeout", "1")
    assert statuses(world.ds) == {"GHSA-fix": "agent_budget_exceeded"}


def test_corrupt_advisory_does_not_stop_run(world):
    bad = world.ds / "GHSA-bad"
    bad.mkdir()
    (bad / "osv.json").write_text("{not json")
    assert world() == 0
    st = statuses(world.ds)
    assert st["GHSA-fix"] == "fixed" and st["GHSA-bad"] == "resolve_error"


def test_workers_same_result(world):
    copy = world.tmp / "ds2"
    shutil.copytree(world.ds, copy)
    world("--workers", "1")
    world("--workers", "3", dataset=copy)
    assert statuses(world.ds) == statuses(copy)
    a = json.loads((world.ds / "GHSA-fix" / "manifest.json").read_text())["fixes"]
    b = json.loads((copy / "GHSA-fix" / "manifest.json").read_text())["fixes"]
    assert a == b


def test_ids_limit_dry_run(world, capsys):
    assert world("--dry-run", "--ids", "GHSA-fix", "MAL-2024-1") == 0
    out = capsys.readouterr().out
    assert "GHSA-fix" in out and "GHSA-dead" not in out
    assert statuses(world.ds) == {}
    world("--only-resolve", "--limit", "1")
    assert (world.ds / "GHSA-dead" / "candidates.json").exists()  # sorted: GHSA-dead first
    assert world.ncalls() == 0


def test_pilot_sample(tmp_path):
    ds = tmp_path / "ds"
    dirs = []
    for i in range(6):
        dirs.append(adv(ds, f"GHSA-c{i}", [("WEB", f"https://github.com/a/b/commit/{'a' * 40}")],
                        pkg="org.jenkins-ci.plugins:x"))
        dirs.append(adv(ds, f"GHSA-p{i}", [("WEB", "https://github.com/a/b/pull/3")], pkg="org.apache.x:y"))
        dirs.append(adv(ds, f"GHSA-r{i}", [("PACKAGE", "https://github.com/a/b")]))
        dirs.append(adv(ds, f"GHSA-n{i}", []))
    dirs.append(adv(ds, "GHSA-w", withdrawn=True))
    s1 = runner.pilot_sample(dirs, 8, seed=0)
    assert s1 == runner.pilot_sample(list(reversed(dirs)), 8, seed=0)
    assert len(s1) == 8 and len(set(s1)) == 8
    assert {p.name[5] for p in s1} == {"c", "p", "r", "n"}
    assert all(p.name != "GHSA-w" for p in s1)




def test_default_judge_order_has_fallbacks():
    assert runner.build_parser().parse_args([]).judges == "claude,agy,codex"


def test_only_clone(world, capsys):
    """Clones exactly the needed repos, nothing else: no candidates, no judges, no manifests."""
    rc = world("--only-clone")
    out = capsys.readouterr().out
    assert rc == 1  # GHSA-dead's repo cannot be cloned
    assert "repos: 2  ok: 1  failed: 1" in out and "advisories without any repo: 1" in out
    assert (world.tmp / "repos" / "github.com" / "o" / "r.git").is_dir()
    assert world.ncalls() == 0
    assert not list(world.ds.glob("*/candidates.json")) and not list(world.ds.glob("*/manifest.json"))
    log = sorted((world.tmp / "runs").glob("clone-*.jsonl"))[-1]
    recs = {r["url"]: r for r in map(json.loads, log.read_text().splitlines())}
    assert recs[URL]["ok"] and not recs[URL]["existed"] and not recs[DEAD]["ok"]
    assert recs[URL]["failure"] is None and recs[DEAD]["failure"]
    # resumable: the existing clone is skipped without a fetch, the failed one is retried
    world("--only-clone", "--ids", "GHSA-fix")
    log = sorted((world.tmp / "runs").glob("clone-*.jsonl"))[-1]
    assert [json.loads(x)["existed"] for x in log.read_text().splitlines()] == [True]


def test_clone_falls_back_to_next_selected_repo(tmp_path, make_repo, github_alias):
    from osvtool.clone_cmd import clone_all, needed
    from osvtool.gitrepo import RepoCache
    src, _ = make_repo([{"files": {"A": "a\n"}}])
    github_alias(URL, src)
    github_alias(DEAD, tmp_path / "nope")
    d = tmp_path / "ds" / "GHSA-x"
    d.mkdir(parents=True)
    osv = {"id": "GHSA-x", "references": [{"type": "PACKAGE", "url": DEAD}, {"type": "PACKAGE", "url": URL}]}
    (d / "osv.json").write_text(json.dumps(osv))
    assert needed(osv, {}) == ([], [DEAD, URL], [])
    s = clone_all([d], {}, RepoCache(tmp_path / "repos"), tmp_path / "runs", workers=2)
    assert (s["repos"], s["ok"], s["advisories_without_repo"]) == (2, 1, 0)


def test_clone_failure_kinds():
    from osvtool.clone_cmd import failure_kind
    assert failure_kind("fatal: could not read Username for 'https://github.com': terminal prompts disabled") == "gone_or_private"
    assert failure_kind("git ['clone', '--bare'] timed out after 900s") == "timeout"
    assert failure_kind("fatal: unable to access 'https://x/': Could not resolve host: x") == "network"


def test_no_fetch_skips_fetching_existing_clones(world, monkeypatch):
    world("--only-resolve", "--ids", "GHSA-fix")
    from osvtool import gitrepo
    calls = []
    real = gitrepo.run_git
    monkeypatch.setattr(gitrepo, "run_git", lambda args, **k: (calls.append(list(args)), real(args, **k))[1])
    is_update = lambda a: "fetch" in a and "--tags" in a  # noqa: E731  RepoCache's refresh of a clone
    world("--only-resolve", "--ids", "GHSA-fix", "--force")
    assert any(is_update(a) for a in calls)  # default: existing clone is refreshed once
    calls.clear()
    world("--only-resolve", "--ids", "GHSA-fix", "--force", "--no-fetch")
    assert not any(is_update(a) for a in calls)


def test_rate_limit_halts_run_and_leaves_no_manifest(world, capsys):
    world.monkeypatch.setenv("FAKE_CLAUDE_MODE", "limit")
    assert world("--ids", "GHSA-fix", "--judges", "claude,codex") == 3
    assert not (world.ds / "GHSA-fix" / "manifest.json").exists()
    assert "halted" in capsys.readouterr().out
    assert world.ncalls() == 1  # no rotation to codex
    world.monkeypatch.setenv("FAKE_CLAUDE_MODE", "auto")
    assert world("--ids", "GHSA-fix") == 0  # judged on the next run
    assert statuses(world.ds)["GHSA-fix"] == "fixed"


def test_needs_commits_round(tmp_path, make_repo, github_alias, monkeypatch):
    src, shas = make_repo([{"files": {"A.java": "class A {}\n"}},
                           {"files": {"A.java": "class A { int x; }\n"}, "message": "LPS-1 fix"},
                           {"files": {"B.java": "class B {}\n"}, "message": "other"}])
    github_alias(URL, src)
    ds = tmp_path / "ds"
    d = adv(ds, "GHSA-big")
    cands = {"osv_modified": "2024-01-01T00:00:00Z", "status_hint": "ok", "reason": None, "repos": [],
             "candidates": [{"id": "c1", "source": "tag_diff", "repo": URL, "message": None,
                             "range": {"from": shas[0], "to": shas[2]}, "files": [], "files_truncated": True}]}

    def fake_resolve(d, *a, **k):
        (d / "candidates.json").write_text(json.dumps(cands))
        return cands
    monkeypatch.setattr(runner, "resolve", fake_resolve)
    prompt = tmp_path / "P.md"
    prompt.write_text("Judge.")
    monkeypatch.setenv("OSVTOOL_JUDGE_CLAUDE_BIN", str(FAKE))
    monkeypatch.setenv("FAKE_CLAUDE_MODE", "needs")
    monkeypatch.setenv("FAKE_NEEDS", json.dumps([{"candidate_id": "c1", "commit": shas[1]}]))
    monkeypatch.setenv("FAKE_FIX", json.dumps([{
        "candidate_ids": ["c1"], "commit": shas[1], "fix_source": "tag_diff", "confidence": "high",
        "selected": [{"path": "A.java", "hunks": "all"}], "dropped": [], "selection_reason": "r"}]))
    assert runner.main(["--dataset", str(ds), "--repos-dir", str(tmp_path / "repos"), "--runs-dir",
                        str(tmp_path / "runs"), "--prompt", str(prompt), "--workers", "1",
                        "--judges", "claude"]) == 0
    m = json.loads((d / "manifest.json").read_text())
    assert m["status"] == "fixed", m.get("errors")
    fix = m["fixes"][0]
    assert fix["range_commit"] == shas[1] and fix["commit"] == shas[1] and fix["parent"] == shas[0]
    assert [f["path"] for f in fix["files"]] == ["A.java"] and "LPS-1 fix" in fix["message"]
    assert [a["outcome"] for a in m["judge_attempts"]] == ["accepted", "accepted"]
    log = next((tmp_path / "runs").glob("*.jsonl")).read_text()
    assert "downloaded" in log


def test_failed_follow_up_is_not_published(tmp_path, make_repo, github_alias, monkeypatch):
    """After a commit request the provisional first answer must never become the result."""
    src, shas = make_repo([{"files": {"A.java": "class A {}\n"}},
                           {"files": {"A.java": "class A { int x; }\n"}, "message": "fix"}])
    github_alias(URL, src)
    ds = tmp_path / "ds"
    d = adv(ds, "GHSA-big")
    cands = {"osv_modified": "2024-01-01T00:00:00Z", "status_hint": "ok", "reason": None, "repos": [],
             "candidates": [{"id": "c1", "source": "tag_diff", "repo": URL, "message": None,
                             "range": {"from": shas[0], "to": shas[1]}, "files": []}]}

    def fake_resolve(d, *a, **k):
        (d / "candidates.json").write_text(json.dumps(cands))
        return cands
    monkeypatch.setattr(runner, "resolve", fake_resolve)
    prompt = tmp_path / "P.md"
    prompt.write_text("Judge.")
    monkeypatch.setenv("OSVTOOL_JUDGE_CLAUDE_BIN", str(FAKE))
    monkeypatch.setenv("FAKE_CLAUDE_MODE", "needs")
    monkeypatch.setenv("FAKE_NEEDS", json.dumps([{"candidate_id": "c1", "commit": shas[1]}]))
    monkeypatch.setenv("FAKE_FIX", "not json")  # the follow-up crashes
    runner.main(["--dataset", str(ds), "--repos-dir", str(tmp_path / "repos"), "--runs-dir",
                 str(tmp_path / "runs"), "--prompt", str(prompt), "--workers", "1", "--judges", "claude"])
    m = json.loads((d / "manifest.json").read_text())
    assert m["status"] == "judge_failed" and not (d / "decision.json").exists()


def test_root_replaced_stops_without_writing_to_target(world, tmp_path, monkeypatch):
    outside = tmp_path / "outside"
    outside.mkdir()
    script = tmp_path / "replace_root_judge.py"
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, shutil, sys\n"
        "from pathlib import Path\n"
        "if sys.argv[1:2] == ['--version']: print('agy 1.6.4'); sys.exit(0)\n"
        "adv = Path(os.environ['OSVTOOL_INSPECT_ADV_DIR'])\n"
        "shutil.rmtree(adv)\n"
        "adv.symlink_to(Path(os.environ['OUTSIDE_DIR']))\n"
        "dec = {'status': 'no_fix_found', 'fixes': [], 'labels': {'vuln_class': None, 'cwe_primary': None,\n"
        "       'detectability': None, 'problem_text': 'p', 'code_hints': [], 'incomplete_fix_of': None},\n"
        "       'evidence': [], 'needs_commits': [], 'notes': 'n'}\n"
        "print(json.dumps({'status': 'SUCCESS', 'structured_output': dec}))\n"
    )
    script.chmod(0o755)
    monkeypatch.setenv("OSVTOOL_JUDGE_AGY_BIN", str(script))
    monkeypatch.setenv("OUTSIDE_DIR", str(outside))
    assert world("--ids", "GHSA-fix", "--judges", "agy,codex") == 0
    assert list(outside.iterdir()) == []  # neither decision.json nor manifest.json written to outside
    log = json.loads((world.tmp / "runs" / "judges" / "GHSA-fix" / "01-agy.json").read_text())
    assert log["outcome"] == "error" and log["workspace_changes"].get("root_replaced") is True
    assert log["osv_sha256"] is None and log["candidates_sha256"] is None
    # Subsequent run must skip the leftover symlink even if target has osv.json
    (outside / "osv.json").write_text('{"id": "GHSA-fix", "modified": "2024-01-01T00:00:00Z"}')
    assert runner.advisory_dirs(world.ds) == [d for d in runner.advisory_dirs(world.ds) if d.name != "GHSA-fix"]
    assert not (outside / "manifest.json").exists()
