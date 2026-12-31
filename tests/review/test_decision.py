import copy
import json

import pytest

from osvtool import cli
from osvtool.review.decision import DECISION_SCHEMA_PATH, validate
from osvtool.repositories.gitrepo import RepoCache
from osvtool.resolution.resolve import resolve

URL = "https://github.com/o/r"
BASE = "".join(f"l{i}\n" for i in range(1, 41))


def edit(lines):
    ls = BASE.splitlines(keepends=True)
    for i in lines:
        ls[i - 1] = f"X{i}\n"
    return "".join(ls)


@pytest.fixture
def setup(tmp_path, make_repo, github_alias, git):
    """main: c0 -> c1 (A.java 2 hunks + T test) -> c2 (B.java); side branch: c0 -> s1 (A.java)."""
    src, shas = make_repo([
        {"files": {"A.java": BASE}},
        {"files": {"A.java": edit([3, 30]), "src/test/java/T.java": "t\n"}},
        {"files": {"B.java": "b\n"}},
    ])
    git(src, "checkout", "-qb", "side", shas[0])
    (src / "A.java").write_text(edit([5]))
    git(src, "commit", "-qam", "backport")
    side = git(src, "rev-parse", "HEAD")
    git(src, "checkout", "-q", "main")
    github_alias(URL, src)
    d = tmp_path / "ds" / "GHSA-1"
    d.mkdir(parents=True)
    refs = [{"type": "WEB", "url": f"{URL}/commit/{s}"} for s in (shas[1], shas[2], side)]
    (d / "osv.json").write_text(json.dumps({"id": "GHSA-1", "modified": "m", "references": refs}))
    cache = RepoCache(tmp_path / "repos")
    cands = resolve(d, cache, {})
    assert [c["id"] for c in cands["candidates"]] == ["c1", "c2", "c3"]
    return d, cands, cache.ensure(URL), tmp_path / "repos"


GOOD = {
    "status": "fixed",
    "fixes": [{
        "candidate_ids": ["c1", "c2"],
        "fix_source": "commit_ref",
        "commit": None, "confidence": "high",
        "selected": [{"path": "A.java", "hunks": [1, 2]}, {"path": "B.java", "hunks": "all"}],
        "dropped": [{"path": "src/test/java/T.java", "reason": "test"}],
        "selection_reason": "security check added",
    }],
    "labels": {"vuln_class": "xss", "cwe_primary": "CWE-79", "detectability": "diff_local",
               "problem_text": "Stored XSS in renderer.", "code_hints": ["A#f()"],
               "incomplete_fix_of": None},
    "evidence": [{"candidate_id": "c3", "verdict": "rejected", "reason": "backport duplicate"}],
    "needs_commits": [],
    "notes": "",
}


def bad(mutate):
    d = copy.deepcopy(GOOD)
    mutate(d)
    return d


def test_schema_file_loads():
    assert json.loads(DECISION_SCHEMA_PATH.read_text())["additionalProperties"] is False


def test_valid_decision_passes(setup):
    _, cands, repo, _ = setup
    assert validate(GOOD, cands, repo) == []
    assert validate({**GOOD, "status": "no_fix_found", "fixes": []}, cands, repo) == []


def test_backport_branch_alone_is_fine(setup):
    _, cands, repo, _ = setup
    d = bad(lambda x: x["fixes"].append({**x["fixes"][0], "candidate_ids": ["c3"],
                                          "selected": [{"path": "A.java", "hunks": [1]}]}))
    assert validate(d, cands, repo) == []


@pytest.mark.parametrize("mutate, needle", [
    (lambda d: d["fixes"][0].__setitem__("candidate_ids", ["c1", "c9"]), "unknown candidate"),
    (lambda d: d["fixes"][0].__setitem__("candidate_ids", ["c2", "c1"]), "ancestry"),
    (lambda d: d["fixes"][0].__setitem__("candidate_ids", ["c1", "c3"]), "ancestry"),
    (lambda d: d["fixes"][0]["selected"].append({"path": "Nope.java", "hunks": "all"}), "not in the diff"),
    (lambda d: d["fixes"][0]["selected"][0].__setitem__("hunks", [9]), "hunk 9"),
    (lambda d: d.__setitem__("fixes", []), "fixes"),
    (lambda d: d.__setitem__("extra", 1), "Additional properties"),
    (lambda d: d["fixes"][0]["selected"][0].__setitem__("hunks", []), "schema"),
    (lambda d: d["labels"].__setitem__("cwe_primary", "79"), "schema"),
])
def test_invalid(setup, mutate, needle):
    _, cands, repo, _ = setup
    errs = validate(bad(mutate), cands, repo)
    assert errs and any(needle in e for e in errs), errs


def test_without_repo_only_static_checks(setup):
    _, cands, _, _ = setup
    assert validate(bad(lambda d: d["fixes"][0]["selected"][0].__setitem__("hunks", [9])), cands, None) == []
    assert validate(bad(lambda d: d["fixes"][0].__setitem__("candidate_ids", ["c7"])), cands, None)


def test_cli(setup, capsys, monkeypatch):
    d, _, _, repos = setup
    monkeypatch.setenv("OSVTOOL_REPOS_DIR", str(repos))
    (d / "decision.json").write_text(json.dumps(GOOD))
    assert cli.main(["validate-decision", str(d)]) == 0
    (d / "other.json").write_text(json.dumps(bad(lambda x: x.__setitem__("fixes", []))))
    assert cli.main(["validate-decision", str(d), "--file", str(d / "other.json")]) == 1
    assert "fixes" in capsys.readouterr().out
    (d / "broken.json").write_text("not json")
    assert cli.main(["validate-decision", str(d), "--file", str(d / "broken.json")]) == 1


def test_commit_inside_range_and_needs_commits(setup, git):
    _, cands, repo, _ = setup
    shas = [c["commit"] for c in cands["candidates"]]  # c1, c2 on main, c3 = side
    cands = copy.deepcopy(cands)
    cands["candidates"].append({"id": "c4", "source": "tag_diff", "repo": URL,
                                "range": {"from": cands["candidates"][0]["parent"], "to": shas[1]}})
    dec = copy.deepcopy(GOOD)
    dec["fixes"] = [dict(dec["fixes"][0], candidate_ids=["c4"], commit=shas[0][:10],
                         selected=[{"path": "A.java", "hunks": [2]}],)]
    assert validate(dec, cands, repo) == []
    dec["fixes"][0]["selected"] = [{"path": "B.java", "hunks": "all"}]  # in the range, not in the commit
    assert validate(dec, cands, repo) == ["fix 1: B.java is not in the diff of group c4"]
    dec["fixes"][0]["commit"] = shas[2]  # the side-branch backport is outside the range
    assert "is not inside the range of c4" in validate(dec, cands, repo)[0]
    dec["fixes"][0].update(candidate_ids=["c1"], commit=shas[0])
    assert "needs a range candidate" in validate(dec, cands, repo)[0]
    ok = copy.deepcopy(GOOD)
    ok["needs_commits"] = [{"candidate_id": "c4", "commit": shas[1]}]
    assert validate(ok, cands, repo) == []
    ok["needs_commits"] = [{"candidate_id": "c4", "commit": shas[2]}, {"candidate_id": "c9", "commit": shas[1]}]
    assert [e.split(":")[0] for e in validate(ok, cands, repo)] == ["needs_commits 1", "needs_commits 2"]


def test_legacy_decision_and_duplicate_fixes(setup):
    _, cands, repo, _ = setup
    old = copy.deepcopy(GOOD)
    del old["needs_commits"]
    del old["fixes"][0]["commit"]
    assert validate(old, cands, repo) == []
    dup = copy.deepcopy(GOOD)
    dup["fixes"].append(copy.deepcopy(dup["fixes"][0]))
    assert validate(dup, cands, repo) == ["fix 2: same diff as fix 1: merge them into one entry"]
