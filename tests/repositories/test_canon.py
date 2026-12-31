"""Renamed repos and forks: one clone per repository, fork commits fetched into the root's clone."""
import json

import pytest

from osvtool.repositories.gitrepo import RepoCache
from osvtool.repositories import canon as canon_mod
from osvtool.repositories.canon import Canon, key
from osvtool.resolution.clone_cmd import clone_all, needed
from osvtool.resolution.resolve import resolve

UP = "https://github.com/up/lib"
FORK = "https://github.com/someone/lib"
OLD = "https://github.com/oldorg/lib"
BASE = [{"files": {"A.java": "a0\n"}}, {"files": {"A.java": "a1\n"}, "message": "upstream work"}]
CANON = Canon({key(FORK): {"status": "ok", "url": FORK, "fork_of": UP},
               key(OLD): {"status": "ok", "url": UP, "fork_of": None}})


@pytest.fixture
def cache(tmp_path):
    return RepoCache(tmp_path / "repos")


def _world(tmp_path, make_repo, github_alias, git):
    up, up_shas = make_repo(BASE, name="up")
    # same commits -> same SHAs, plus one commit only the fork has, and a PR ref in the fork
    fork, fork_shas = make_repo(BASE + [{"files": {"A.java": "fixed\n"}, "message": "fix in fork"}], name="fork")
    git(fork, "update-ref", "refs/pull/7/head", fork_shas[2])
    assert fork_shas[:2] == up_shas
    github_alias(UP, up)
    github_alias(FORK, fork)
    github_alias(OLD, up)
    return fork_shas[2]


def _adv(tmp_path, refs):
    d = tmp_path / "ds" / "GHSA-f"
    d.mkdir(parents=True, exist_ok=True)
    (d / "osv.json").write_text(json.dumps({"id": "GHSA-f", "modified": "m", "references": refs}))
    return d


def test_fork_commit_resolved_in_root_clone(tmp_path, make_repo, github_alias, git, cache):
    fix = _world(tmp_path, make_repo, github_alias, git)
    d = _adv(tmp_path, [{"type": "PACKAGE", "url": UP}, {"type": "WEB", "url": f"{FORK}/commit/{fix}"}])
    c = resolve(d, cache, {}, CANON)["candidates"]
    assert [(x["repo"], x["commit"]) for x in c] == [(UP, fix)]
    assert c[0]["message"].startswith(f"[via fork {FORK}]") and c[0]["url"].startswith(FORK)
    assert not cache.path_for(FORK).exists() and cache.path_for(UP).exists()
    assert c[0]["files"] and c[0]["files"][0]["path"] == "A.java"


def test_fork_pr_resolved_in_root_clone(tmp_path, make_repo, github_alias, git, cache):
    fix = _world(tmp_path, make_repo, github_alias, git)
    d = _adv(tmp_path, [{"type": "PACKAGE", "url": UP}, {"type": "WEB", "url": f"{FORK}/pull/7"}])
    c = resolve(d, cache, {}, CANON)["candidates"]
    assert len(c) == 1 and c[0]["repo"] == UP and c[0]["range"]["to"] == fix and not c[0]["error"]
    assert not cache.path_for(FORK).exists()


def test_fork_kept_when_root_not_needed(tmp_path, make_repo, github_alias, git, cache):
    """A "fork" whose root we would not clone anyway (e.g. a jenkinsci plugin forked from an
    author's stale repo) is cloned itself; its root is not cloned."""
    fix = _world(tmp_path, make_repo, github_alias, git)
    d = _adv(tmp_path, [{"type": "WEB", "url": f"{FORK}/commit/{fix}"}])
    assert resolve(d, cache, {}, CANON)["candidates"][0]["repo"] == FORK
    assert cache.path_for(FORK).exists() and not cache.path_for(UP).exists()
    s = clone_all([d], {}, RepoCache(tmp_path / "repos2"), tmp_path / "runs", workers=1, canon=CANON)
    assert (s["repos"], s["fork_fetches"]) == (1, 0)
    assert RepoCache(tmp_path / "repos2").existing(FORK) and not RepoCache(tmp_path / "repos2").existing(UP)


def test_without_canon_the_fork_is_cloned(tmp_path, make_repo, github_alias, git, cache):
    fix = _world(tmp_path, make_repo, github_alias, git)
    d = _adv(tmp_path, [{"type": "WEB", "url": f"{FORK}/commit/{fix}"}])
    c = resolve(d, cache, {})["candidates"]
    assert c[0]["repo"] == FORK and cache.path_for(FORK).exists()


def test_renamed_repo_cloned_once(tmp_path, make_repo, github_alias, git, cache):
    _world(tmp_path, make_repo, github_alias, git)
    sha = make_repo(BASE, name="up2")[1][1]
    d = _adv(tmp_path, [{"type": "PACKAGE", "url": OLD}, {"type": "WEB", "url": f"{OLD}/commit/{sha}"},
                        {"type": "WEB", "url": f"{UP}/commit/{sha}"}])
    out = resolve(d, cache, {}, CANON)
    assert [r["url"] for r in out["repos"]] == [UP]
    assert [(c["repo"], c["commit"]) for c in out["candidates"]] == [(UP, sha)]  # deduped
    assert not cache.path_for(OLD).exists()


def test_clone_only_fetches_fork_commit_not_fork(tmp_path, make_repo, github_alias, git, cache):
    fix = _world(tmp_path, make_repo, github_alias, git)
    d = _adv(tmp_path, [{"type": "PACKAGE", "url": UP}, {"type": "WEB", "url": f"{FORK}/commit/{fix}"}, {"type": "WEB", "url": f"{FORK}/pull/7"}])
    osv = json.loads((d / "osv.json").read_text())
    must, chain, forks = needed(osv, {}, CANON)
    assert must == [UP, UP] and [lk.kind for lk in forks] == ["commit", "pull"]  # UP is the package repo
    s = clone_all([d], {}, cache, tmp_path / "runs", workers=2, canon=CANON)
    assert (s["repos"], s["ok"], s["fork_fetches"], s["fork_fetch_failed"]) == (1, 1, 2, 0)
    assert not cache.path_for(FORK).exists()
    up = cache.existing(UP)
    assert up.expand_sha(fix) == fix  # resolve later needs no network for it


def test_clone_only_falls_back_to_cloning_fork(tmp_path, make_repo, github_alias, git, cache):
    _world(tmp_path, make_repo, github_alias, git)
    d = _adv(tmp_path, [{"type": "PACKAGE", "url": UP}, {"type": "WEB", "url": f"{FORK}/commit/{'f' * 40}"}])  # not in the fork
    s = clone_all([d], {}, cache, tmp_path / "runs", workers=1, canon=CANON)
    assert s["fork_fetch_failed"] == 1 and cache.path_for(FORK).exists()


def test_build_records_renames_under_both_urls(tmp_path, monkeypatch):
    answers = {OLD: {"status": "ok", "url": UP, "fork_of": None},
               FORK: {"status": "ok", "url": FORK, "fork_of": UP},
               "https://github.com/x/gone": {"status": "gone"}}
    monkeypatch.setattr(canon_mod, "lookup", lambda u: answers[u])
    monkeypatch.setattr(canon_mod.shutil, "which", lambda _: "/usr/bin/gh")
    path = tmp_path / "_repo_canon.json"
    st = canon_mod.build([OLD, FORK, "https://github.com/x/gone", "https://gitlab.com/a/b"], path)
    assert st["looked_up"] == 3 and st["renamed"] == 1 and st["forks"] == 1 and st["gone"] == 1
    c = Canon.load(path)
    assert c.url(OLD) == UP and c.url(UP) == UP and c.fork_of(FORK) == UP and c.url("https://gitlab.com/a/b").endswith("a/b")
    calls = []
    monkeypatch.setattr(canon_mod, "lookup", lambda u: calls.append(u) or answers[u])
    canon_mod.build([OLD, FORK], path)
    assert calls == []  # cached


def test_moved_and_unavailable_repos(tmp_path, make_repo, github_alias, git, cache):
    from osvtool.repositories.urls import is_denied_repo
    assert Canon().url("https://git.eclipse.org/c/jgit/jgit") == "https://github.com/eclipse-jgit/jgit"
    assert is_denied_repo("https://github.com/github/advisory-review") and is_denied_repo("https://cgit.freebsd.org/ports")
    gone = "https://github.com/x/gone"
    canon = Canon({key(gone): {"status": "gone"}})
    _world(tmp_path, make_repo, github_alias, git)
    d = _adv(tmp_path, [{"type": "PACKAGE", "url": gone}, {"type": "PACKAGE", "url": UP},
                        {"type": "WEB", "url": f"{gone}/commit/{'a' * 40}"}])
    out = resolve(d, cache, {}, canon)
    assert [r["url"] for r in out["repos"]][0] == UP  # gone repo never selected
    errs = [c["error"] for c in out["candidates"] if c["url"] and gone in c["url"]]
    assert errs == ["repo unavailable"]
    assert any("gone or private" in (r["error"] or "") for r in out["repos"])
    osv = json.loads((d / "osv.json").read_text())
    must, chain, _ = needed(osv, {}, canon)
    assert gone not in must and gone not in chain


def test_svn_advisory_clones_its_apache_mirror():
    osv = {"affected": [{"package": {"ecosystem": "Maven", "name": "org.apache.poi:poi"}}],
           "references": [{"type": "WEB", "url": "http://svn.apache.org/viewvc?view=revision&revision=1834207"}]}
    must, chain, _ = needed(osv, {"org.apache.poi:poi": "https://github.com/apache/poi"}, Canon())
    assert "https://github.com/apache/poi" in must



def test_fork_fetch_is_blob_filtered(tmp_path, make_repo, github_alias, git, cache):
    """A fork fetch must not download every blob of the fork's commits."""
    fix = _world(tmp_path, make_repo, github_alias, git)
    repo = cache.ensure(UP)
    assert repo.fetch_commit(fix, remote=FORK)
    out = git(repo.path, "rev-list", "--objects", "--missing=print", fix)
    assert any(line.startswith("?") for line in out.splitlines())  # the fix's blob stayed remote


def test_only_gone_repo_is_final_not_retryable(tmp_path, cache):
    gone = "https://github.com/x/gone"
    canon = Canon({key(gone): {"status": "gone"}})
    d = _adv(tmp_path, [{"type": "WEB", "url": f"{gone}/commit/{'a' * 40}"}])
    out = resolve(d, cache, {}, canon)
    assert out["status_hint"] == "no_candidates"
