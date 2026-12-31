"""Shared test fixtures.

make_repo(tmp_path, commits) builds a real, non-bare source repo with deterministic SHAs
(fixed author/committer/date). github_alias(monkeypatch, url, local_path) makes git rewrite
`url` to the local repo via GIT_CONFIG_* env (insteadOf), so code under test clones
"https://github.com/o/r" from disk. Aliases accumulate within one test.
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

_GIT_ENV = {
    "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.com",
    "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.com",
    "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull,
    "GIT_TERMINAL_PROMPT": "0",
}


def _git(cwd: Path, *args: str, env: dict | None = None) -> str:
    e = {**os.environ, **_GIT_ENV, **(env or {})}
    return subprocess.run(["git", "-c", "core.quotePath=false", *args], cwd=cwd, env=e,
                          check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture(autouse=True)
def _host_git(monkeypatch):
    """Tests clone local fixture repos (file transport) on the host, without the docker sandbox."""
    from osvtool.repositories import gitrepo
    monkeypatch.setenv("OSVTOOL_GIT_SANDBOX", "host")
    # every git a test runs ignores the user's config (global hooks, signing, identity rules)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_SYSTEM", os.devnull)
    monkeypatch.setattr(gitrepo, "ALLOWED_PROTOCOLS", ("https", "file"))
    # never call the GitHub API from tests; tests that need canon data pass a Canon directly
    from osvtool.repositories import canon
    monkeypatch.setattr(canon, "lookup", lambda url: {"status": "error", "error": "no network in tests"})


@pytest.fixture
def git():
    """git(cwd, *args) -> stdout, with make_repo's fixed identity and isolated config, and a fixed
    date (2021-01-01) so commits made with it have stable SHAs."""
    date = {"GIT_AUTHOR_DATE": "2021-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2021-01-01T00:00:00Z"}
    return lambda cwd, *args: _git(cwd, *args, env=date)


@pytest.fixture
def make_repo(tmp_path):
    """Return build(commits, name="src") -> (path, [sha per commit]).

    Each commit dict: {files: {path: bytes|str|None}, message: str, tag?: str, ref?: str}.
    files value None deletes the path. `tag` creates a lightweight tag on the commit;
    `ref` (e.g. "refs/pull/1/head") points that ref at the commit. Commits are linear on
    branch `main`, dated 2020-01-01 + index days. The repo allows filter and any-SHA fetches
    so partial clones from it work.
    """
    counter = [0]

    def build(commits: list[dict], name: str | None = None):
        counter[0] += 1
        path = tmp_path / "srcrepos" / (name or f"src{counter[0]}")
        path.mkdir(parents=True)
        _git(path, "init", "-q", "-b", "main")
        _git(path, "config", "uploadpack.allowFilter", "true")
        _git(path, "config", "uploadpack.allowAnySHA1InWant", "true")
        shas = []
        for i, c in enumerate(commits):
            for rel, data in c.get("files", {}).items():
                f = path / rel
                if data is None:
                    f.unlink(missing_ok=True)
                    continue
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_bytes(data.encode() if isinstance(data, str) else data)
            _git(path, "add", "-A")
            date = f"2020-01-{i + 1:02d}T00:00:00+0000"
            _git(path, "commit", "-q", "--allow-empty", "-m", c.get("message", f"commit {i}"),
                 env={"GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date})
            sha = _git(path, "rev-parse", "HEAD")
            shas.append(sha)
            if c.get("tag"):
                _git(path, "tag", c["tag"])
            if c.get("ref"):
                _git(path, "update-ref", c["ref"], sha)
        return path, shas

    return build


@pytest.fixture
def github_alias(monkeypatch):
    """Return alias(url, local_path): make git map `url` to file://local_path. Accumulates."""
    def alias(url: str, local_path) -> None:
        n = int(os.environ.get("GIT_CONFIG_COUNT", "0"))
        monkeypatch.setenv(f"GIT_CONFIG_KEY_{n}", f"url.file://{Path(local_path).resolve()}.insteadOf")
        monkeypatch.setenv(f"GIT_CONFIG_VALUE_{n}", url)
        monkeypatch.setenv("GIT_CONFIG_COUNT", str(n + 1))
    return alias


@pytest.fixture
def fake_judge():
    return str(Path(__file__).parent / "fixtures" / "fake_judge.py")


@pytest.fixture
def make_advisory(tmp_path):
    def build(refs):
        d = tmp_path / "ds" / "GHSA-1"
        d.mkdir(parents=True)
        record = {"id": d.name, "modified": "m", "references": refs}
        (d / "osv.json").write_text(json.dumps(record))
        return d

    return build
