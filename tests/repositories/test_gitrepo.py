import time

import pytest

from osvtool.repositories.gitrepo import GitError, RepoCache

URL = "https://github.com/o/r"


@pytest.fixture
def setup(tmp_path, make_repo, github_alias):
    src, shas = make_repo([
        {"files": {"a.txt": "one\n"}, "message": "first", "tag": "v1"},
        {"files": {"a.txt": "two\n", "bin.dat": b"\x00\x01\x02", "dir x/ü.txt": "u\n"},
         "message": "fix for ghsa-aaaa-bbbb-cccc", "tag": "v2", "ref": "refs/pull/1/head"},
    ])
    github_alias(URL, src)
    cache = RepoCache(tmp_path / "repos")
    return src, shas, cache


def test_ensure_clones_and_no_refetch(setup):
    _, shas, cache = setup
    repo = cache.ensure(URL)
    assert repo.path == cache.root / "github.com" / "o" / "r.git"
    assert repo.path.is_dir()
    assert repo.has_commit(shas[0])
    fh = repo.path / "FETCH_HEAD"
    cache2 = RepoCache(cache.root)
    cache2.ensure(URL)  # exists: fetches once (first in this cache instance)
    assert fh.exists()
    m = fh.stat().st_mtime_ns
    time.sleep(0.05)
    cache2.ensure(URL)
    assert fh.stat().st_mtime_ns == m


@pytest.mark.parametrize("bad", [
    "https://github.com/../x", "https://github.com/o/..", "https://github.com/o/r r",
    "ftp://github.com/o/r", "https://github.com/o",
])
def test_path_for_rejects(tmp_path, bad):
    with pytest.raises(GitError):
        RepoCache(tmp_path).path_for(bad)


def test_path_for_variants(tmp_path):
    c = RepoCache(tmp_path)
    assert c.path_for("http://github.com/o/r.git/") == tmp_path / "github.com" / "o" / "r.git"
    assert c.path_for("https://gitlab.com/a/b/c") == tmp_path / "gitlab.com" / "a__b" / "c.git"


def test_expand_sha(setup):
    _, shas, cache = setup
    repo = cache.ensure(URL)
    assert repo.expand_sha(shas[1][:7]) == shas[1]
    assert repo.expand_sha("0000000") is None
    assert repo.expand_sha("zz") is None


def test_fetch_ref(setup):
    _, shas, cache = setup
    repo = cache.ensure(URL)
    assert repo.fetch_ref("refs/pull/1/head") == shas[1]
    assert repo.fetch_ref("refs/pull/99/head") is None


def test_numstat_binary_and_unicode(setup):
    _, shas, cache = setup
    repo = cache.ensure(URL)
    ns = {p: (a, d) for p, a, d in repo.numstat(shas[0], shas[1])}
    assert ns["bin.dat"] == (None, None)
    assert ns["dir x/ü.txt"] == (1, 0)
    assert ns["a.txt"] == (1, 1)


def test_log_grep_case_insensitive(setup):
    _, shas, cache = setup
    repo = cache.ensure(URL)
    assert repo.log_grep(["GHSA-aaaa-bbbb-cccc"]) == [shas[1]]
    assert repo.log_grep(["nothing-here"]) == []


def test_misc_helpers(setup):
    _, shas, cache = setup
    repo = cache.ensure(URL)
    assert repo.parent(shas[1]) == shas[0]
    assert repo.parent(shas[0]) is None
    assert repo.is_ancestor(shas[0], shas[1]) and not repo.is_ancestor(shas[1], shas[0])
    assert set(repo.tags()) == {"v1", "v2"}
    assert repo.default_branch() == "main"
    assert repo.merge_base(shas[0], shas[1]) == shas[0]
    assert repo.log_range(shas[0], shas[1]) == [(shas[1], "fix for ghsa-aaaa-bbbb-cccc")]
    assert repo.message(shas[0]).strip() == "first"
    assert repo.commit_date(shas[0]).startswith("2020-01-01")
    assert b"+two" in repo.diff(shas[0], shas[1])
    assert repo.blob(shas[1], "a.txt") == b"two\n"
    assert repo.blob(shas[1], "nope") is None


def test_dead_repo_fails_fast(tmp_path, github_alias):
    github_alias("https://github.com/o/missing", tmp_path / "nonexistent")
    t = time.time()
    with pytest.raises(GitError):
        RepoCache(tmp_path / "repos").ensure("https://github.com/o/missing")
    assert time.time() - t < 30


def test_no_lazy_fetch(setup):
    _, shas, cache = setup
    repo = cache.ensure(URL)  # blobs not fetched (partial clone)
    with pytest.raises(GitError):
        repo.run("cat-file", "blob", f"{shas[1]}:a.txt", lazy_fetch=False)
    assert repo.run("cat-file", "blob", f"{shas[1]}:a.txt") == b"two\n"


def test_fetch_ref_network_error_raises(setup):
    src, shas, cache = setup
    repo = cache.ensure(URL)
    assert repo.path.joinpath("refs").exists()
    # point origin at a path that no longer exists: a real transport failure, not a missing ref
    repo.run("remote", "set-url", "origin", str(src.parent / "gone"))
    with pytest.raises(GitError):
        repo.fetch_ref("refs/pull/1/head")


def test_fetch_ref_stores_under_refs_osv(setup):
    _, shas, cache = setup
    repo = cache.ensure(URL)
    assert repo.fetch_ref("refs/pull/1/head") == shas[1]
    assert repo.run("rev-parse", "refs/osv/pull/1").decode().strip() == shas[1]


def test_failed_clone_leaves_nothing(tmp_path, github_alias):
    github_alias("https://github.com/o/missing", tmp_path / "nonexistent")
    cache = RepoCache(tmp_path / "repos")
    with pytest.raises(GitError):
        cache.ensure("https://github.com/o/missing")
    owner = cache.root / "github.com" / "o"
    assert not any(p.name.startswith("missing.git") for p in owner.iterdir())


def test_stale_partial_clone_is_replaced(setup):
    _, shas, cache = setup
    path = cache.path_for(URL)
    # simulate a crash mid-clone from an older run: a stale temp dir exists, final dir doesn't
    stale = path.with_name(path.name + ".tmp-99999")
    stale.mkdir(parents=True)
    (stale / "junk").write_text("x")
    repo = cache.ensure(URL)
    assert repo.has_commit(shas[1])
    assert not stale.exists()



def test_commit_times_skips_unknown_shas(tmp_path):
    import subprocess
    from osvtool.repositories.gitrepo import Repo
    src = tmp_path / "r"
    subprocess.run(["git", "init", "-q", str(src)], check=True)
    (src / "f").write_text("x")
    subprocess.run(["git", "-C", str(src), "add", "."], check=True)
    subprocess.run(["git", "-C", str(src), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "1"], check=True)
    sha = subprocess.run(["git", "-C", str(src), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    got = Repo(src / ".git", "https://example.invalid/x/y").commit_times([sha, "1" * 40])
    assert list(got) == [sha]
