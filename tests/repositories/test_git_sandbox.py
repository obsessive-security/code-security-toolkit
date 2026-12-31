"""Git hardening and the docker network sandbox (osvtool.repositories.gitrepo)."""
import shutil
import subprocess
from pathlib import Path

import pytest

from osvtool.repositories import gitrepo
from osvtool.repositories.gitrepo import GitError, RepoCache, docker_git_cmd, run_git


def test_every_call_is_hardened(monkeypatch):
    seen = []
    monkeypatch.setattr(gitrepo, "run_killable", lambda cmd, **k: (seen.append((cmd, k["env"])) or (0, b"", b"")))
    run_git(["status"])
    cmd, env = seen[0]
    opts = [cmd[i + 1] for i, a in enumerate(cmd) if a == "-c"]
    assert {"core.hooksPath=/dev/null", "submodule.recurse=false", "protocol.allow=never"} <= set(opts)
    assert env["GIT_CONFIG_NOSYSTEM"] == "1" and env["GIT_NO_LAZY_FETCH"] == "1"


def test_only_allowed_transports(tmp_path, make_repo, monkeypatch):
    src, _ = make_repo([{"files": {"A": "a\n"}}])
    monkeypatch.setattr(gitrepo, "ALLOWED_PROTOCOLS", ("https",))
    with pytest.raises(GitError, match="transport 'file' not allowed"):
        run_git(["clone", "--bare", str(src), str(tmp_path / "x.git")], lazy_fetch=True, mount=tmp_path)


def test_docker_mode_host_calls_never_fetch(monkeypatch, tmp_path):
    """In docker mode a call without a mount runs on the host and cannot reach a remote."""
    monkeypatch.setenv("OSVTOOL_GIT_SANDBOX", "docker")
    seen = []
    monkeypatch.setattr(gitrepo, "run_killable", lambda cmd, **k: (seen.append((cmd, k["env"])) or (0, b"", b"")))
    run_git(["patch-id"], lazy_fetch=True)
    gitrepo.Repo(tmp_path / "r.git", "u").run("cat-file", "-e", "HEAD", lazy_fetch=False)
    assert all(cmd[0] == "git" and env["GIT_NO_LAZY_FETCH"] == "1" for cmd, env in seen)


def test_docker_mode_network_calls_go_to_container(monkeypatch, tmp_path):
    monkeypatch.setenv("OSVTOOL_GIT_SANDBOX", "docker")
    seen = []
    # the offline host attempt fails (blobs missing), so the read is retried in the container
    monkeypatch.setattr(gitrepo, "run_killable",
                        lambda cmd, **k: (seen.append(cmd) or ((1, b"", b"missing") if cmd[0] == "git" else (0, b"", b""))))
    repo = gitrepo.Repo(tmp_path / "o" / "r.git", "u")
    repo.run("diff", "a", "b")  # lazy fetch on: may download blobs
    assert seen[0][0] == "git" and seen[1][:2] == ["docker", "run"]
    seen[:] = seen[1:]
    # only this repo is mounted (not its siblings), and its path maps to the mount root
    assert f"{(tmp_path / 'o' / 'r.git').resolve()}:/w" in seen[0] and "--git-dir" in seen[0] and seen[0][seen[0].index("--git-dir") + 1] == "/w"


def test_docker_cmd_is_locked_down(tmp_path):
    cmd = docker_git_cmd(["--git-dir", str(tmp_path.resolve() / "r.git"), "fetch"], tmp_path, "n")
    for flag in ("--read-only", "--rm", "no-new-privileges", "ALL"):
        assert flag in cmd
    assert cmd[cmd.index("--cap-drop") + 1] == "ALL"
    assert "/w/r.git" in cmd and str(tmp_path.resolve() / "r.git") not in cmd
    assert not any(a.startswith("--privileged") or a == "--network=host" for a in cmd)


def test_bad_sandbox_mode(monkeypatch):
    monkeypatch.setenv("OSVTOOL_GIT_SANDBOX", "vm")
    with pytest.raises(GitError, match="docker or host"):
        run_git(["status"], lazy_fetch=True, mount=Path("."))


def _image_available() -> bool:
    if not shutil.which("docker"):
        return False
    r = subprocess.run(["docker", "image", "inspect", gitrepo.GIT_IMAGE], capture_output=True)
    return r.returncode == 0


@pytest.mark.skipif(not _image_available(), reason="docker or the git sandbox image not available")
def test_real_container_clone_and_lazy_diff(tmp_path, make_repo, git, monkeypatch):
    """End to end in the container: partial clone, then a lazy-fetching diff, all inside the
    mounted owner dir (the source repo lives there too so the container can see it)."""
    monkeypatch.setenv("OSVTOOL_GIT_SANDBOX", "docker")
    owner = tmp_path / "owner"
    owner.mkdir()
    src, shas = make_repo([{"files": {"A.java": "a\n"}}, {"files": {"A.java": "b\n"}}])
    up = owner / "upstream.git"
    shutil.copytree(src / ".git", up)  # a .git dir is a bare repo; keeps make_repo's filter config
    # file:// URL as the container sees it: a real transport, so --filter applies (a plain path
    # would copy every object)
    run_git(["clone", "--bare", "--filter=blob:none", "--", "file:///w/upstream.git", str(owner / "r.git")],
            lazy_fetch=True, mount=owner)
    # later calls mount only r.git: move the source inside it so /w/upstream.git still resolves
    shutil.move(str(up), str(owner / "r.git" / "upstream.git"))
    repo = gitrepo.Repo(owner / "r.git", "local")
    with pytest.raises(GitError):  # blobs not downloaded yet, host may not fetch
        repo.diff(shas[0], shas[1], lazy_fetch=False)
    assert b"+b" in repo.diff(shas[0], shas[1])  # fetched inside the container
    assert b"+b" in repo.diff(shas[0], shas[1], lazy_fetch=False)  # now local on the host


def test_relative_repos_dir_is_absolute_in_docker(tmp_path, monkeypatch):
    """Regression: --repos-dir repos (relative) made the container clone into a stray nested
    dir, and the rename then failed with FileNotFoundError, killing the clone run."""
    monkeypatch.setenv("OSVTOOL_GIT_SANDBOX", "docker")
    monkeypatch.chdir(tmp_path)
    # The clone is mocked, so its hostname should resolve offline too.
    monkeypatch.setattr("socket.getaddrinfo", lambda *a, **kw: [(2, 1, 6, "", ("1.1.1.1", 443))])
    seen = []
    monkeypatch.setattr(gitrepo, "run_killable", lambda cmd, **k: (seen.append(cmd) or (1, b"", b"x")))
    cache = RepoCache(Path("repos"))
    assert cache.root.is_absolute()
    with pytest.raises(GitError):
        cache.ensure("https://github.com/o/r")
    clone = seen[0]
    target = clone[-1]
    assert target.startswith("/w/r.git.tmp-"), target  # mapped into the mount, not "repos/..."


def test_docker_refuses_relative_paths(tmp_path):
    with pytest.raises(GitError, match="absolute"):
        docker_git_cmd(["clone", "--", "https://x/y", "repos/github.com/o/r.git"], tmp_path, "n")


def test_docker_refuses_private_hosts(monkeypatch):
    monkeypatch.setenv("OSVTOOL_GIT_SANDBOX", "docker")
    for u in ["https://127.0.0.1/o/r", "https://localhost/o/r", "https://10.0.0.5/o/r"]:
        with pytest.raises(GitError):
            gitrepo.check_public_host(u)
    monkeypatch.setenv("OSVTOOL_GIT_SANDBOX", "host")
    gitrepo.check_public_host("https://127.0.0.1/o/r")  # host mode: no network anyway


def test_fork_refs_keyed_by_owner_and_name():
    assert gitrepo.Repo._fork_ns("https://github.com/a/x") != gitrepo.Repo._fork_ns("https://github.com/a/y")


def test_top_level_gerrit_repo_has_a_cache_path(tmp_path):
    assert RepoCache(tmp_path).path_for("https://gerrit.googlesource.com/gerrit") == \
        tmp_path.resolve() / "gerrit.googlesource.com" / "_" / "gerrit.git"
    with pytest.raises(GitError):
        RepoCache(tmp_path).path_for("https://github.com/onlyowner")


def test_hardening_ignores_repo_attributes():
    from osvtool.repositories.gitrepo import EMPTY_TREE, _hardening
    assert f"attr.tree={EMPTY_TREE}" in _hardening()


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker not available")
def test_real_container_batch_hydrate(tmp_path, make_repo, git, monkeypatch):
    """hydrate() fetches exactly the missing blobs of a diff in one sandboxed fetch."""
    if subprocess.run(["docker", "info"], capture_output=True).returncode != 0:
        pytest.skip("docker daemon not running")
    monkeypatch.setenv("OSVTOOL_GIT_SANDBOX", "docker")
    owner = tmp_path / "owner"
    owner.mkdir()
    src, shas = make_repo([{"files": {"A.java": "a\n"}}, {"files": {"A.java": "b\n", "B.java": "n\n"}}])
    up = owner / "upstream.git"
    shutil.copytree(src / ".git", up)
    run_git(["clone", "--bare", "--filter=blob:none", "--", "file:///w/upstream.git", str(owner / "r.git")],
            lazy_fetch=True, mount=owner)
    shutil.move(str(up), str(owner / "r.git" / "upstream.git"))
    repo = gitrepo.Repo(owner / "r.git", "local")
    assert len(repo.missing_blobs(shas[0], shas[1])) == 3
    assert repo.hydrate(shas[0], shas[1]) == 3
    assert repo.missing_blobs(shas[0], shas[1]) == []
    assert b"+b" in repo.diff(shas[0], shas[1], lazy_fetch=False)


def test_compact_merges_packs_keeping_objects(tmp_path):
    import subprocess
    from osvtool.repositories.gitrepo import Repo
    src = tmp_path / "src"
    subprocess.run(["git", "init", "-q", "--bare", str(src)], check=True)
    work = tmp_path / "w"
    subprocess.run(["git", "init", "-q", str(work)], check=True)
    for i in range(5):
        (work / f"f{i}").write_text(str(i))
        subprocess.run(["git", "-C", str(work), "add", "."], check=True)
        subprocess.run(["git", "-C", str(work), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", str(i)], check=True)
        subprocess.run(["git", "-C", str(work), "push", "-q", str(src), "HEAD:refs/heads/main"], check=True)
        subprocess.run(["git", "--git-dir", str(src), "repack", "-q"], check=True)  # one pack per push
    packs = lambda: sorted((src / "objects" / "pack").glob("*.pack"))
    assert len(packs()) == 5
    r = Repo(src, "https://example.invalid/x/y")
    assert r.compact(max_packs=10) is False
    assert r.compact(max_packs=2) is True and len(packs()) <= 2  # the largest pack is kept as is
    assert subprocess.run(["git", "--git-dir", str(src), "rev-list", "--count", "main"], capture_output=True, text=True).stdout.strip() == "5"


def test_compact_keeps_partial_clone_packs_promised(tmp_path):
    import subprocess
    from osvtool.repositories.gitrepo import Repo
    src = tmp_path / "src"
    subprocess.run(["git", "init", "-q", "--bare", str(src)], check=True)
    work = tmp_path / "w"
    subprocess.run(["git", "init", "-q", str(work)], check=True)
    for i in range(4):
        (work / f"f{i}").write_text(str(i) * (i + 1) * 1000)
        subprocess.run(["git", "-C", str(work), "add", "."], check=True)
        subprocess.run(["git", "-C", str(work), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", str(i)], check=True)
        subprocess.run(["git", "-C", str(work), "push", "-q", str(src), "HEAD:refs/heads/main"], check=True)
        subprocess.run(["git", "--git-dir", str(src), "repack", "-q"], check=True)
    pack_dir = src / "objects" / "pack"
    for f in pack_dir.glob("*.pack"):
        f.with_suffix(".promisor").touch()
    r = Repo(src, "https://example.invalid/x/y")
    assert r.compact(max_packs=2) is True
    packs = list(pack_dir.glob("*.pack"))
    assert len(packs) <= 2 and all(f.with_suffix(".promisor").exists() for f in packs)
    assert subprocess.run(["git", "--git-dir", str(src), "rev-list", "--count", "main"], capture_output=True, text=True).stdout.strip() == "4"


def test_write_commit_graph(tmp_path):
    import subprocess
    from osvtool.repositories.gitrepo import Repo
    src = tmp_path / "src"
    subprocess.run(["git", "init", "-q", "--bare", str(src)], check=True)
    work = tmp_path / "w"
    subprocess.run(["git", "init", "-q", str(work)], check=True)
    for i in range(3):
        (work / f"f{i}").write_text(str(i))
        subprocess.run(["git", "-C", str(work), "add", "."], check=True)
        subprocess.run(["git", "-C", str(work), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", str(i)], check=True)
    subprocess.run(["git", "-C", str(work), "push", "-q", str(src), "HEAD:refs/heads/main"], check=True)
    r = Repo(src, "https://example.invalid/x/y")
    assert r.write_commit_graph() is True
    info = src / "objects" / "info"
    assert (info / "commit-graph").exists() or (info / "commit-graphs").is_dir()
    assert r.write_commit_graph() is True  # incremental rewrite is fine


def test_compact_repairs_unmarked_promisor_pack(tmp_path):
    import subprocess
    from osvtool.repositories.gitrepo import Repo
    src = tmp_path / "src"
    subprocess.run(["git", "init", "-q", "--bare", str(src)], check=True)
    work = tmp_path / "w"
    subprocess.run(["git", "init", "-q", str(work)], check=True)
    for i in range(2):
        (work / f"f{i}").write_text(str(i))
        subprocess.run(["git", "-C", str(work), "add", "."], check=True)
        subprocess.run(["git", "-C", str(work), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", str(i)], check=True)
        subprocess.run(["git", "-C", str(work), "push", "-q", str(src), "HEAD:refs/heads/main"], check=True)
        subprocess.run(["git", "--git-dir", str(src), "repack", "-q"], check=True)
    packs = sorted((src / "objects" / "pack").glob("*.pack"))
    packs[0].with_suffix(".promisor").touch()  # the other one lost its marker (killed run)
    assert Repo(src, "https://example.invalid/x/y").compact(max_packs=10) is False
    assert all(p.with_suffix(".promisor").exists() for p in packs)


def test_compact_marks_merged_pack_before_expiry_in_partial_clone(tmp_path):
    import subprocess
    from osvtool.repositories.gitrepo import Repo
    src = tmp_path / "src"
    subprocess.run(["git", "init", "-q", "--bare", str(src)], check=True)
    subprocess.run(["git", "--git-dir", str(src), "config", "remote.origin.promisor", "true"], check=True)
    work = tmp_path / "w"
    subprocess.run(["git", "init", "-q", str(work)], check=True)
    for i in range(4):
        (work / f"f{i}").write_text(str(i) * (i + 1) * 500)
        subprocess.run(["git", "-C", str(work), "add", "."], check=True)
        subprocess.run(["git", "-C", str(work), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", str(i)], check=True)
        subprocess.run(["git", "-C", str(work), "push", "-q", str(src), "HEAD:refs/heads/main"], check=True)
        subprocess.run(["git", "--git-dir", str(src), "repack", "-q"], check=True)
    # no .promisor files at all (a run killed after expire): config still marks it partial
    r = Repo(src, "https://example.invalid/x/y")
    assert r.compact(max_packs=2) is True
    packs = list((src / "objects" / "pack").glob("*.pack"))
    assert packs and all(f.with_suffix(".promisor").exists() for f in packs)
