import json
import re

import pytest

from osvtool import cli
from osvtool.extraction import diffs
from osvtool.repositories.gitrepo import RepoCache
from osvtool.resolution.candidates import group_endpoints
from osvtool.resolution.resolve import resolve

URL = "https://github.com/o/r"
LINES = "".join(f"l{i}\n" for i in range(1, 41))


def two_hunks():
    ls = LINES.splitlines(keepends=True)
    ls[2], ls[30] = "X3\n", "X31\n"
    return "".join(ls)


@pytest.fixture
def adv(tmp_path, make_repo, github_alias, monkeypatch):
    src, shas = make_repo([
        {"files": {"A.java": LINES, "Other.java": "untouched\n"}},
        {"files": {"A.java": two_hunks()}, "message": "first part"},
        {"files": {"B.java": "new\n"}, "message": "follow-up"},
    ])
    github_alias(URL, src)
    d = tmp_path / "ds" / "GHSA-1"
    d.mkdir(parents=True)
    refs = [{"type": "WEB", "url": f"{URL}/commit/{s}"} for s in shas[1:]]
    (d / "osv.json").write_text(json.dumps({"id": "GHSA-1", "modified": "m", "references": refs}))
    repos = tmp_path / "repos"
    resolve(d, RepoCache(repos), {})
    monkeypatch.setenv("OSVTOOL_REPOS_DIR", str(repos))
    return d, shas, repos


def run(capsys, *argv):
    code = cli.main(["inspect", *argv])
    return code, capsys.readouterr().out


def test_diff_hunk_numbers_match_parse(adv, capsys):
    d, shas, repos = adv
    code, out = run(capsys, "diff", str(d), "--group", "c1")
    assert code == 0
    assert "=== FILE A.java (java, modified) ===" in out
    printed = [int(n) for n in re.findall(r"^--- hunk (\d+) ---$", out, re.M)]
    repo = RepoCache(repos).ensure(URL)
    parsed = diffs.parse(repo.diff(shas[0], shas[1]))[0]
    assert printed == [h.index for h in parsed.hunks] == [1, 2]
    assert out.rstrip().endswith("[page 1/1]")


def test_group_combined_diff(adv, capsys):
    d, shas, _ = adv
    with open(d / "candidates.json") as f:
        cands = json.load(f)
    repo = RepoCache(adv[2]).ensure(URL)
    assert group_endpoints(cands, ["c1", "c2"], repo) == (shas[0], shas[2])
    code, out = run(capsys, "diff", str(d), "--group", "c1,c2")
    assert code == 0 and "A.java" in out and "B.java" in out
    code, out = run(capsys, "diff", str(d), "--group", "c1,c2", "--file", "B.java")
    assert "A.java" not in out and "+new" in out


def test_paging(tmp_path, make_repo, github_alias, monkeypatch, capsys):
    big = "".join(f"row {i}\n" for i in range(1000))
    src, shas = make_repo([{"files": {"x.txt": "a\n"}}, {"files": {"Big.java": big}}])
    github_alias(URL, src)
    d = tmp_path / "ds" / "G"
    d.mkdir(parents=True)
    (d / "osv.json").write_text(json.dumps({"id": "G", "modified": "m", "references": [
        {"type": "WEB", "url": f"{URL}/commit/{shas[1]}"}]}))
    resolve(d, RepoCache(tmp_path / "repos"), {})
    monkeypatch.setenv("OSVTOOL_REPOS_DIR", str(tmp_path / "repos"))
    code, out = run(capsys, "diff", str(d), "--group", "c1")
    assert out.rstrip().endswith("[page 1/3]") and len(out.splitlines()) <= 401
    code, out = run(capsys, "diff", str(d), "--group", "c1", "--page", "3")
    assert code == 0 and out.rstrip().endswith("[page 3/3]")


def test_file_view_and_not_hydrated(adv, capsys):
    d, shas, _ = adv
    code, out = run(capsys, "file", str(d), "--group", "c1", "A.java", "--side", "after", "--lines", "2:4")
    assert code == 0
    assert out.splitlines()[:3] == ["     2 | l2", "     3 | X3", "     4 | l4"]
    code, out = run(capsys, "file", str(d), "--group", "c1", "A.java", "--side", "before", "--lines", "3:3")
    assert out.splitlines()[0] == "     3 | l3"
    # Other.java was never part of any diff, so its blob was never fetched: no lazy fetch allowed
    code, out = run(capsys, "file", str(d), "--group", "c1", "Other.java", "--side", "after")
    assert code == 1 and "not available locally" in out


def test_log_and_grep(adv, capsys):
    d, shas, _ = adv
    code, out = run(capsys, "log", str(d), "--group", "c1,c2")
    assert code == 0
    assert re.search(rf"{shas[2][:12]} \S+ follow-up", out) and re.search(rf"{shas[1][:12]} \S+ first part", out)
    code, out = run(capsys, "grep", str(d), "--group", "c1", "X31")
    assert code == 0 and "A.java:31:X31" in out
    code, out = run(capsys, "grep", str(d), "--group", "c1", "nothing-here")
    assert code == 0 and "(no matches)" in out


def test_bad_ids_exit_2(adv, capsys):
    d, _, _ = adv
    assert cli.main(["inspect", "diff", str(d), "--group", "c9"]) == 2
    assert cli.main(["inspect", "diff", str(d), "--group", ""]) == 2


def test_inspect_writes_nothing(adv, capsys):
    d, _, repos = adv
    before = sorted(p.stat().st_mtime_ns for p in repos.rglob("*") if p.is_file())
    files_before = sorted(str(p) for p in d.rglob("*"))
    run(capsys, "diff", str(d), "--group", "c1,c2")
    run(capsys, "file", str(d), "--group", "c1", "Other.java", "--side", "after")
    assert sorted(str(p) for p in d.rglob("*")) == files_before
    assert sorted(p.stat().st_mtime_ns for p in repos.rglob("*") if p.is_file()) == before


def test_candidates_compact_list(adv, capsys):
    d, shas, repos = adv
    code, out = run(capsys, "candidates", str(d))
    assert code == 0
    assert "c1  commit_ref  github.com/o/r  " + shas[1][:12] in out
    assert "first part" in out and "follow-up" in out
    assert "      A.java" in out and "      B.java" in out
    assert out.rstrip().endswith("[page 1/1]")


@pytest.fixture
def ranged(tmp_path, make_repo, github_alias, monkeypatch):
    """GHSA-R with one range candidate c1 = base..last holding three commits."""
    src, shas = make_repo([
        {"files": {"A.java": LINES, "web/view.jsp": "v\n"}},
        {"files": {"A.java": two_hunks()}, "message": "LPS-42 escape title"},
        {"files": {"web/view.jsp": "w\n"}, "message": "tweak view"},
        {"files": {"B.java": "b\n"}, "message": "unrelated"},
    ])
    github_alias(URL, src)
    repos = tmp_path / "repos"
    RepoCache(repos).ensure(URL)
    d = tmp_path / "ds" / "GHSA-R"
    d.mkdir(parents=True)
    (d / "osv.json").write_text(json.dumps({"id": "GHSA-R", "modified": "m", "summary": "XSS in title"}))
    (d / "candidates.json").write_text(json.dumps({"osv_modified": "m", "status_hint": "ok", "repos": [],
        "candidates": [{"id": "c1", "source": "tag_diff", "repo": URL,
                        "range": {"from": shas[0], "to": shas[3]}, "files": []},
                       {"id": "c2", "source": "commit_ref", "repo": URL, "commit": shas[3],
                        "parent": shas[2], "files": []}]}))
    monkeypatch.setenv("OSVTOOL_REPOS_DIR", str(repos))
    return d, shas


def test_log_filters_and_paging(ranged, capsys):
    d, shas = ranged
    code, out = run(capsys, "log", str(d), "--group", "c1")
    assert code == 0 and out.splitlines()[0] == "3 commits"
    code, out = run(capsys, "log", str(d), "--group", "c1", "--grep", "lps-42")
    assert code == 0 and shas[1][:12] in out and shas[2][:12] not in out
    code, out = run(capsys, "log", str(d), "--group", "c1", "--path", "VIEW.JSP")
    assert code == 0 and shas[2][:12] in out and shas[1][:12] not in out
    assert run(capsys, "log", str(d), "--group", "c1", "--path", "*.jsp")[0] == 2
    assert run(capsys, "log", str(d), "--group", "c1", "--grep", "nothing")[1] == "(no commits)\n"


def test_commit_inside_range(ranged, capsys):
    d, shas = ranged
    code, out = run(capsys, "diff", str(d), "--group", "c1", "--commit", shas[1][:10])
    assert code == 0 and "not downloaded yet" in out and "M\tA.java" in out and "view.jsp" not in out
    assert f'"commit": "{shas[1]}"' in out and "needs_commits" in out
    repo = RepoCache(d.parent.parent / "repos").ensure(URL)
    assert repo.hydrate(shas[0], shas[1]) > 0
    code, out = run(capsys, "diff", str(d), "--group", "c1", "--commit", shas[1][:10])
    assert code == 0 and "A.java" in out and "view.jsp" not in out and "B.java" not in out
    assert [int(n) for n in re.findall(r"^--- hunk (\d+) ---$", out, re.M)] == [1, 2]
    code, out = run(capsys, "file", str(d), "--group", "c1", "A.java", "--side", "before",
                    "--commit", shas[1], "--lines", "3:3")
    assert code == 0 and out.splitlines()[0] == "     3 | l3"
    assert run(capsys, "diff", str(d), "--group", "c1", "--commit", shas[0])[0] == 2  # the range's from
    assert run(capsys, "diff", str(d), "--group", "c2", "--commit", shas[3])[0] == 2  # not a range
    assert run(capsys, "diff", str(d), "--group", "c1", "--commit", "deadbeef")[0] == 2


def test_osv_view_and_grep_guard(ranged, capsys, monkeypatch):
    d, _ = ranged
    code, out = run(capsys, "osv", str(d))
    assert code == 0 and '"summary": "XSS in title"' in out
    from osvtool.review import inspect_cmd
    monkeypatch.setattr(inspect_cmd, "GREP_MAX_FILES", 1)
    code, out = run(capsys, "grep", str(d), "--group", "c1", "X3")
    assert code == 2 and "inspect log --grep" in out


def test_inspect_locked_to_adv_dir_and_env_repos(adv, capsys, monkeypatch, tmp_path):
    d, _, repos = adv
    other = tmp_path / "ds" / "GHSA-other"
    other.mkdir(parents=True)
    (other / "osv.json").write_text('{"id": "GHSA-other"}')
    monkeypatch.setenv("OSVTOOL_INSPECT_ADV_DIR", str(d))
    monkeypatch.chdir(d)
    assert run(capsys, "osv", ".")[0] == 0
    assert run(capsys, "diff", ".", "--group", "c1")[0] == 0
    code, out = run(capsys, "osv", str(other))
    assert code == 2 and "locked advisory directory" in out
    code, out = run(capsys, "diff", ".", "--group", "c1", "--repos-dir", str(repos))
    assert code == 2 and "--repos-dir is not allowed" in out
    # Symlinked osv.json inside adv_dir must be rejected (O_NOFOLLOW)
    (d / "osv.json").unlink()
    (d / "osv.json").symlink_to(other / "osv.json")
    code, out = run(capsys, "osv", ".")
    assert code == 2 and "cannot be opened safely" in out
    # Symlink at the locked advisory root itself must be rejected (O_NOFOLLOW on locked root)
    import shutil
    monkeypatch.chdir(tmp_path)
    shutil.rmtree(d)
    d.symlink_to(other)
    code, out = run(capsys, "osv", str(d))
    assert code == 2 and "locked advisory directory unreadable" in out


def test_diff_stat_lists_files_without_bodies(adv, capsys):
    d, _, repos = adv
    code, out = run(capsys, "diff", str(d), "--group", "c1", "--stat", "--repos-dir", str(repos))
    assert code == 0
    assert "files" in out.splitlines()[0]
    assert "(java, modified)" in out
    assert "--- hunk" not in out
    assert "[page 1/1]" in out


def test_i4_inspect_file_filter_keeps_rename_hunks(tmp_path, make_advisory, make_repo, github_alias, monkeypatch, capsys):
    big = "".join(f"line {i}\n" for i in range(1, 61))
    changed = big.replace("line 3\n", "LINE 3\n").replace("line 50\n", "LINE 50\n")
    src, shas = make_repo([{"files": {"old/A.java": big}},
                           {"files": {"old/A.java": None, "new/A.java": changed}}])
    github_alias(URL, src)
    d = make_advisory([{"type": "WEB", "url": f"{URL}/commit/{shas[1]}"}])
    resolve(d, RepoCache(tmp_path / "repos"), {})
    monkeypatch.setenv("OSVTOOL_REPOS_DIR", str(tmp_path / "repos"))
    cli.main(["inspect", "diff", str(d), "--group", "c1"])
    full = capsys.readouterr().out
    cli.main(["inspect", "diff", str(d), "--group", "c1", "--file", "new/A.java"])
    one = capsys.readouterr().out
    hunks = lambda s: re.findall(r"^--- hunk (\d+) ---$", s, re.M)  # noqa: E731
    assert hunks(full) == hunks(one) == ["1", "2"]
    assert "renamed" in one
