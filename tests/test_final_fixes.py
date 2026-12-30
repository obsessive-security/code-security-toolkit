"""Regression tests for the final whole-branch review findings (I1-I6)."""
import threading

from osvtool import diffs
from osvtool.materialize import _changed_lines
from osvtool.methods import extract


def test_i1_extract_is_thread_safe():
    src = b"package p;\nclass A {\n" + b"".join(b"  void m%d() { int x = %d; }\n" % (i, i) for i in range(3000)) + b"}\n"
    errors = []

    def work():
        try:
            for _ in range(5):
                assert len(extract(src, "java")) == 3000
        except Exception as e:  # noqa: BLE001
            errors.append(repr(e))

    ts = [threading.Thread(target=work) for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert errors == []


DIFF_FF = (b"diff --git a/A.java b/A.java\n--- a/A.java\n+++ b/A.java\n"
           b"@@ -1,3 +1,3 @@\n ctx\x0c@@ -50,1 +50,1 @@\n-old\n+new\n")


def test_i3_formfeed_does_not_split_hunks():
    f = diffs.parse(DIFF_FF)[0]
    assert len(f.hunks) == 1
    assert diffs.render([f], {"A.java": "all"}).encode("utf-8", "surrogateescape") == DIFF_FF


def test_i3_lone_cr_does_not_shift_lines():
    d = (b"diff --git a/A.java b/A.java\n--- a/A.java\n+++ b/A.java\n"
         b"@@ -1,3 +1,3 @@\n a\rb\n-old\n+new\n c\n")
    h = diffs.parse(d)[0].hunks[0]
    assert _changed_lines(h) == ([2], [2])


import json  # noqa: E402
import re  # noqa: E402

from osvtool import cli  # noqa: E402
from osvtool.gitrepo import RepoCache  # noqa: E402
from osvtool.resolve import resolve  # noqa: E402

URL = "https://github.com/o/r"
BIG = "".join(f"line {i}\n" for i in range(1, 61))


def _adv(tmp_path, refs, id_="GHSA-1"):
    d = tmp_path / "ds" / id_
    d.mkdir(parents=True)
    (d / "osv.json").write_text(json.dumps({"id": id_, "modified": "m", "references": refs}))
    return d


def test_i4_inspect_file_filter_keeps_rename_hunks(tmp_path, make_repo, github_alias, monkeypatch, capsys):
    changed = BIG.replace("line 3\n", "LINE 3\n").replace("line 50\n", "LINE 50\n")
    src, shas = make_repo([{"files": {"old/A.java": BIG}},
                           {"files": {"old/A.java": None, "new/A.java": changed}}])
    github_alias(URL, src)
    d = _adv(tmp_path, [{"type": "WEB", "url": f"{URL}/commit/{shas[1]}"}])
    resolve(d, RepoCache(tmp_path / "repos"), {})
    monkeypatch.setenv("OSVTOOL_REPOS_DIR", str(tmp_path / "repos"))
    cli.main(["inspect", "diff", str(d), "--group", "c1"])
    full = capsys.readouterr().out
    cli.main(["inspect", "diff", str(d), "--group", "c1", "--file", "new/A.java"])
    one = capsys.readouterr().out
    hunks = lambda s: re.findall(r"^--- hunk (\d+) ---$", s, re.M)  # noqa: E731
    assert hunks(full) == hunks(one) == ["1", "2"]
    assert "renamed" in one


def test_i5_dead_repo_with_commit_link_is_resolve_error(tmp_path, github_alias):
    github_alias(URL, tmp_path / "nope")
    d = _adv(tmp_path, [{"type": "WEB", "url": f"{URL}/commit/{'a' * 40}"}])
    out = resolve(d, RepoCache(tmp_path / "repos"), {})
    assert out["status_hint"] == "resolve_error"


def test_i2_fix_in_second_repo_validates_and_materializes(tmp_path, make_repo, github_alias):
    from osvtool.decision import validate
    from osvtool.materialize import materialize
    x, xs = make_repo([{"files": {"X.java": "x\n"}}, {"files": {"X.java": "xx\n"}}], name="x")
    y, ys = make_repo([{"files": {"Y.java": "y\n"}}, {"files": {"Y.java": "yy\n"}}], name="y")
    github_alias("https://github.com/o/x", x)
    github_alias("https://github.com/o/y", y)
    d = _adv(tmp_path, [{"type": "WEB", "url": f"https://github.com/o/x/commit/{xs[1]}"},
                        {"type": "WEB", "url": f"https://github.com/o/y/commit/{ys[1]}"}])
    cache = RepoCache(tmp_path / "repos")
    cands = resolve(d, cache, {})
    dec = {"status": "fixed", "fixes": [{"candidate_ids": ["c2"], "fix_source": "commit_ref", "commit": None,
           "confidence": "high", "selected": [{"path": "Y.java", "hunks": "all"}], "dropped": [],
           "selection_reason": "r"}],
           "labels": {"vuln_class": None, "cwe_primary": None, "detectability": None, "problem_text": "p",
                      "code_hints": [], "incomplete_fix_of": None}, "evidence": [], "needs_commits": [], "notes": ""}
    assert validate(dec, cands, cache.ensure) == []
    (d / "decision.json").write_text(json.dumps(dec))
    m = materialize(d, cache, {})
    assert m["repo"] == "https://github.com/o/y" and m["fixes"][0]["files"][0]["path"] == "Y.java"


def test_i6_claude_read_is_scoped_to_advisory_dir(tmp_path):
    from osvtool.judges import BACKENDS
    cmd = BACKENDS["claude"].command("P", tmp_path, tmp_path / "s.json", None, None, tmp_path / "o")
    allowed = cmd[cmd.index("--allowedTools") + 1: cmd.index("--disallowedTools")]
    assert "Read" not in allowed
    assert f"Read(/{tmp_path.resolve()}/**)" in allowed
