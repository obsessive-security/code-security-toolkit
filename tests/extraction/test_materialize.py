import json

import jsonschema
import pytest

from osvtool import cli
from osvtool.repositories.gitrepo import RepoCache
from osvtool.extraction.materialize import MANIFEST_SCHEMA_PATH, materialize, safe_out, write_status_manifest
from osvtool.resolution.resolve import resolve

URL = "https://github.com/o/r"
RUN = {"judge": "claude", "judge_model": "m", "judge_attempts": [{"judge": "claude", "outcome": "ok"}],
       "judge_cost_usd": 0.1, "prompt_hash": "abc"}

JAVA = """package org.x;

public class A {
    public void f(String s) {
        System.out.println(s);
    }
{filler}
    public void g(int n) {
        int y = n;
    }
}
"""
FILLER = "".join(f"    // filler {i}\n" for i in range(20))
A0 = JAVA.replace("{filler}", FILLER)
A1 = A0.replace("System.out.println(s);", "System.out.println(escape(s));").replace(
    "int y = n;", "int y = Math.max(0, n);")
A2 = A1.replace("public class A {", "public final class A {")

K0 = "package a.b\n\nclass Foo {\n    fun bar(x: Int): Int {\n        return x\n    }\n}\n"
K1 = K0.replace("return x", "return x + 1")
UNI = "dir with space/Ünï.java"
OSV = {"id": "GHSA-xxxx-yyyy-zzzz", "modified": "2024-05-01T00:00:00Z", "aliases": ["CVE-2023-1234"],
       "summary": "XSS", "details": "Details. ### Patches\nupgrade",
       "affected": [{"package": {"ecosystem": "Maven", "name": "org.jenkins-ci.plugins:foo"},
                     "database_specific": {"cwes": [{"cwe_id": "CWE-79"}]}}],
       "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N"}],
       "database_specific": {"severity": "HIGH"}}


@pytest.fixture
def world(tmp_path, make_repo, github_alias, git):
    src, shas = make_repo([
        {"files": {"src/A.java": A0, "src/K.kt": K0, "img.bin": b"\x00\x01\x02", UNI: "class U {}\n"}},
        {"files": {"src/A.java": A1, "src/K.kt": K1, "img.bin": b"\x00\x09\x02", "src/New.java": "class New {\n  void n() {}\n}\n",
                   UNI: "class U { int z; }\n"}, "message": "fix xss"},
        {"files": {"src/A.java": A2}, "message": "follow-up"},
    ])
    (src / "esc").symlink_to("../../../../../../tmp")
    git(src, "-c", "core.symlinks=true", "add", "esc")
    git(src, "commit", "-qm", "symlink")
    shas.append(git(src, "rev-parse", "HEAD"))
    github_alias(URL, src)
    d = tmp_path / "ds" / OSV["id"]
    d.mkdir(parents=True)
    osv = dict(OSV, references=[{"type": "WEB", "url": f"{URL}/commit/{s}"} for s in shas[1:]])
    (d / "osv.json").write_text(json.dumps(osv))
    cache = RepoCache(tmp_path / "repos")
    resolve(d, cache, {})
    return d, shas, cache


def decide(d, selected, ids=("c1",), status="fixed"):
    dec = {"status": status,
           "fixes": [{"candidate_ids": list(ids), "fix_source": "commit_ref", "commit": None, "confidence": "high",
                      "selected": selected, "dropped": [{"path": "x", "reason": "test"}],
                      "selection_reason": "r"}] if status == "fixed" else [],
           "labels": {"vuln_class": "xss", "cwe_primary": "CWE-79", "detectability": "diff_local",
                      "problem_text": "XSS in A.", "code_hints": [], "incomplete_fix_of": None},
           "evidence": [], "needs_commits": [], "notes": ""}
    (d / "decision.json").write_text(json.dumps(dec))


def schema_ok(m):
    jsonschema.validate(m, json.loads(MANIFEST_SCHEMA_PATH.read_text()))


def tree(root):
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


def test_single_commit_all_hunks(world):
    d, shas, cache = world
    decide(d, [{"path": "src/A.java", "hunks": "all"}])
    m = materialize(d, cache, RUN)
    schema_ok(m)
    c = shas[1][:12]
    code = d / "code"
    assert (code / f"sources/vulnerable/{c}/src/A.java").read_text() == A0
    assert (code / f"sources/fixed/{c}/src/A.java").read_text() == A1
    assert not (code / "sources/fixed_upstream").exists()
    assert (code / f"diffs/{c}.diff").exists()
    assert (code / f"diffs/{c}/src/A.java.hunk-01.diff").exists()
    assert (code / f"diffs/{c}/src/A.java.hunk-02.diff").exists()
    assert (code / f"methods/vulnerable/{c}/org.x.A#f(String).java").exists()
    assert (code / f"methods/fixed/{c}/org.x.A#g(int).java").read_text().strip().startswith("public void g")
    assert m["status"] == "fixed" and m["cwe_ids"] == ["CWE-79"] and m["cve_year"] == 2023
    assert m["project_family"] == "jenkins" and m["severity"] == "HIGH"
    assert m["cvss_vectors"] == ["CVSS:3.1/AV:N"] and m["has_java"] and not m["has_kotlin"]
    fx = m["fixes"][0]
    assert fx["commit"] == shas[1] and fx["parent"] == shas[0] and fx["dir"] == c
    assert fx["message"].startswith("fix xss") and fx["patch_id"]
    f = fx["files"][0]
    assert f["rebuilt"] is True and f["dropped_hunks"] == [] and f["change"] == "modified"
    assert {mm["signature"]: mm["side_status"] for mm in fx["methods"]} == {
        "org.x.A#f(String)": "modified", "org.x.A#g(int)": "modified"}
    assert m["judge"] == "claude" and m["prompt_hash"] == "abc" and m["pipeline_version"]


def test_partial_selection(world):
    d, shas, cache = world
    decide(d, [{"path": "src/A.java", "hunks": [2]}])
    m = materialize(d, cache, RUN)
    schema_ok(m)
    c = shas[1][:12]
    code = d / "code"
    fixed = (code / f"sources/fixed/{c}/src/A.java").read_text()
    assert "Math.max" in fixed and "escape(s)" not in fixed
    assert (code / f"sources/fixed_upstream/{c}/src/A.java").read_text() == A1
    f = m["fixes"][0]["files"][0]
    assert f["rebuilt"] is True and f["dropped_hunks"] == [1] and not f["contains_unselected_changes"]
    diff = (code / f"diffs/{c}.diff").read_text()
    assert "Math.max" in diff and "escape" not in diff
    assert [mm["signature"] for mm in m["fixes"][0]["methods"]] == ["org.x.A#g(int)"]
    assert not (code / f"methods/vulnerable/{c}/org.x.A#f(String).java").exists()


def test_group(world):
    d, shas, cache = world
    decide(d, [{"path": "src/A.java", "hunks": "all"}], ids=("c1", "c2"))
    m = materialize(d, cache, RUN)
    c = f"{shas[0][:12]}_{shas[2][:12]}"
    assert m["fixes"][0]["dir"] == c
    assert (d / f"code/sources/vulnerable/{c}/src/A.java").read_text() == A0
    assert (d / f"code/sources/fixed/{c}/src/A.java").read_text() == A2
    assert m["fixes"][0]["commit"] == shas[2] and m["fixes"][0]["parent"] == shas[0]


def test_added_binary_kotlin_unicode(world):
    d, shas, cache = world
    decide(d, [{"path": "src/New.java", "hunks": "all"}, {"path": "img.bin", "hunks": "all"},
               {"path": "src/K.kt", "hunks": "all"}, {"path": UNI, "hunks": "all"}])
    m = materialize(d, cache, RUN)
    schema_ok(m)
    c = shas[1][:12]
    code = d / "code"
    files = {f["path"]: f for f in m["fixes"][0]["files"]}
    assert files["src/New.java"]["change"] == "added"
    assert files["src/New.java"]["sources"]["vulnerable"] is None
    assert not (code / f"sources/vulnerable/{c}/src/New.java").exists()
    assert (code / f"sources/fixed/{c}/src/New.java").exists()
    assert files["img.bin"]["binary"] is True
    assert (code / f"sources/fixed/{c}/img.bin").read_bytes() == b"\x00\x09\x02"
    assert not any("img.bin" in mm["file"] for mm in m["fixes"][0]["methods"])
    assert (code / f"methods/fixed/{c}/a.b.Foo#bar(Int).kt").exists()
    assert (code / f"sources/fixed/{c}/{UNI}").read_text() == "class U { int z; }\n"
    assert m["has_kotlin"] and set(m["languages"]) >= {"java", "kotlin", "other"}


def test_symlink_is_not_followed(world, tmp_path):
    d, shas, cache = world
    decide(d, [{"path": "esc", "hunks": "all"}], ids=("c3",))
    m = materialize(d, cache, RUN)
    c = shas[3][:12]
    out = d / f"code/sources/fixed/{c}/esc"
    assert out.exists() and not out.is_symlink()
    assert m["fixes"][0]["files"][0]["symlink"] is True


def test_safe_out_rejects_escape(tmp_path):
    root = tmp_path / "code"
    root.mkdir()
    assert safe_out(root, "sources", "../../etc/x") is None
    assert safe_out(root, "sources", "/abs") is None
    (root / "link").symlink_to(tmp_path)
    assert safe_out(root, "link", "x") is None
    assert safe_out(root, "sources", "ok/y.java") == root / "sources/ok/y.java"


def test_status_manifest(world):
    d, _, _ = world
    (d / "code").mkdir()
    m = write_status_manifest(d, "skipped_withdrawn", {}, "withdrawn")
    schema_ok(m)
    assert m["status"] == "skipped_withdrawn" and m["fixes"] == [] and not (d / "code").exists()
    assert json.loads((d / "manifest.json").read_text())["status"] == "skipped_withdrawn"


def test_non_fixed_status(world):
    d, _, cache = world
    decide(d, [], status="no_fix_found")
    m = materialize(d, cache, RUN)
    schema_ok(m)
    assert m["status"] == "no_fix_found" and m["problem_text"] == "XSS in A."


def test_rerun_identical(world):
    d, _, cache = world
    decide(d, [{"path": "src/A.java", "hunks": [2]}, {"path": "src/K.kt", "hunks": "all"}])
    materialize(d, cache, RUN)
    t1 = tree(d / "code")
    m1 = json.loads((d / "manifest.json").read_text())
    materialize(d, RepoCache(cache.root), RUN)
    m2 = json.loads((d / "manifest.json").read_text())
    assert tree(d / "code") == t1
    m1.pop("created_at"), m2.pop("created_at")
    assert m1 == m2


def test_cli(world, monkeypatch):
    d, _, cache = world
    decide(d, [{"path": "src/A.java", "hunks": "all"}])
    assert cli.main(["materialize", str(d), "--repos-dir", str(cache.root)]) == 0
    assert (d / "manifest.json").exists()


def test_git_timeout_is_gitError_not_crash(tmp_path, monkeypatch):
    from osvtool.repositories import gitrepo
    from osvtool.extraction.materialize import _apply, _no_index_diff
    monkeypatch.setattr(gitrepo, "run_killable", lambda *a, **k: (None, b"", b""))
    assert "timed out" in _apply(tmp_path, "patch")
    with pytest.raises(gitrepo.GitError, match="timed out"):
        _no_index_diff(tmp_path, "a", "b")


def _method_sigs(tmp_path, old: str, new: str) -> dict[str, str]:
    """{signature: side_status} that _methods reports for the whole old -> new change."""
    from osvtool.extraction import diffs
    from osvtool.extraction.materialize import _methods, _no_index_diff
    for side, text in (("old", old), ("new", new)):  # git's own diff, as the pipeline uses
        (tmp_path / side).mkdir()
        (tmp_path / side / "A.java").write_text(text)
    fd = diffs.parse(_no_index_diff(tmp_path, "old/A.java", "new/A.java"))[0]
    entry = {"path": "A.java", "hunks": [{"index": h.index} for h in fd.hunks]}
    recs = _methods(entry, fd.hunks, old.encode(), new.encode(), fd, "java", "c0", tmp_path / "out", [])
    return {r["signature"].split("#")[-1].split("(")[0]: r["side_status"] for r in recs}


_TWO = "class A {\n  void a() {\n    x();\n  }\n\n  void b() {\n    y();\n  }\n}\n"


def test_inserted_method_does_not_tag_its_neighbour(tmp_path):
    new = _TWO.replace("  void b() {", "  void c() {\n    z();\n  }\n\n  void b() {")
    assert _method_sigs(tmp_path, _TWO, new) == {"c": "added"}


def test_deleted_method_does_not_tag_its_neighbour(tmp_path):
    new = _TWO.replace("\n  void b() {\n    y();\n  }\n", "")
    assert _method_sigs(tmp_path, _TWO, new) == {"b": "removed"}


def test_inserted_guard_tags_enclosing_method(tmp_path):
    new = _TWO.replace("    y();", "    if (bad) return;\n    y();")
    assert _method_sigs(tmp_path, _TWO, new) == {"b": "modified"}


def test_unresolved_symbols_flag_dangling_selection():
    from osvtool.extraction.diffs import parse as parse_diff
    from osvtool.extraction.materialize import _unresolved
    diff = (b"diff --git a/A.java b/A.java\n--- a/A.java\n+++ b/A.java\n"
            b"@@ -1,3 +1,4 @@\n class A {\n+  private static final String PARTS = \"x\";\n   int a;\n   int b;\n"
            b"@@ -10,3 +11,3 @@\n   void f() {\n-    g();\n+    if (s.matches(PARTS)) g();\n   }\n")
    fd = parse_diff(diff)[0]
    vuln = b"class A {\n  int a;\n  int b;\n" + b"\n" * 6 + b"  void f() {\n    g();\n  }\n"
    kept_use = b"class A {\n  int a;\n  int b;\n" + b"\n" * 6 + b"  void f() {\n    if (s.matches(PARTS)) g();\n  }\n"
    assert _unresolved(fd, [2], vuln, kept_use) == ["PARTS"]          # declaration hunk dropped
    both = b"class A {\n  private static final String PARTS = \"x\";\n" + kept_use[10:]
    assert _unresolved(fd, [1, 2], vuln, both) == []


def test_i2_fix_in_second_repo_validates_and_materializes(tmp_path, make_advisory, make_repo, github_alias):
    from osvtool.review.decision import validate
    x, xs = make_repo([{"files": {"X.java": "x\n"}}, {"files": {"X.java": "xx\n"}}], name="x")
    y, ys = make_repo([{"files": {"Y.java": "y\n"}}, {"files": {"Y.java": "yy\n"}}], name="y")
    github_alias("https://github.com/o/x", x)
    github_alias("https://github.com/o/y", y)
    d = make_advisory([{"type": "WEB", "url": f"https://github.com/o/x/commit/{xs[1]}"},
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
