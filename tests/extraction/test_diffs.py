import subprocess

from osvtool.extraction import diffs

GIT = ["git", "-c", "core.quotePath=false"]
DIFF = ["diff", "-U3", "-M", "--no-color", "--no-ext-diff"]

BASE_LINES = [f"line {i}\n" for i in range(1, 41)]


def _text(lines):
    return "".join(lines)


def git_diff(repo, a, b) -> bytes:
    return subprocess.run([*GIT, *DIFF, a, b], cwd=repo, check=True, capture_output=True).stdout


def by_path(files):
    return {(f.new_path or f.old_path): f for f in files}


def two_hunk_change():
    new = list(BASE_LINES)
    new[2] = "line 3 changed\n"
    new[30] = "line 31 changed\n"
    return _text(new)


def test_hunk_numbering_and_stable(make_repo):
    repo, shas = make_repo([
        {"files": {"a/Foo.java": _text(BASE_LINES)}},
        {"files": {"a/Foo.java": two_hunk_change()}},
    ])
    raw = git_diff(repo, shas[0], shas[1])
    f1, f2 = diffs.parse(raw), diffs.parse(raw)
    foo = by_path(f1)["a/Foo.java"]
    assert foo.change == "modified" and not foo.binary
    assert [h.index for h in foo.hunks] == [1, 2]
    assert foo.hunks[0].old_start == 1 and foo.hunks[1].old_start > 20
    assert [h.text for h in foo.hunks] == [h.text for h in by_path(f2)["a/Foo.java"].hunks]
    assert foo.hunks[0].text.startswith("@@ ")


def test_added_deleted_renamed(make_repo):
    body = _text(BASE_LINES)
    repo, shas = make_repo([
        {"files": {"old/Gone.java": "x\n", "move/A.java": body}},
        {"files": {"old/Gone.java": None, "new/Added.java": "y\n",
                   "move/A.java": None, "moved/A.java": body}},
    ])
    files = diffs.parse(git_diff(repo, shas[0], shas[1]))
    kinds = {(f.old_path, f.new_path): f.change for f in files}
    assert kinds[("old/Gone.java", None)] == "deleted"
    assert kinds[(None, "new/Added.java")] == "added"
    assert kinds[("move/A.java", "moved/A.java")] == "renamed"


def test_binary_and_space_path(make_repo):
    repo, shas = make_repo([
        {"files": {"img/x.bin": b"\x00\x01\x02", "dir with space/Ü ber.java": "a\n"}},
        {"files": {"img/x.bin": b"\x00\x09\x02\x03", "dir with space/Ü ber.java": "b\n"}},
    ])
    files = by_path(diffs.parse(git_diff(repo, shas[0], shas[1])))
    assert files["img/x.bin"].binary and files["img/x.bin"].hunks == []
    sp = files["dir with space/Ü ber.java"]
    assert sp.old_path == "dir with space/Ü ber.java" and len(sp.hunks) == 1


def test_render_selection_applies(make_repo, tmp_path):
    repo, shas = make_repo([
        {"files": {"a/Foo.java": _text(BASE_LINES)}},
        {"files": {"a/Foo.java": two_hunk_change()}},
    ])
    files = diffs.parse(git_diff(repo, shas[0], shas[1]))
    patch = diffs.render(files, {"a/Foo.java": [2]})
    assert "line 31 changed" in patch and "line 3 changed" not in patch
    work = tmp_path / "apply"
    (work / "a").mkdir(parents=True)
    (work / "a/Foo.java").write_text(_text(BASE_LINES))
    subprocess.run(["git", "apply", "--check", "-"], cwd=work, input=patch.encode(), check=True)
    subprocess.run(["git", "apply", "-"], cwd=work, input=patch.encode(), check=True)
    got = (work / "a/Foo.java").read_text().splitlines()
    assert got[2] == "line 3" and got[30] == "line 31 changed"
    # "all" keeps both hunks; unselected files are omitted
    assert diffs.render(files, {"a/Foo.java": "all"}).count("\n@@ ") == 2
    assert diffs.render(files, {}) == ""


def test_hunk_hash_position_independent(make_repo):
    lines_a = list(BASE_LINES)
    lines_b = ["pre\n"] * 10 + list(BASE_LINES)
    changed_a = list(lines_a); changed_a[20] = "X\n"
    changed_b = list(lines_b); changed_b[30] = "X\n"
    repo, shas = make_repo([
        {"files": {"A.java": _text(lines_a), "B.java": _text(lines_b)}},
        {"files": {"A.java": _text(changed_a), "B.java": _text(changed_b)}},
    ])
    files = by_path(diffs.parse(git_diff(repo, shas[0], shas[1])))
    ha, hb = files["A.java"].hunks[0], files["B.java"].hunks[0]
    assert ha.old_start != hb.old_start
    assert diffs.hunk_hash(ha) == diffs.hunk_hash(hb)
    assert len(diffs.hunk_hash(ha)) == 64


def test_non_utf8_roundtrip(make_repo, tmp_path):
    old = b"keep\n" + b"caf\xe9 old\n" + b"tail\n"
    new = b"keep\n" + b"caf\xe9 new\n" + b"tail\n"
    repo, shas = make_repo([{"files": {"L.java": old}}, {"files": {"L.java": new}}])
    raw = git_diff(repo, shas[0], shas[1])
    files = diffs.parse(raw)
    patch = diffs.render(files, {"L.java": "all"})
    assert patch.encode("utf-8", "surrogateescape") == raw


def test_patch_id_stable(make_repo):
    repo, shas = make_repo([
        {"files": {"a/Foo.java": _text(BASE_LINES)}},
        {"files": {"a/Foo.java": two_hunk_change()}},
    ])
    patch = diffs.render(diffs.parse(git_diff(repo, shas[0], shas[1])), {"a/Foo.java": "all"})
    pid = diffs.patch_id(patch)
    assert len(pid) == 40 and pid == diffs.patch_id(patch)
    assert diffs.patch_id(diffs.render(diffs.parse(git_diff(repo, shas[0], shas[1])),
                                       {"a/Foo.java": [1]})) != pid


def test_quoted_path_with_special_chars(make_repo):
    # Even with core.quotePath=false git C-quotes paths containing '"' or backslash.
    repo, shas = make_repo([{"files": {'q"uote\\d.java': "a\n"}}, {"files": {'q"uote\\d.java': "b\n"}}])
    files = diffs.parse(git_diff(repo, shas[0], shas[1]))
    assert files[0].old_path == 'q"uote\\d.java' == files[0].new_path


def test_parse_empty():
    assert diffs.parse(b"") == []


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
    from osvtool.extraction.materialize import _changed_lines
    assert _changed_lines(h) == ([2], [2])
