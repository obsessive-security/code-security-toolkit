from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path

from osvtool.dataset.export_hf import (
    collect_prompt_versions,
    compute_duplicate_groups,
    export_dataset,
    sanitize_text,
    split_link_prefix,
)


def test_sanitize_text_strips_local_paths():
    raw = "resolve: GitError: git ['--git-dir', '/Users/alice/wd/osv-reader/repos/github.com/org/repo.git'] failed"
    clean = sanitize_text(raw)
    assert "/Users/" not in clean
    assert "repos/github.com/org/repo.git" in clean

    tmp = "failed reading /var/folders/ab/xyz/T/answer.txt and /home/bob/secret.txt"
    clean2 = sanitize_text(tmp)
    assert "/var/folders/" not in clean2
    assert "/home/bob" not in clean2
    assert "<redacted-path>" in clean2


def test_split_link_prefix():
    assert split_link_prefix("[link from pkb] [EJB-1] Fix bug") == ("pkb", "[EJB-1] Fix bug")
    assert split_link_prefix("[link from nvd] Fix XSS") == ("nvd", "Fix XSS")
    assert split_link_prefix("Normal commit message") == (None, "Normal commit message")
    assert split_link_prefix(None) == (None, None)


def test_compute_duplicate_groups_merges_alias_commit_and_patch():
    manifests = {
        "GHSA-a": {"aliases": ["CVE-2024-0001"], "fixes": [{"repo": "r1", "commit": "c1", "patch_id": "p1"}]},
        "GHSA-b": {"aliases": ["CVE-2024-0001"], "fixes": []},
        "GHSA-c": {"aliases": [], "fixes": [{"repo": "r1", "commit": "c1", "patch_id": "p2"}]},
        "GHSA-d": {"aliases": [], "fixes": [{"repo": "r2", "commit": "c2", "patch_id": "p1"}]},
        "GHSA-z": {"aliases": ["CVE-2024-9999"], "fixes": [{"repo": "r9", "commit": "c9", "patch_id": "p9"}]},
    }
    groups, sizes = compute_duplicate_groups(manifests)
    assert groups["GHSA-a"] == groups["GHSA-b"] == groups["GHSA-c"] == groups["GHSA-d"] == "GHSA-a"
    assert sizes["GHSA-a"] == 4
    assert groups["GHSA-z"] == "GHSA-z"
    assert sizes["GHSA-z"] == 1


def test_export_dataset_end_to_end(tmp_path: Path):
    ds = tmp_path / "Maven"
    adv = ds / "GHSA-1111-2222-3333"
    (adv / "code" / "sources" / "vulnerable" / "abc123456789" / "src").mkdir(parents=True)
    (adv / "code" / "sources" / "fixed" / "abc123456789" / "src").mkdir(parents=True)
    (adv / "code" / "methods" / "vulnerable" / "abc123456789").mkdir(parents=True)
    (adv / "code" / "methods" / "fixed" / "abc123456789").mkdir(parents=True)
    (adv / "code" / "diffs" / "abc123456789" / "src").mkdir(parents=True)
    (ds / "_licenses").mkdir(parents=True)

    (ds / "_licenses" / "blob123.txt").write_text("Apache License Version 2.0", encoding="utf-8")
    (adv / "osv.json").write_text(json.dumps({"id": "GHSA-1111-2222-3333", "modified": "2026-01-01T00:00:00Z"}))
    (adv / "code/sources/vulnerable/abc123456789/src/App.java").write_text("class App { void f() {} }\n")
    (adv / "code/sources/fixed/abc123456789/src/App.java").write_text("class App { void f() { check(); } }\n")
    (adv / "code/methods/vulnerable/abc123456789/App#f().java").write_text("void f() {}\n")
    (adv / "code/methods/fixed/abc123456789/App#f().java").write_text("void f() { check(); }\n")
    (adv / "code/diffs/abc123456789.diff").write_text("@@ -1 +1 @@\n-old\n+new\n")
    (adv / "code/diffs/abc123456789/src/App.java.hunk-01.diff").write_text("@@ -1 +1 @@\n-old\n+new\n")

    manifest = {
        "id": "GHSA-1111-2222-3333",
        "aliases": ["CVE-2025-1234"],
        "cve_year": 2025,
        "packages": ["org.example:app"],
        "osv_modified": "2026-01-01T00:00:00Z",
        "summary": "Missing auth check",
        "details": "Details text",
        "problem_text": "Method f lacks auth check.",
        "cwe_ids": ["CWE-862"],
        "cwe_primary": "CWE-862",
        "vuln_class": "authorization_bypass",
        "severity": "HIGH",
        "cvss_vectors": [],
        "project_family": "other",
        "detectability": "diff_local",
        "incomplete_fix_of": None,
        "code_hints": ["App#f"],
        "repo": "https://github.com/example/app",
        "repo_source": "package_ref",
        "file_kinds_touched": ["java"],
        "languages": ["java"],
        "has_java": True,
        "has_kotlin": False,
        "status": "fixed",
        "reason": "note with /Users/someone/wd/osv-reader/repos/github.com/example/app.git",
        "notes": "ok",
        "pipeline_version": "2.0.0",
        "prompt_hash": "deadbeef12345678",
        "judge": "claude",
        "judge_model": None,
        "judge_attempts": [{"judge": "claude", "outcome": "accepted", "error": None, "log": "runs/judges/x/01.json"}],
        "fixes": [{
            "dir": "abc123456789",
            "fix_source": "commit_ref",
            "repo": "https://github.com/example/app",
            "commit": "a" * 40,
            "parent": "b" * 40,
            "commit_date": "2025-01-02T00:00:00Z",
            "message": "[link from pkb] Fix auth",
            "version_line": None,
            "confidence": "high",
            "selection_reason": "adds check",
            "patch_id": "pid1",
            "diff_path": "code/diffs/abc123456789.diff",
            "files": [{
                "path": "src/App.java",
                "old_path": "src/App.java",
                "change": "modified",
                "file_kind": "java",
                "language": "java",
                "is_test": False,
                "binary": False,
                "symlink": False,
                "rebuilt": True,
                "rebuild_error": None,
                "dropped_hunks": [],
                "contains_unselected_changes": False,
                "unresolved_symbols": [],
                "sources": {
                    "vulnerable": "code/sources/vulnerable/abc123456789/src/App.java",
                    "fixed": "code/sources/fixed/abc123456789/src/App.java",
                    "fixed_upstream": None,
                },
                "hunks": [{
                    "index": 1,
                    "header": "@@ -1 +1 @@",
                    "old_start": 1, "old_len": 1, "new_start": 1, "new_len": 1,
                    "path": "code/diffs/abc123456789/src/App.java.hunk-01.diff",
                    "hunk_hash": "hh1",
                    "methods": ["App#f()"],
                }],
            }],
            "methods": [{
                "signature": "App#f()",
                "class": "App",
                "file": "src/App.java",
                "language": "java",
                "side_status": "modified",
                "hunks": [1],
                "vulnerable": {"path": "code/methods/vulnerable/abc123456789/App#f().java", "start_line": 1, "end_line": 1},
                "fixed": {"path": "code/methods/fixed/abc123456789/App#f().java", "start_line": 1, "end_line": 1},
            }],
        }],
        "created_at": "2026-12-18T00:00:00Z",
    }
    (adv / "manifest.json").write_text(json.dumps(manifest))
    (adv / "licenses.json").write_text(json.dumps({
        "fixes": {
            "abc123456789": {
                "files": {
                    "src/App.java": {
                        "spdx": "Apache-2.0",
                        "source": "license_file",
                        "files": [{"path": "LICENSE", "blob": "blob123", "spdx": "Apache-2.0"}],
                    }
                }
            }
        }
    }))

    out = tmp_path / "export"
    stats = export_dataset(ds, out, fmt="jsonl.gz", repo_root=tmp_path)
    assert stats["rows"]["advisories"] == 1
    assert stats["rows"]["files"] == 1
    assert stats["rows"]["methods"] == 1
    assert stats["rows"]["hunks"] == 1
    assert stats["rows"]["licenses"] == 1

    with gzip.open(out / "data/advisories/full-00000-of-00001.jsonl.gz", "rt") as f:
        adv_row = json.loads(f.readline())
    assert adv_row["vuln_class"] == "missing_authorization"
    assert adv_row["vuln_class_raw"] == "authorization_bypass"
    assert adv_row["repo_licenses"] == ["Apache-2.0"]
    assert "/Users/" not in adv_row["reason"]
    assert "log" not in adv_row["judge_attempts"][0]

    with gzip.open(out / "data/files/full-00000-of-00001.jsonl.gz", "rt") as f:
        file_row = json.loads(f.readline())
    assert file_row["link_source"] == "pkb"
    assert file_row["commit_message"] == "Fix auth"
    assert file_row["license_spdx"] == "Apache-2.0"
    assert "check()" in file_row["fixed_code"]

    # Tracked dataset card + LICENSE-DATA.md are rendered/copied into the export bundle.
    card_path = out / "README.md"
    lic_data_path = out / "LICENSE-DATA.md"
    assert card_path.is_file()
    assert lic_data_path.is_file()
    card = card_path.read_text(encoding="utf-8")
    assert "license: other" in card
    assert "license_link: https://github.com/obsessive-security/code-security-toolkit/blob/main/LICENSE-DATA.md" in card
    assert "CC-BY-4.0" in card
    assert "{{" not in card
    assert "cc-by-nc-sa" not in card.lower()
    assert "—" not in card

    # Every exported field across all 6 tables must be documented in LICENSE-DATA.md.
    lic_doc = lic_data_path.read_text(encoding="utf-8")
    for cfg in ("advisories", "files", "methods", "hunks", "licenses", "prompts"):
        with gzip.open(out / f"data/{cfg}/full-00000-of-00001.jsonl.gz", "rt") as f:
            first = f.readline()
        if not first:
            continue
        row = json.loads(first)
        missing = [k for k in row if f"`{k}`" not in lic_doc]
        assert not missing, f"LICENSE-DATA.md missing fields for {cfg}: {missing}"


def test_prompt_history_across_move(make_repo):
    old = "prompts/ANALYZE.md"
    new = "osvtool/review/prompts/ANALYZE.md"
    repo, commits = make_repo([
        {"files": {old: "earlier"}},
        {"files": {old: None, new: "current"}},
    ])
    # An uncommitted move must preserve the original revision for identical bytes.
    (repo / new).write_text("earlier")
    wanted = {hashlib.sha256(text).hexdigest()[:16] for text in (b"earlier", b"current")}
    rows = collect_prompt_versions(repo, wanted)
    assert {r["prompt_text"]: r["git_commit"] for r in rows} == dict(zip(["earlier", "current"], commits))


def test_packaged_prompt_without_checkout(tmp_path):
    from osvtool.review import DEFAULT_PROMPT

    digest = hashlib.sha256(DEFAULT_PROMPT.read_bytes()).hexdigest()
    row, = collect_prompt_versions(tmp_path, {digest[:16]})
    assert row["sha256"] == digest
    assert row["git_commit"] is None


def test_export_omits_code_for_noassertion_license(tmp_path):
    ds = tmp_path / "Maven"
    adv = ds / "GHSA-no-lic"
    (adv / "code/sources/vulnerable/a1b2c3").mkdir(parents=True)
    (adv / "code/sources/fixed/a1b2c3").mkdir(parents=True)
    (adv / "code/hunks/a1b2c3/h1").mkdir(parents=True)
    (adv / "code/methods/a1b2c3").mkdir(parents=True)
    (adv / "code/sources/vulnerable/a1b2c3/A.java").write_text("class A { void f() {} }\n")
    (adv / "code/sources/fixed/a1b2c3/A.java").write_text("class A { void f() { check(); } }\n")
    (adv / "code/hunks/a1b2c3/h1/1.diff").write_text("@@ -1 +1 @@\n-old\n+new\n")
    (adv / "code/methods/a1b2c3/v.java").write_text("void f() {}\n")
    (adv / "code/methods/a1b2c3/f.java").write_text("void f() { check(); }\n")
    (adv / "osv.json").write_text(json.dumps({"id": "GHSA-no-lic", "summary": "s", "details": "d"}))
    (adv / "manifest.json").write_text(json.dumps({
        "id": "GHSA-no-lic", "status": "fixed", "vuln_class": "xss", "cwe_primary": "CWE-79",
        "problem_text": "Unsafe output.", "repo": "https://github.com/org/repo",
        "fixes": [{
            "dir": "a1b2c3", "repo": "https://github.com/org/repo", "commit": "a1b2c3",
            "files": [{
                "path": "src/A.java", "change": "modified", "file_kind": "java", "language": "java",
                "sources": {
                    "vulnerable": "code/sources/vulnerable/a1b2c3/A.java",
                    "fixed": "code/sources/fixed/a1b2c3/A.java",
                },
                "hunks": [{"index": 1, "path": "code/hunks/a1b2c3/h1/1.diff"}],
            }],
            "methods": [{
                "file": "src/A.java", "language": "java", "class": "A", "signature": "A#f()",
                "vulnerable": {"path": "code/methods/a1b2c3/v.java"},
                "fixed": {"path": "code/methods/a1b2c3/f.java"},
            }],
        }],
    }))
    # No licenses.json -> spdx defaults to NOASSERTION
    out = tmp_path / "out"
    stats = export_dataset(ds, out, fmt="jsonl.gz", release_label="v0.2.1")
    assert stats["unclear_license_code_omitted"] == 1
    frow = json.loads(next(gzip.open(out / "data/files/full-00000-of-00001.jsonl.gz", "rt")))
    assert frow["license_spdx"] == "NOASSERTION"
    assert frow["repo"] == "https://github.com/org/repo" and frow["commit"] == "a1b2c3"
    assert frow["vulnerable_code"] is None and frow["fixed_code"] is None and frow["diff_text"] is None
    mrow = json.loads(next(gzip.open(out / "data/methods/full-00000-of-00001.jsonl.gz", "rt")))
    assert mrow["signature"] == "A#f()" and mrow["vulnerable_code"] is None and mrow["fixed_code"] is None
    hrow = json.loads(next(gzip.open(out / "data/hunks/full-00000-of-00001.jsonl.gz", "rt")))
    assert hrow["hunk_text"] is None



def test_prompt_only_on_historical_branch(make_repo, git):
    path = "prompts/ANALYZE.md"
    repo, commits = make_repo([{"files": {path: "current"}}, {"files": {path: "historical"}}])
    git(repo, "branch", "archive")
    git(repo, "checkout", "--detach", commits[0])
    git(repo, "branch", "-f", "main", commits[0])
    wanted = hashlib.sha256(b"historical").hexdigest()[:16]
    rows = collect_prompt_versions(repo, {wanted})
    assert [(r["prompt_hash"], r["git_commit"]) for r in rows] == [(wanted, commits[1])]
