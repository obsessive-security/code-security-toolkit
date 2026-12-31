import json

import pytest

from osvtool import cli
from osvtool.repositories.gitrepo import RepoCache
from osvtool.resolution.resolve import resolve

URL = "https://github.com/o/r"


def write_adv(root, osv):
    d = root / "ds" / osv["id"]
    d.mkdir(parents=True)
    (d / "osv.json").write_text(json.dumps(osv))
    return d


def osv_rec(refs=(), events=None, pkg="org.x:r", id_="GHSA-aaaa-bbbb-cccc", details=""):
    affected = [{"package": {"ecosystem": "Maven", "name": pkg},
                 "ranges": [{"type": "ECOSYSTEM", "events": e}]} for e in (events or [])]
    if not affected:
        affected = [{"package": {"ecosystem": "Maven", "name": pkg}}]
    return {"id": id_, "modified": "2024-01-01T00:00:00Z", "aliases": ["CVE-2024-0001"],
            "details": details, "affected": affected,
            "references": [{"type": t, "url": u} for t, u in refs]}


@pytest.fixture
def cache(tmp_path):
    return RepoCache(tmp_path / "repos")


def test_commit_short_sha(tmp_path, make_repo, github_alias, cache):
    src, shas = make_repo([
        {"files": {"src/main/java/a/Foo.java": "class Foo {}\n"}},
        {"files": {"src/main/java/a/Foo.java": "class Foo { int x; }\n",
                   "src/test/java/a/FooTest.java": "class FooTest {}\n"}, "message": "fix it"},
    ])
    github_alias(URL, src)
    d = write_adv(tmp_path, osv_rec([("WEB", f"{URL}/commit/{shas[1][:7]}"), ("PACKAGE", URL)]))
    out = resolve(d, cache, {})
    assert out["status_hint"] == "ok"
    c = out["candidates"][0]
    assert (c["id"], c["source"], c["commit"], c["parent"]) == ("c1", "commit_ref", shas[1], shas[0])
    assert c["repo"] == URL and c["range"] is None and c["error"] is None
    assert c["message"].startswith("fix it")
    files = {f["path"]: f for f in c["files"]}
    assert files["src/main/java/a/Foo.java"]["file_kind"] == "java"
    assert files["src/main/java/a/Foo.java"]["added"] == 1
    assert files["src/test/java/a/FooTest.java"]["is_test"] is True
    assert out["repos"] == [{"url": URL, "source": "package_ref", "error": None}]
    # hydration: both sides readable without fetching
    repo = cache.ensure(URL)
    assert repo.blob(shas[0], "src/main/java/a/Foo.java", lazy_fetch=False) == b"class Foo {}\n"
    assert repo.blob(shas[1], "src/main/java/a/Foo.java", lazy_fetch=False)


def test_backport_two_commits_and_rerun_identical(tmp_path, make_repo, github_alias, cache):
    src, shas = make_repo([
        {"files": {"A.java": "a\n"}}, {"files": {"A.java": "b\n"}}, {"files": {"A.java": "c\n"}},
    ])
    github_alias(URL, src)
    d = write_adv(tmp_path, osv_rec([("WEB", f"{URL}/commit/{shas[1]}"),
                                     ("WEB", f"{URL}/commit/{shas[2]}"),
                                     ("WEB", f"{URL}/commit/{shas[2]}#diff-abc")]))
    out = resolve(d, cache, {})
    assert [(c["id"], c["commit"]) for c in out["candidates"]] == [("c1", shas[1]), ("c2", shas[2])]
    first = (d / "candidates.json").read_bytes()
    first.decode("utf-8")
    resolve(d, RepoCache(cache.root), {})
    assert (d / "candidates.json").read_bytes() == first


def test_missing_commit_recorded_as_candidate_error(tmp_path, make_repo, github_alias, cache):
    src, shas = make_repo([{"files": {"A.java": "a\n"}}])
    github_alias(URL, src)
    d = write_adv(tmp_path, osv_rec([("WEB", f"{URL}/commit/{'f' * 40}")]))
    out = resolve(d, cache, {})
    c = out["candidates"][0]
    assert c["commit"] is None and "not found" in c["error"]


def test_vhash(tmp_path, make_repo, github_alias, cache):
    src, shas = make_repo([{"files": {"A.java": "a\n"}}, {"files": {"A.java": "b\n"}}])
    github_alias(URL, src)
    ev = [{"introduced": "0"}, {"fixed": f"1234.v{shas[1][:12]}"}]
    d = write_adv(tmp_path, osv_rec([("PACKAGE", URL)], events=[ev]))
    out = resolve(d, cache, {})
    vh = [c for c in out["candidates"] if c["source"] == "vhash"]
    assert vh and vh[0]["commit"] == shas[1]


def test_pr_squash_commit(tmp_path, make_repo, github_alias, cache):
    src, shas = make_repo([
        {"files": {"A.java": "a\n"}},
        {"files": {"A.java": "b\n"}, "message": "wip", "ref": "refs/pull/3/head"},
        {"files": {"A.java": "c\n"}, "message": "fix x (#3)"},
    ])
    github_alias(URL, src)
    d = write_adv(tmp_path, osv_rec([("WEB", f"{URL}/pull/3")]))
    out = resolve(d, cache, {})
    pr = [c for c in out["candidates"] if c["source"] == "pr"]
    assert pr[0]["commit"] == shas[2] and pr[0]["parent"] == shas[1]


def test_pr_without_merge_commit_uses_range(tmp_path, make_repo, github_alias, cache, git):
    src, shas = make_repo([{"files": {"A.java": "a\n"}}])
    git(src, "checkout", "-qb", "feature")
    (src / "A.java").write_text("pr\n")
    git(src, "commit", "-qam", "pr work")
    head = git(src, "rev-parse", "HEAD")
    git(src, "update-ref", "refs/pull/5/head", head)
    git(src, "checkout", "-q", "main")
    github_alias(URL, src)
    d = write_adv(tmp_path, osv_rec([("WEB", f"{URL}/pull/5")]))
    pr = [c for c in resolve(d, cache, {})["candidates"] if c["source"] == "pr"][0]
    assert pr["commit"] is None and pr["range"] == {"from": shas[0], "to": head}
    assert [f["path"] for f in pr["files"]] == ["A.java"]


def test_backport_pr_on_maintenance_branch(tmp_path, make_repo, github_alias, cache, git):
    """A PR into a maintenance branch: its squash commit is found there, and an unmerged one
    is diffed against that branch, not against main (camel #23381 gave a 199-commit range)."""
    src, shas = make_repo([{"files": {"A.java": "a\n"}}, {"files": {"A.java": "b\n"}}])
    git(src, "checkout", "-qb", "maint-1.x", shas[0])
    (src / "B.java").write_text("m\n")
    git(src, "add", "B.java")
    git(src, "commit", "-qm", "maint work")
    git(src, "checkout", "-qb", "pr7")
    (src / "B.java").write_text("fix\n")
    git(src, "commit", "-qam", "fix in maint")
    pr7 = git(src, "rev-parse", "HEAD")
    git(src, "update-ref", "refs/pull/7/head", pr7)
    git(src, "checkout", "-qb", "pr8", "maint-1.x")
    (src / "B.java").write_text("fix8\n")
    git(src, "commit", "-qam", "unmerged backport")
    pr8 = git(src, "rev-parse", "HEAD")
    git(src, "update-ref", "refs/pull/8/head", pr8)
    git(src, "checkout", "-q", "maint-1.x")
    (src / "B.java").write_text("fix\n")
    git(src, "commit", "-qam", "fix in maint (#7)")
    squash = git(src, "rev-parse", "HEAD")
    maint_base = git(src, "rev-parse", "HEAD~1")
    git(src, "checkout", "-q", "main")
    git(src, "branch", "-D", "pr7", "pr8")
    github_alias(URL, src)
    d = write_adv(tmp_path, osv_rec([("WEB", f"{URL}/pull/7"), ("WEB", f"{URL}/pull/8")]))
    prs = {c["url"].rsplit("/", 1)[1]: c for c in resolve(d, cache, {})["candidates"] if c["source"] == "pr"}
    assert prs["7"]["commit"] == squash
    assert prs["8"]["range"] == {"from": maint_base, "to": pr8}


def test_tag_diff_and_tag_log(tmp_path, make_repo, github_alias, cache):
    src, shas = make_repo([
        {"files": {"A.java": "a\n"}, "tag": "v1.0"},
        {"files": {"A.java": "b\n"}, "message": "Fix XSS in renderer"},
        {"files": {"B.java": "b\n"}, "message": "refactor", "tag": "v1.1"},
    ])
    github_alias(URL, src)
    ev = [{"introduced": "0"}, {"fixed": "1.1"}]
    d = write_adv(tmp_path, osv_rec([("PACKAGE", URL)], events=[ev], id_="GHSA-zzzz-zzzz-zzzz"))
    out = resolve(d, cache, {})
    td = [c for c in out["candidates"] if c["source"] == "tag_diff"]
    assert td[0]["range"] == {"from": shas[0], "to": shas[2]} and td[0]["version_line"] == "1.1.x"
    assert "v1.0" in td[0]["message"] and "v1.1" in td[0]["message"]
    tl = [c for c in out["candidates"] if c["source"] == "tag_log"]
    assert [c["commit"] for c in tl] == [shas[1]]


def test_last_affected_uses_next_tag(tmp_path, make_repo, github_alias, cache):
    src, shas = make_repo([
        {"files": {"A.java": "a\n"}, "tag": "v1.0"},
        {"files": {"A.java": "b\n"}, "tag": "v1.0.1"},
    ])
    github_alias(URL, src)
    ev = [{"introduced": "0"}, {"last_affected": "1.0"}]
    d = write_adv(tmp_path, osv_rec([("PACKAGE", URL)], events=[ev]))
    td = [c for c in resolve(d, cache, {})["candidates"] if c["source"] == "tag_diff"]
    assert td[0]["range"] == {"from": shas[0], "to": shas[1]}


def test_log_grep(tmp_path, make_repo, github_alias, cache):
    src, shas = make_repo([
        {"files": {"A.java": "a\n"}},
        {"files": {"A.java": "b\n"}, "message": "Fix for GHSA-AAAA-bbbb-cccc"},
        {"files": {"A.java": "c\n"}, "message": "unrelated"},
    ])
    github_alias(URL, src)
    d = write_adv(tmp_path, osv_rec([("PACKAGE", URL)]))
    out = resolve(d, cache, {})
    lg = [c for c in out["candidates"] if c["source"] == "log_grep"]
    assert [c["commit"] for c in lg] == [shas[1]]


def test_dead_repo_resolve_error(tmp_path, github_alias, cache):
    github_alias(URL, tmp_path / "nope")
    d = write_adv(tmp_path, osv_rec([("PACKAGE", URL)]))
    out = resolve(d, cache, {})
    assert out["status_hint"] == "resolve_error" and out["candidates"] == []
    assert out["repos"][0]["error"]


def test_no_repo_no_candidates(tmp_path, cache):
    d = write_adv(tmp_path, osv_rec(pkg="com.unknown:thing"))
    out = resolve(d, cache, {})
    assert out["status_hint"] == "no_candidates" and out["repos"] == []


def test_huge_tag_diff_truncated(tmp_path, make_repo, github_alias, cache):
    many = {f"src/main/java/p/F{i}.java": f"class F{i} {{}}\n" for i in range(2500)}
    src, shas = make_repo([
        {"files": {"A.java": "a\n"}, "tag": "v1.0"},
        {"files": many, "tag": "v1.1"},
    ])
    github_alias(URL, src)
    d = write_adv(tmp_path, osv_rec([("PACKAGE", URL)], events=[[{"introduced": "0"}, {"fixed": "1.1"}]]))
    td = [c for c in resolve(d, cache, {})["candidates"] if c["source"] == "tag_diff"][0]
    assert len(td["files"]) == 2000 and td["files_truncated"] is True


def test_cli_resolve(tmp_path, make_repo, github_alias):
    src, shas = make_repo([{"files": {"A.java": "a\n"}}, {"files": {"A.java": "b\n"}}])
    github_alias(URL, src)
    d = write_adv(tmp_path, osv_rec([("WEB", f"{URL}/commit/{shas[1]}")]))
    assert cli.main(["resolve", str(d), "--repos-dir", str(tmp_path / "repos")]) == 0
    assert json.loads((d / "candidates.json").read_text())["candidates"][0]["commit"] == shas[1]


def test_group_with_intermediate_commit_is_hydrated(tmp_path, make_repo, github_alias, cache, monkeypatch, capsys):
    """c1 and c3 form one fix; an unrelated commit between them changes another file. The group
    diff parent(c1)..c3 must be readable without fetching (validate and inspect run with
    GIT_NO_LAZY_FETCH=1)."""
    from osvtool.review.decision import group_files
    src, shas = make_repo([
        {"files": {"A.java": "a0\n", "G.java": "g0\n"}},
        {"files": {"A.java": "a1\n"}, "message": "fix"},
        {"files": {"G.java": "g1\n", "N.java": "n\n"}, "message": "unrelated"},
        {"files": {"A.java": "a2\n"}, "message": "follow-up"},
    ])
    github_alias(URL, src)
    d = write_adv(tmp_path, osv_rec([("WEB", f"{URL}/commit/{shas[1]}"), ("WEB", f"{URL}/commit/{shas[3]}")]))
    cands = resolve(d, cache, {})
    assert [c["commit"] for c in cands["candidates"]] == [shas[1], shas[3]]
    files = group_files(cands, ["c1", "c2"], cache.ensure(URL))
    assert set(files) == {"A.java", "G.java", "N.java"}
    monkeypatch.setenv("OSVTOOL_REPOS_DIR", str(cache.root))
    assert cli.main(["inspect", "diff", str(d), "--group", "c1,c2"]) == 0
    assert "G.java" in capsys.readouterr().out


def test_unfixed_advisory_reason(tmp_path):
    from osvtool.repositories.gitrepo import RepoCache
    from osvtool.resolution.resolve import resolve
    d = tmp_path / "GHSA-u"
    d.mkdir()
    (d / "osv.json").write_text(json.dumps({"id": "GHSA-u", "modified": "m", "affected": [
        {"package": {"ecosystem": "Maven", "name": "x.y:z"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "1.2"}]}]}]}))
    out = resolve(d, RepoCache(tmp_path / "repos"), {})
    assert (out["status_hint"], out["reason"]) == ("no_candidates", "unfixed advisory (no fixed version) and no fix link")


def test_grep_ids_tracker_keys_and_encoded_security_refs():
    from osvtool.resolution.resolve import _grep_ids
    osv = {"id": "GHSA-x", "details": "Fixed in SOLR-14561; uses UTF-8 and SHA-256 per RFC-7230.",
           "references": [{"url": "https://www.jenkins.io/security/advisory/2023-05-16/#SECURITY-2855%20(2)"}]}
    ids = _grep_ids(osv)
    assert "SOLR-14561" in ids and "SECURITY-2855" in ids
    assert not any(i.startswith(("UTF", "SHA", "RFC")) for i in ids)


def test_issue_number_grep(tmp_path, make_repo, github_alias, cache):
    src, shas = make_repo([{"files": {"A.java": "a\n"}},
                           {"files": {"A.java": "b\n"}, "message": "Avoid zip slip (#1325)"},
                           {"files": {"A.java": "c\n"}, "message": "unrelated #13250"}])
    github_alias(URL, src)
    d = write_adv(tmp_path, osv_rec([("PACKAGE", URL), ("WEB", f"{URL}/issues/1325")]))
    got = [c["commit"] for c in resolve(d, cache, {})["candidates"] if c["source"] == "log_grep"]
    assert got == [shas[1]]


def test_all_pointers_unusable_is_no_candidates(tmp_path, make_repo, github_alias, cache):
    src, _ = make_repo([{"files": {"A.java": "a\n"}}])
    github_alias(URL, src)
    d = write_adv(tmp_path, osv_rec([("PACKAGE", URL), ("WEB", f"{URL}/commit/{'d' * 40}")]))
    out = resolve(d, cache, {})
    assert out["status_hint"] == "no_candidates" and "unusable" in out["reason"]


def test_tag_sharing_a_branch_name(tmp_path, make_repo, github_alias, cache, git):
    src, shas = make_repo([{"files": {"A.java": "a\n"}, "tag": "batik-1_9"},
                           {"files": {"A.java": "b\n"}, "message": "fix", "tag": "batik-1_10"}])
    git(src, "branch", "batik-1_10", shas[0])  # a branch with the tag's name
    github_alias(URL, src)
    osv = osv_rec([("PACKAGE", URL)])
    osv["affected"] = [{"package": {"ecosystem": "Maven", "name": "org.apache.xmlgraphics:batik"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.10"}]}]}]
    d = write_adv(tmp_path, osv)
    td = [c for c in resolve(d, cache, {})["candidates"] if c["source"] == "tag_diff"]
    assert td and td[0]["range"] == {"from": shas[0], "to": shas[1]}


def test_tag_log_skips_release_bots_and_merges(tmp_path, make_repo, github_alias, cache):
    src, shas = make_repo([{"files": {"A.java": "a\n"}, "tag": "v1.0"},
                           {"files": {"B.java": "x\n"}, "message": "Release Apps: portal-security 1.0.1"},
                           {"files": {"A.java": "b\n"}, "message": "Escape group name to avoid XSS"},
                           {"files": {"A.java": "c\n"}, "tag": "v1.1"}])
    github_alias(URL, src)
    osv = osv_rec([("PACKAGE", URL)])
    osv["affected"] = [{"package": {"ecosystem": "Maven", "name": "x:lib"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1"}]}]}]
    d = write_adv(tmp_path, osv)
    tl = [c["commit"] for c in resolve(d, cache, {})["candidates"] if c["source"] == "tag_log"]
    assert tl == [shas[2]]


def test_pr_rebased_onto_default_branch(tmp_path, make_repo, github_alias, cache, git):
    src, shas = make_repo([{"files": {"A.java": "a\n"}}, {"files": {"A.java": "b\n"}, "message": "fix it"}])
    git(src, "update-ref", "refs/pull/9/head", shas[1])  # head is on main, no (#9) marker
    github_alias(URL, src)
    d = write_adv(tmp_path, osv_rec([("WEB", f"{URL}/pull/9")]))
    pr = [c for c in resolve(d, cache, {})["candidates"] if c["source"] == "pr"][0]
    assert pr["commit"] == shas[1] and pr["files"]


def test_range_commit_named_by_advisory_path(tmp_path, make_repo, github_alias, cache):
    """A fix with a plain subject is found because it changes a class the advisory names."""
    src, shas = make_repo([{"files": {"A.java": "a\n"}, "tag": "v1.0"},
                           {"files": {"B.java": "b\n"}, "message": "Merge commit from fork"},
                           {"files": {"src/HttpProxyHandler.java": "fix\n"}, "message": "Merge commit from fork"},
                           {"files": {"C.java": "c\n"}, "tag": "v1.1"}])
    github_alias(URL, src)
    osv = osv_rec([("PACKAGE", URL)])
    osv["details"] = "HttpProxyHandler does not validate the CONNECT target."
    osv["affected"] = [{"package": {"ecosystem": "Maven", "name": "x:lib"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1"}]}]}]
    d = write_adv(tmp_path, osv)
    tl = [c["commit"] for c in resolve(d, cache, {})["candidates"] if c["source"] == "tag_log"]
    assert tl == [shas[2], shas[1]]  # the fork merge touching the named class first


def test_commit_and_equal_range_kept_once(tmp_path, make_repo, github_alias, cache):
    src, shas = make_repo([{"files": {"A.java": "a\n"}, "tag": "v1.0"},
                           {"files": {"A.java": "b\n"}, "message": "fix", "tag": "v1.1"}])
    github_alias(URL, src)
    osv = osv_rec([("PACKAGE", URL), ("WEB", f"{URL}/commit/{shas[1]}")])
    osv["affected"] = [{"package": {"ecosystem": "Maven", "name": "x:lib"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1"}]}]}]
    d = write_adv(tmp_path, osv)
    cands = resolve(d, cache, {})["candidates"]
    assert [c["source"] for c in cands] == ["commit_ref"] and cands[0]["id"] == "c1"


def test_untagged_fix_version(tmp_path, make_repo, github_alias, cache):
    """9.0.1 was never tagged: 9.0.0..9.0.2 holds the fix."""
    src, shas = make_repo([{"files": {"A.java": "a\n"}, "tag": "9.0.0"},
                           {"files": {"A.java": "fix\n"}, "message": "KEYCLOAK-1 check token type"},
                           {"files": {"B.java": "b\n"}, "tag": "9.0.2"}])
    github_alias(URL, src)
    osv = osv_rec([("PACKAGE", URL)])
    osv["affected"] = [{"package": {"ecosystem": "Maven", "name": "x:lib"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9.0.1"}]}]}]
    d = write_adv(tmp_path, osv)
    td = [c for c in resolve(d, cache, {})["candidates"] if c["source"] == "tag_diff"]
    assert td and td[0]["range"] == {"from": shas[0], "to": shas[2]} and "no tag for 9.0.1" in td[0]["message"]


def test_grep_whole_keys_and_empty_commits(tmp_path, make_repo, github_alias, cache):
    src, shas = make_repo([{"files": {"A.java": "a\n"}, "message": "STORM-269: confine logviewer"},
                           {"files": {"B.java": "b\n"}, "message": "STORM-2690: unrelated"}])
    github_alias(URL, src)
    osv = osv_rec([("PACKAGE", URL), ("WEB", "https://issues.apache.org/jira/browse/STORM-269")])
    d = write_adv(tmp_path, osv)
    lg = [c["commit"] for c in resolve(d, cache, {})["candidates"] if c["source"] == "log_grep"]
    assert lg == [shas[0]]


def test_monorepo_artifact_tags_pair_with_their_own(tmp_path, make_repo, github_alias, cache):
    src, shas = make_repo([{"files": {"A.java": "a\n"}, "tag": "azure-core_1.5.1"},
                           {"files": {"B.java": "b\n"}, "tag": "azure-core-amqp_1.5.1"},
                           {"files": {"A.java": "c\n"}, "tag": "azure-core_1.5.2"},
                           {"files": {"B.java": "fix\n"}, "tag": "azure-core-amqp_1.6.0"}])
    github_alias(URL, src)
    osv = osv_rec([("PACKAGE", URL)])
    osv["affected"] = [{"package": {"ecosystem": "Maven", "name": "com.azure:azure-core-amqp"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.6.0"}]}]}]
    d = write_adv(tmp_path, osv)
    td = [c for c in resolve(d, cache, {})["candidates"] if c["source"] == "tag_diff"]
    assert td and td[0]["range"] == {"from": shas[1], "to": shas[3]}


def test_extra_refs_add_fix_links_only(tmp_path, make_repo, github_alias, cache):
    src, shas = make_repo([{"files": {"A.java": "a\n"}, "tag": "1.0"}, {"files": {"A.java": "fixed\n"}}])
    github_alias(URL, src)
    d = write_adv(tmp_path, osv_rec([("PACKAGE", URL)]))
    (d / "extra_refs.json").write_text(json.dumps([
        {"url": f"{URL}/commit/{shas[1]}", "source": "pkb"},
        {"url": "https://example.org/blog/cve-2024-0001", "source": "nvd"}]))
    out = resolve(d, cache, {})
    refs = [c for c in out["candidates"] if c["source"] == "commit_ref"]
    assert len(refs) == 1 and refs[0]["commit"] == shas[1] and "[link from pkb]" in refs[0]["message"]


def test_extra_refs_take_tracker_keys_not_plain_pages(tmp_path):
    from osvtool.resolution.resolve import with_extra_refs
    d = tmp_path / "a"; d.mkdir()
    (d / "extra_refs.json").write_text(json.dumps([
        {"url": "https://issues.apache.org/jira/browse/STORM-269", "source": "nvd"},
        {"url": "https://www.jenkins.io/security/advisory/2020-02-12/#SECURITY-1547", "source": "glad"},
        {"url": "https://example.org/blog", "source": "nvd"}]))
    urls = [r["url"] for r in with_extra_refs(osv_rec(), d)["references"]]
    assert urls == ["https://issues.apache.org/jira/browse/STORM-269",
                    "https://www.jenkins.io/security/advisory/2020-02-12/#SECURITY-1547"]


def test_artifact_pool_keeps_last_affected_tag(tmp_path, make_repo, github_alias, cache):
    src, shas = make_repo([{"files": {"A.java": "a\n"}, "tag": "widget_1.0.0"},
                           {"files": {"A.java": "b\n"}, "tag": "release-widget_1.0.1"},
                           {"files": {"A.java": "fix\n"}, "tag": "widget_1.0.2"}])
    github_alias(URL, src)
    osv = osv_rec([("PACKAGE", URL)], pkg="com.acme:widget")
    osv["affected"][0]["ranges"] = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "1.0.1"}]}]
    td = [c for c in resolve(write_adv(tmp_path, osv), cache, {})["candidates"] if c["source"] == "tag_diff"]
    assert td and td[0]["range"] == {"from": shas[1], "to": shas[2]}


def test_artifact_pool_not_narrowed_to_a_prerelease(tmp_path, make_repo, github_alias, cache):
    src, shas = make_repo([{"files": {"A.java": "a\n"}, "tag": "widget_1.0.1-rc1"},
                           {"files": {"A.java": "b\n"}, "tag": "release-widget_1.0.1"},
                           {"files": {"A.java": "fix\n"}, "tag": "widget_1.0.2"}])
    github_alias(URL, src)
    osv = osv_rec([("PACKAGE", URL)], pkg="com.acme:widget")
    osv["affected"][0]["ranges"] = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "1.0.1"}]}]
    td = [c for c in resolve(write_adv(tmp_path, osv), cache, {})["candidates"] if c["source"] == "tag_diff"]
    assert td and td[0]["range"] == {"from": shas[1], "to": shas[2]}


def test_siblings_after_all_own_repos():
    from osvtool.repositories.canon import Canon
    from osvtool.resolution.resolve import selected_repos
    osv = osv_rec([("PACKAGE", "https://github.com/apache/tomcat"),
                   ("FIX", "https://github.com/apache/tomcat-native/commit/" + "a" * 40)])
    got = [u for u, _ in selected_repos(osv, {}, Canon())]
    assert got == ["https://github.com/apache/tomcat", "https://github.com/apache/tomcat-native",
                   "https://github.com/apache/tomcat80", "https://github.com/apache/tomcat55"]


def test_imported_link_outside_selected_repos_is_dropped(tmp_path):
    from osvtool.repositories.canon import Canon
    from osvtool.resolution.resolve import prune_extra_refs
    osv = osv_rec([("PACKAGE", URL)])
    osv["references"] += [{"type": "FIX", "url": "https://github.com/kubernetes/kubernetes/pull/1", "source": "glad"},
                          {"type": "FIX", "url": f"{URL}/commit/{'a' * 40}", "source": "pkb"},
                          {"type": "WEB", "url": "https://issues.apache.org/jira/browse/X-1", "source": "nvd"}]
    urls = [r["url"] for r in prune_extra_refs(osv, [(URL, "package_ref")], Canon())["references"]]
    assert "https://github.com/kubernetes/kubernetes/pull/1" not in urls and len(urls) == 3


def test_disconnected_history_prefers_pre_release_of_fixed_version(tmp_path, make_repo, github_alias, cache, git):
    src, shas = make_repo([{"files": {"A.java": "beta\n"}, "tag": "kylin-5.0.0-beta"},
                           {"files": {"A.java": "fix\n"}, "tag": "kylin-5.0.0"}])
    # an older line imported separately: a root commit with no shared history
    git(src, "checkout", "-q", "--orphan", "old")
    (src / "A.java").write_text("old\n")
    git(src, "add", "A.java")
    import os
    import subprocess
    subprocess.run(["git", "-C", str(src), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "old"], check=True,
                   env={**os.environ, "GIT_AUTHOR_DATE": "2000-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2000-01-01T00:00:00Z"})
    git(src, "tag", "kylin-4.0.5")
    github_alias(URL, src)
    osv = osv_rec([("PACKAGE", URL)], pkg="org.apache.kylin:kylin",
                  events=[[{"introduced": "0"}, {"fixed": "5.0.0"}]])
    out = resolve(write_adv(tmp_path, osv), cache, {})
    td = [c for c in out["candidates"] if c["source"] == "tag_diff"]
    assert td, (out["status_hint"], out.get("reason"), [(c["source"], c.get("message"), c.get("error")) for c in out["candidates"]], git(src, "tag"))
    assert td[0]["range"] == {"from": shas[0], "to": shas[1]} and "pre-release" in td[0]["message"]


def test_commit_link_found_in_same_name_repo_of_another_owner(tmp_path, make_repo, github_alias, cache):
    src, shas = make_repo([{"files": {"A.java": "a\n"}}, {"files": {"A.java": "fix\n"}}])
    old, _ = make_repo([{"files": {"B.java": "b\n"}}])
    github_alias("https://github.com/new/proj", src)
    github_alias("https://github.com/old/proj", old)
    osv = osv_rec([("PACKAGE", "https://github.com/new/proj")])
    osv["references"].append({"type": "FIX", "url": f"https://github.com/old/proj/commit/{shas[1]}"})
    c = [x for x in resolve(write_adv(tmp_path, osv), cache, {})["candidates"] if x["source"] == "commit_ref"]
    assert c and c[0]["commit"] == shas[1] and not c[0].get("error") and c[0]["repo"] == "https://github.com/new/proj"


def test_same_name_fallback_needs_full_sha_and_covers_unavailable_repo(tmp_path, make_repo, github_alias, cache):
    from osvtool.repositories.canon import Canon
    src, shas = make_repo([{"files": {"A.java": "a\n"}}, {"files": {"A.java": "fix\n"}}])
    github_alias("https://github.com/new/proj", src)
    canon = Canon({"https://github.com/old/proj": {"status": "gone"}})
    osv = osv_rec([("PACKAGE", "https://github.com/new/proj")])
    osv["references"] += [{"type": "FIX", "url": f"https://github.com/old/proj/commit/{shas[1]}"},
                          {"type": "FIX", "url": f"https://github.com/old/proj/commit/{shas[0][:8]}"}]
    c = {x["url"]: x for x in resolve(write_adv(tmp_path, osv), cache, {}, canon)["candidates"]
         if x["source"] == "commit_ref"}
    full, short = c[f"https://github.com/old/proj/commit/{shas[1]}"], c[f"https://github.com/old/proj/commit/{shas[0][:8]}"]
    assert full["commit"] == shas[1] and not full.get("error")
    assert short.get("error") and not short.get("commit")


def test_i5_dead_repo_with_commit_link_is_resolve_error(tmp_path, make_advisory, github_alias):
    github_alias(URL, tmp_path / "nope")
    d = make_advisory([{"type": "WEB", "url": f"{URL}/commit/{'a' * 40}"}])
    out = resolve(d, RepoCache(tmp_path / "repos"), {})
    assert out["status_hint"] == "resolve_error"
