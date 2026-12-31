import pytest

from osvtool.repositories.urls import DENYLIST, RefLink, classify, is_denied_repo

SHA = "0123456789abcdef0123456789abcdef01234567"


def test_gh_commit_plain():
    r = classify(f"https://github.com/apache/tomcat/commit/{SHA}")
    assert (r.kind, r.host, r.repo, r.sha) == (
        "commit", "github.com", "https://github.com/apache/tomcat", SHA)


@pytest.mark.parametrize("suffix", ["#diff-abc123", "?w=1", ".patch", ".diff", "/", "/files"])
def test_gh_commit_suffix_stripped(suffix):
    assert classify(f"https://github.com/o/r/commit/{SHA}{suffix}").sha == SHA


def test_gh_commit_http_and_www_normalized():
    r = classify(f"http://www.GitHub.com/o/r/commit/{SHA}")
    assert r.repo == "https://github.com/o/r"
    assert r.host == "github.com"


def test_short_sha_kept():
    r = classify("https://github.com/o/r/commit/abc1234")
    assert (r.kind, r.sha) == ("commit", "abc1234")


def test_gh_pr_commit():
    r = classify(f"https://github.com/o/r/pull/12/commits/{SHA}")
    assert (r.kind, r.sha, r.number, r.repo) == ("commit", SHA, 12, "https://github.com/o/r")


def test_gh_pull():
    r = classify("https://github.com/o/r/pull/12")
    assert (r.kind, r.number, r.sha) == ("pull", 12, None)
    assert classify("https://github.com/o/r/pull/12/files").number == 12


def test_gh_compare():
    r = classify("https://github.com/o/r/compare/v1...v2")
    assert (r.kind, r.compare, r.repo) == ("compare", "v1...v2", "https://github.com/o/r")
    assert classify("https://github.com/o/r/compare/v1...v2#diff").compare == "v1...v2"


def test_gh_advisory_repo():
    r = classify("https://github.com/o/r/security/advisories/GHSA-aaaa-bbbb-cccc")
    assert (r.kind, r.repo) == ("advisory_repo", "https://github.com/o/r")


def test_gh_advisory_global():
    r = classify("https://github.com/advisories/GHSA-aaaa-bbbb-cccc")
    assert r.kind == "advisory_global"
    assert r.repo is None


def test_gh_release_issue_blob_repo():
    assert classify("https://github.com/o/r/releases/tag/v1").kind == "release"
    assert classify("https://github.com/o/r/tags").kind == "release"
    r = classify("https://github.com/o/r/issues/5")
    assert (r.kind, r.repo) == ("issue", "https://github.com/o/r")
    assert classify("https://github.com/o/r/blob/main/a.java").kind == "blob"
    assert classify("https://github.com/o/r/tree/main").kind == "blob"


def test_gh_repo_normalized():
    for u in ["https://github.com/o/r", "https://github.com/o/r/", "https://github.com/o/r.git",
              "https://github.com/o/r?tab=readme#x"]:
        r = classify(u)
        assert (r.kind, r.repo) == ("repo", "https://github.com/o/r"), u


def test_gh_commits_list_and_other_are_other():
    assert classify("https://github.com/o/r/commits/main").kind == "other"
    assert classify("https://github.com/o/r/wiki/Home").kind == "other"


def test_gh_non_repo_owner_excluded():
    r = classify("https://github.com/orgs/foo/people")
    assert r.kind == "other"
    assert r.repo is None
    assert classify("https://github.com/sponsors/foo").repo is None


def test_gitlab_commit_and_mr():
    r = classify(f"https://gitlab.com/grp/sub/proj/-/commit/{SHA}")
    assert (r.kind, r.repo, r.sha) == ("commit", "https://gitlab.com/grp/sub/proj", SHA)
    r = classify("https://gitlab.example.org/grp/proj/-/merge_requests/7")
    assert (r.kind, r.repo, r.number) == ("pull", "https://gitlab.example.org/grp/proj", 7)


def test_bitbucket():
    r = classify(f"https://bitbucket.org/o/r/commits/{SHA}")
    assert (r.kind, r.repo, r.sha) == ("commit", "https://bitbucket.org/o/r", SHA)
    r = classify("https://bitbucket.org/o/r/pull-requests/3")
    assert (r.kind, r.number) == ("pull", 3)


def test_gitee():
    r = classify(f"https://gitee.com/o/r/commit/{SHA}")
    assert (r.kind, r.repo, r.sha) == ("commit", "https://gitee.com/o/r", SHA)
    r = classify("https://gitee.com/o/r/pulls/9")
    assert (r.kind, r.number, r.repo) == ("pull", 9, "https://gitee.com/o/r")


def test_gitbox():
    r = classify(f"https://gitbox.apache.org/repos/asf?p=commons-text.git;h={SHA}")
    assert (r.kind, r.repo, r.sha) == ("commit", "https://github.com/apache/commons-text", SHA)
    r = classify(f"https://git-wip-us.apache.org/repos/asf?p=tomcat.git;a=commit;h={SHA}")
    assert (r.repo, r.sha) == ("https://github.com/apache/tomcat", SHA)


def test_svn_rev():
    r = classify("https://svn.apache.org/viewvc?view=revision&revision=1234")
    assert (r.kind, r.svn_rev, r.repo) == ("svn_rev", 1234, None)
    assert classify("http://svn.apache.org/r/1234").svn_rev == 1234


def test_googlesource_and_cgit():
    r = classify(f"https://android.googlesource.com/platform/frameworks/base/+/{SHA}")
    assert (r.kind, r.sha, r.repo) == (
        "commit", SHA, "https://android.googlesource.com/platform/frameworks/base")
    r = classify(f"https://git.eclipse.org/c/jetty/jetty.project.git/commit/?id={SHA}")
    assert (r.kind, r.sha) == ("commit", SHA)
    assert r.repo == "https://git.eclipse.org/c/jetty/jetty.project"


def test_gerrit_change_is_other():
    assert classify("https://gerrit.example.org/r/c/proj/+/123").kind == "other"


def test_url_kept_and_frozen():
    u = f"https://github.com/o/r/commit/{SHA}?w=1"
    r = classify(u)
    assert r.url == u
    with pytest.raises(Exception):
        r.kind = "x"  # type: ignore[misc]


@pytest.mark.parametrize("bad", [
    "ttps://x", "scm:git:git://github.com/o/r.git", "owner/repo",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "", "   ", "https://", "https://github.com",
    "https://github.com/", "http://[::1", "https://example.com/page",
    "https://github.com/o/r/pull/" + "9" * 6000, "\x00\n", "https://github.com/" + "a/" * 5000,
])
def test_malformed_is_other(bad):
    r = classify(bad)
    assert isinstance(r, RefLink)
    assert r.kind == "other"
    assert r.repo is None


@pytest.mark.parametrize("bad", [None, 5, b"x", ["a"]])
def test_non_str_no_raise(bad):
    assert classify(bad).kind == "other"  # type: ignore[arg-type]


@pytest.mark.parametrize("repo", [
    "https://github.com/github/advisory-database",
    "https://github.com/GitHub/Advisory-Database",
    "https://github.com/pypa/advisory-database",
    "https://github.com/rubysec/ruby-advisory-db",
    "https://github.com/cveproject/cvelist",
    "https://github.com/CVEProject/cvelistV5",
    "https://github.com/nvd/anything",
    "https://github.com/advisories/x",
    "https://github.com/pypa/advisory-database.git",
    "https://github.com/pypa/advisory-database/",
])
def test_denied(repo):
    assert is_denied_repo(repo)


def test_not_denied():
    assert not is_denied_repo("https://github.com/apache/tomcat")
    assert not is_denied_repo("")
    assert not is_denied_repo("https://github.com/nvdfoo/x")


def test_denylist_type():
    assert isinstance(DENYLIST, frozenset)
    assert "github.com/pypa/advisory-database" in DENYLIST


LONG = "0123456789abcdef" * 4  # 64 hex, over-long


@pytest.mark.parametrize("url", [
    f"https://github.com/o/r/commit/{LONG}",
    f"https://github.com/o/r/commit/{SHA}0",
    f"https://gitlab.com/g/p/-/commit/{LONG}",
    f"https://bitbucket.org/o/r/commits/{LONG}",
    f"https://gitee.com/o/r/commit/{LONG}",
    f"https://gitbox.apache.org/repos/asf?p=x.git;h={LONG}",
    f"https://android.googlesource.com/p/q/+/{LONG}",
    f"https://git.eclipse.org/c/p/q.git/commit/?id={LONG}",
])
def test_overlong_sha_is_other(url):
    r = classify(url)
    assert r.kind == "other"
    assert r.sha is None


def test_overlong_sha_in_pr_commit_url_falls_back_to_pull():
    r = classify(f"https://github.com/o/r/pull/1/commits/{LONG}")
    assert (r.kind, r.number, r.sha) == ("pull", 1, None)


def test_svn_rev_shapes():
    for u, rev in [("http://svn.apache.org/viewvc?rev=1834207&view=rev", 1834207),
                   ("http://svn.apache.org/viewvc?view=rev&rev=55", 55),
                   ("http://svn.apache.org/viewvc?view=revision&revision=r1596537", 1596537),
                   ("http://svn.apache.org/r1834207", 1834207),
                   ("https://svn.apache.org/repos/asf/poi/trunk@1755000", 1755000),
                   ("http://svn.apache.org/viewvc/tomcat/tc7.0.x/trunk/x.xml?r1=1&r2=2&pathrev=77", 77)]:
        assert (classify(u).kind, classify(u).svn_rev) == ("svn_rev", rev), u
    assert classify("http://svn.apache.org/repos/asf/xmlgraphics/batik/trunk").kind == "other"


def test_retired_gnome_cgit_is_denied():
    from osvtool.repositories.urls import is_denied_repo
    assert is_denied_repo("https://git.gnome.org/cgit/xmlsec")
    assert not is_denied_repo("https://gitlab.gnome.org/Archive/xmlsec")
