"""Classify advisory reference URLs (untrusted input; never raises)."""
from __future__ import annotations

import re
from dataclasses import dataclass

MAX_URL_LEN = 4096  # longer strings are not real reference URLs; bounds regex work

# Lookahead: an over-long hex run (41+) is not a SHA, so the rule must not match a prefix.
HEX = r"([0-9a-f]{7,40})(?![0-9a-f])"
_GH = r"^https?://(?:www\.)?github\.com/"
_OWNER_REPO = r"([^/]+)/([^/#?]+)"

# GitHub path segments that are not owners.
NON_REPO_OWNERS = frozenset({
    "advisories", "orgs", "search", "user-attachments", "sponsors", "settings",
    "topics", "marketplace", "features", "about",
})

# Repos that never hold the package's code (lowercase, host/owner[/name]).
# An entry also covers everything below it (so "github.com/nvd" covers all nvd repos).
DENYLIST: frozenset[str] = frozenset({
    "git.gnome.org",  # retired (redirect loop); its repos live on gitlab.gnome.org
    "github.com/github/advisory-database",
    "github.com/pypa/advisory-database",
    "github.com/rubysec/ruby-advisory-db",
    "github.com/cveproject/cvelist",
    "github.com/cveproject/cvelistv5",
    "github.com/nvd",
    "github.com/advisories",
    "github.com/github/advisory-review",  # GitHub's private advisory review repo
    "github.com/google/security-research",  # third-party disclosures
    "github.com/jlleitschuh/security-research",
    "github.com/jenkins-infra/update-center2",
    "github.com/victims/victims-cve-db",
    "github.com/github/securitylab",
    "cgit.freebsd.org",  # FreeBSD ports tree: packaging updates, huge, never the fix
})


@dataclass(frozen=True)
class RefLink:
    kind: str
    host: str
    repo: str | None
    sha: str | None
    number: int | None
    svn_rev: int | None
    compare: str | None
    url: str


def _strip_git(name: str) -> str:
    return name[:-4] if name.lower().endswith(".git") else name


def _gh_repo(owner: str, name: str) -> str | None:
    if owner.lower() in NON_REPO_OWNERS:
        return None
    name = _strip_git(name)
    if not owner or not name:
        return None
    return f"https://github.com/{owner}/{name}"


def _site_repo(host: str, path: str) -> str | None:
    path = "/".join(p for p in path.strip("/").split("/") if p)
    path = _strip_git(path)
    return f"https://{host.lower()}/{path}" if path else None


# (name, kind, regex). First match wins; handlers below build the RefLink fields.
_RULES: list[tuple[str, str, re.Pattern[str]]] = [
    (n, k, re.compile(rx, re.I)) for n, k, rx in [
        ("gh_pr_commit", "commit", _GH + _OWNER_REPO + r"/pull/(\d+)/commits?/" + HEX),
        ("gh_commit", "commit", _GH + _OWNER_REPO + r"/commits?/" + HEX + r"(?:[/#?.]|$)"),
        ("gh_pull", "pull", _GH + _OWNER_REPO + r"/pulls?/(\d+)"),
        ("gh_compare", "compare", _GH + _OWNER_REPO + r"/compare/([^#?]+)"),
        ("gh_advisory_global", "advisory_global", _GH + r"advisories/"),
        ("gh_advisory_repo", "advisory_repo", _GH + _OWNER_REPO + r"/security/advisories/"),
        ("gh_release", "release", _GH + _OWNER_REPO + r"/(?:releases|tags)(?:/|$)"),
        ("gh_issue", "issue", _GH + _OWNER_REPO + r"/issues/(\d+)"),
        ("gh_blob_tree", "blob", _GH + _OWNER_REPO + r"/(?:blob|tree|raw)/"),
        ("gh_commits_list", "other", _GH + _OWNER_REPO + r"/commits/"),
        ("gh_repo", "repo", _GH + r"([^/]+)/([^/#?]+?)(?:\.git)?/?(?:[#?].*)?$"),
        ("gh_other", "other", _GH + _OWNER_REPO + r"/"),
        ("gitlab_commit", "commit", r"^https?://(gitlab\.[^/]+)/(.+?)/-/commits?/" + HEX),
        ("gitlab_mr", "pull", r"^https?://(gitlab\.[^/]+)/(.+?)/-/merge_requests/(\d+)"),
        ("bitbucket_commit", "commit", r"^https?://bitbucket\.org/([^/]+)/([^/]+)/commits?/" + HEX),
        ("bitbucket_pr", "pull", r"^https?://bitbucket\.org/([^/]+)/([^/]+)/pull-requests/(\d+)"),
        ("gitee_commit", "commit", r"^https?://gitee\.com/([^/]+)/([^/]+)/commit/" + HEX),
        ("gitee_pr", "pull", r"^https?://gitee\.com/([^/]+)/([^/]+)/pulls/(\d+)"),
        ("apache_git_commit", "commit",
         r"^https?://(?:gitbox|git-wip-us|git)\.apache\.org/repos/asf\?p=([^;&]+?)(?:\.git)?;(?:.*;)?h=" + HEX),
        ("apache_svn_rev", "svn_rev",
         r"^https?://svn\.apache\.org/(?:viewvc(?:/[^?#]*)?\?(?:.*&)?(?:revision|rev|pathrev)=r?(\d+)"
         r"|r/?(\d+)(?:[/?#]|$)|repos/asf/[^@?#]+@(\d+))"),
        ("gerrit_commit", "commit", r"^https?://([^/]*googlesource\.com)/(.+)/\+/" + HEX),
        ("cgit_commit", "commit", r"^https?://([^/]+)/(.*?)/commit/?\?id=" + HEX),
        ("gerrit_change", "other", r"^https?://[^/]*(?:gerrit|review)[^/]*/.*(?:/c/|#/c/)\d+"),
    ]
]


def _other(url: str) -> RefLink:
    return RefLink("other", "", None, None, None, None, None, url)


def _host_of(url: str) -> str:
    m = re.match(r"^https?://([^/?#]*)", url, re.I)
    return m.group(1).lower() if m else ""


def _build(name: str, kind: str, m: re.Match[str], url: str) -> RefLink:
    g = m.groups()
    host = _host_of(url)
    repo: str | None = None
    sha = number = svn_rev = compare = None
    if name.startswith("gh_"):
        host = "github.com"
        if name != "gh_advisory_global":
            repo = _gh_repo(g[0], g[1])
            if repo is None:
                return _other(url)
        if name == "gh_pr_commit":
            number, sha = int(g[2]), g[3]
        elif name == "gh_commit":
            sha = g[2]
        elif name in ("gh_pull", "gh_issue"):
            number = int(g[2])
        elif name == "gh_compare":
            compare = g[2]
    elif name == "gitlab_commit":
        repo, sha = _site_repo(g[0], g[1]), g[2]
    elif name == "gitlab_mr":
        repo, number = _site_repo(g[0], g[1]), int(g[2])
    elif name in ("bitbucket_commit", "gitee_commit"):
        repo, sha = _site_repo(host, f"{g[0]}/{g[1]}"), g[2]
    elif name in ("bitbucket_pr", "gitee_pr"):
        repo, number = _site_repo(host, f"{g[0]}/{g[1]}"), int(g[2])
    elif name == "apache_git_commit":
        project = g[0].strip("/")
        if not project or "/" in project:
            return _other(url)
        repo, sha = f"https://github.com/apache/{project}", g[1]
    elif name == "apache_svn_rev":
        svn_rev = int(next(x for x in g if x))
    elif name in ("gerrit_commit", "cgit_commit"):
        repo, sha = _site_repo(g[0], g[1]), g[2]
    return RefLink(kind, host, repo, sha, number, svn_rev, compare, url)


def classify(url: str) -> RefLink:
    """Classify a reference URL. Never raises."""
    try:
        if not isinstance(url, str):
            return _other("")
        s = url.strip()
        if not s or len(s) > MAX_URL_LEN:
            return _other(url)
        for name, kind, rx in _RULES:
            m = rx.match(s)
            if m:
                return _build(name, kind, m, url)
        return _other(url)
    except Exception:  # untrusted input: degrade to "other", never propagate
        return _other(url if isinstance(url, str) else "")


def is_denied_repo(repo: str) -> bool:
    """True if repo (URL or host/owner/name, any case) is on or under a denylist entry."""
    try:
        s = re.sub(r"^https?://(?:www\.)?", "", repo.strip().lower())
        s = s.split("#")[0].split("?")[0].rstrip("/")
        s = _strip_git(s).rstrip("/")
        parts = s.split("/")
        return any("/".join(parts[:i]) in DENYLIST for i in range(1, len(parts) + 1))
    except Exception:
        return False
