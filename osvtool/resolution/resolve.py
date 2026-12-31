"""Stage 2a: find candidate fix commits/ranges for one advisory and write candidates.json.

Deterministic: no LLM. Strategy order (spec §Step 1): commit links, Apache SVN revisions,
Jenkins vHASH versions, PR/MR links, compare links, log grep for ids, tag diff (+ tag log).
Running the candidate diffs also hydrates the blobless clone, so `osvtool inspect` can later
read everything with GIT_NO_LAZY_FETCH=1.
"""
from __future__ import annotations

import dataclasses
import json
import re
from collections import Counter
from pathlib import Path
from urllib.parse import unquote

from osvtool import PIPELINE_VERSION, paths
from osvtool.repositories.canon import Canon
from osvtool.resolution.candidates import can_follow, own_ends, usable
from osvtool.extraction.diffs import parse as parse_diff
from osvtool.extraction.filekind import file_kind, is_test, language
from osvtool.repositories.gitrepo import EMPTY_TREE, GitError, Repo, RepoCache
from osvtool.jsonio import write_json_atomic
from osvtool.repositories.repomap import SIBLINGS, maven_packages, select_repos
from osvtool.repositories.urls import classify, is_denied_repo
from osvtool.resolution.versions import match_tag, next_tag_after, next_tag_in_line, prev_tag_before, vhash

MAX_FILES = 2000
MAX_MESSAGE = 2048
MAX_LOG_GREP = 10
MAX_TAG_LOG = 10
MAX_GROUP_PAIRS = 100  # bound on group hydration diffs per advisory
MAX_GROUP_CHECKS = 600  # bound per repo on ancestry checks for them (35 hadoop candidates: 1190 pairs)
_CLOCK_SKEW = 86400
TAG_LOG_RE = re.compile(
    r"(?i)secur|cve-|ghsa-|vulnerab|xss|xxe|injection|travers|deserializ|sanitiz|escap|csrf|ssrf|redos"
    r"|xmlinputfactory|documentbuilderfactory|saxparserfactory|transformerfactory|external.entit|\bdtd"
    r"|harden|timing.attack|constant.time|time.constant|bypass|smuggl|samesite|hijack|spoof|vuln"
    r"|authoriz|authenticat|access.control|access.check|permission.check|privilege|allow.?list|white.?list"
    r"|deny.?list|black.?list|untrusted|malicious|\bdos\b|denial.of.service|\bssti\b|\brce\b"
    r"|注入|漏洞|越权|安全")
# weaker hints (+1): ordinary words fixes are often titled with
_WEAK_RE = re.compile(r"(?i)validat|restrict|forbid|reject|overflow|out.?of.?memory|\boom\b|limit|\bcheck"
                      r"|\bsafe|\bverif|password|secret|token|credential|cookie|session|encrypt|\bhmac\b"
                      r"|path|redirect|upload|filename|\bmask|\bleak|expos|sensitive|unsafe|whitelist")
_DOC_PATH_RE = re.compile(r"(?i)(^|/)(docs?|documentation|site|images?|changes?)/|\.(md|adoc|rst|txt|html?|png|svg|jpg)$"
                          r"|(^|/)(CHANGES|CHANGELOG|NEWS|README|RELEASE[-_]NOTES)")
# identifiers an advisory names (HttpProxyHandler, XmlInputFactory, JDBCMultiDatasourceParser.scala)
_IDENT_RE = re.compile(r"\b(?:[A-Z][a-z0-9]+(?:[A-Z][A-Za-z0-9]*)+|[A-Za-z_][\w-]*\.(?:java|kt|scala|groovy|jsp|xml|js|py)"
                       r"|[a-z][a-z0-9]+(?:_[a-z0-9]+)+|[a-z][a-z0-9]{1,20}[A-Z][A-Za-z0-9]{2,})\b")  # id_token_hint, fileUrl
_GENERIC_TERMS = {"config", "index", "main", "build", "settings", "default", "javascript", "github", "gitlab",
                  "outofmemoryerror", "nullpointerexception", "pom", "readme", "changelog", "string", "object",
                  "typescript", "java", "jenkins", "maven", "gradle", "apache", "spring", "springboot", "linkedin",
                  "powershell", "openssl", "openjdk", "javadoc", "jsonobject", "jsonarray", "hashmap"}
_TEST_SUBJ_RE = re.compile(r"(?i)\btests?\b|\btest[A-Z]|\bjavadoc\b|^\[docs?\]")
# subjects that match TAG_LOG_RE by accident: release automation, merges of security branches,
# component names (portal-security, Content-Security-Policy, SECURITY.md)
_TAG_LOG_NOISE = re.compile(
    r"(?i)^(?:release apps|artifact:ignore|\[maven-release-plugin\]|prepare (?:for )?(?:next )?release"
    r"|bump |update dependency|merge (?:branch|pull request|remote))|portal-security|security\.md"
    r"|content-security-policy|security-stable")
_JIRA_RE = re.compile(r"/browse/([A-Z][A-Z0-9_]+-\d+)")
_SECURITY_RE = re.compile(r"\bSECURITY-\d+\b")
# issue-tracker keys named in the advisory text (SOLR-14561, LPE-17403, ATLAS-1402)
_KEY_RE = re.compile(r"\b([A-Z][A-Z0-9]{1,15}-\d{2,7})\b")
_NOT_KEYS = {"X86", "AMD", "ARM", "WIN", "JDK", "JRE", "JVM", "ANSI", "IEEE", "NIST", "FIPS", "SHA1",
             "LDAP", "SAML", "HTML", "OWASP", "CVE", "GHSA", "CWE", "CAPEC", "SHA", "AES", "UTF", "ISO", "RFC", "TLS", "SSL", "HTTP",
             "HTTPS", "JSR", "JEP", "CVSS", "OSVDB", "BID", "DSA", "DLA", "RHSA", "RHBA", "USN", "ECMA",
             "IEC", "PKCS", "MD", "RSA", "EC", "X", "TCP", "UDP", "SECURITY", "PYSEC", "GO", "RUSTSEC",
             "OSV", "SNYK", "ZDI", "ICSA", "NTAP", "GLSA", "ALAS", "MFSA", "VU", "JVNDB", "JVN", "CERT"}
_VERSION_LINE_RE = re.compile(r"^(\d+)\.(\d+)")


class _Repos:
    """Lazily clone repos; remember per-URL errors for the `repos` list."""

    def __init__(self, cache: RepoCache, selected: list[tuple[str, str]], canon: Canon | None = None):
        self.cache = cache
        self.canon = canon or Canon()
        self.entries = [{"url": u, "source": s, "error": None} for u, s in selected]
        self._repos: dict[str, Repo | None] = {}

    def get(self, url: str) -> Repo | None:
        key = url.lower()
        if key not in self._repos and self.canon.unavailable(url):
            self._repos[key] = None
            self._note_error(url, _GONE + " (GitHub API)")
        if key not in self._repos:
            try:
                self._repos[key] = self.cache.ensure(url)
            except GitError as e:
                self._repos[key] = None
                self._note_error(url, str(e))
        return self._repos[key]

    def have(self, url: str) -> bool:
        """Repo already selected for this advisory or already cloned (used for fork roots)."""
        k = url.lower().rstrip("/")
        return (any(e["url"].lower().rstrip("/") == k for e in self.entries)
                or self.cache.existing(url) is not None)

    def _note_error(self, url: str, err: str) -> None:
        for e in self.entries:
            if e["url"].lower() == url.lower():
                e["error"] = err[-2048:]
                return
        self.entries.append({"url": url, "source": "link_only", "error": err[-2048:]})

    def primary(self) -> tuple[str, Repo] | None:
        """First selected repo that clones successfully."""
        for e in self.entries:
            r = self.get(e["url"])
            if r is not None:
                return e["url"], r
        return None


_GONE = "repository gone or private"
_PRE_TAG_RE = re.compile(r"(?i)[-._]?(?:rc|alpha|beta|m|cr|pre)[-._]?\d*$")
_FIX_LINK_KINDS = {"commit", "pull", "compare", "svn_rev"}


def with_extra_refs(osv: dict, adv_dir: Path) -> dict:
    """The advisory with fix links from `extra_refs.json` (other databases: SAP Project KB, NVD,
    GitLab advisories) added to its references. Only commit, PR, compare, SVN and issue links, and
    tracker pages naming a key log_grep searches (Jira, Jenkins SECURITY-), are taken: other web
    pages would steer repo selection without pointing at a fix. Each added reference
    keeps its `source`, which the candidate built from it records in its note."""
    p = Path(adv_dir) / "extra_refs.json"
    try:
        extra = json.loads(p.read_bytes()) if p.exists() else []
    except (OSError, ValueError):
        return osv
    refs = [r for r in osv.get("references") or [] if isinstance(r, dict)]
    have = {(r.get("url") or "").rstrip("/").lower() for r in refs}
    add = []
    for r in extra if isinstance(extra, list) else []:
        url = (r or {}).get("url") if isinstance(r, dict) else None
        if not isinstance(url, str) or url.rstrip("/").lower() in have:
            continue
        # issue-tracker links name keys that log_grep searches (STORM-269, SECURITY-1547)
        keys = _JIRA_RE.findall(unquote(url)) + _SECURITY_RE.findall(unquote(url))
        if classify(url).kind not in _FIX_LINK_KINDS | {"issue"} and not keys:
            continue
        have.add(url.rstrip("/").lower())
        add.append({"type": "FIX", "url": url, "source": str(r.get("source") or "extra")})
    return {**osv, "references": refs + add} if add else osv


def prune_extra_refs(osv: dict, selected: list[tuple[str, str]], canon: Canon) -> dict:
    """The advisory without imported references (with a `source`) that name a repo outside
    `selected` (or a fork of one): select_repos already decided those repos are not this
    package's, so their links must neither be cloned nor become candidates."""
    keep = {u.lower().rstrip("/") for u, _ in selected}
    def ok(r):
        if not isinstance(r, dict) or not r.get("source"):
            return True
        repo = classify(r.get("url") or "").repo
        if not repo:
            return True  # tracker pages (Jira, SECURITY-): keys only
        return any(x and canon.url(x).lower().rstrip("/") in keep for x in (repo, canon.fork_of(repo)))
    refs = osv.get("references") or []
    kept = [r for r in refs if ok(r)]
    return osv if len(kept) == len(refs) else {**osv, "references": kept}


def _extra_source(osv: dict) -> dict[str, str]:
    return {r["url"]: r["source"] for r in osv.get("references") or [] if isinstance(r, dict) and r.get("source")}


def _raw(source, repo, *, commit=None, rng=None, url=None, version_line=None, error=None,
         note=None) -> dict:
    return {"source": source, "repo": repo, "commit": commit, "range": rng, "url": url,
            "version_line": version_line, "error": error, "note": note}


def _fix_events(osv: dict) -> list[tuple[str, dict]]:
    """(package name, events dict) per Maven affected range."""
    out = []
    for a in osv.get("affected") or []:
        pkg = (a or {}).get("package") or {}
        if pkg.get("ecosystem") != "Maven":
            continue
        for r in a.get("ranges") or []:
            ev = {}
            for e in r.get("events") or []:
                for k, v in (e or {}).items():
                    if isinstance(v, str):
                        ev.setdefault(k, v)
            out.append((pkg.get("name", ""), ev))
    return out


def _version_line(v: str) -> str | None:
    m = _VERSION_LINE_RE.match(v or "")
    return f"{m.group(1)}.{m.group(2)}.x" if m else None


def _links(osv: dict, canon: Canon) -> list:
    """Classified references, denied repos dropped, renamed repos at their current URL."""
    links = [classify((r or {}).get("url", "")) for r in osv.get("references") or [] if isinstance(r, dict)]
    return [dataclasses.replace(lk, repo=canon.url(lk.repo)) if lk.repo else lk
            for lk in links if not (lk.repo and is_denied_repo(lk.repo))]


def _fork_commit(repos: _Repos, root: str, lk) -> dict | None:
    """Commit link into a fork, resolved in the fork network's root clone (fetching just that
    commit from the fork if needed). None: fall back to cloning the fork itself."""
    repo = repos.get(root)
    if repo is None:
        return None
    try:
        sha = repo.expand_sha(lk.sha)
        if sha is None and repo.fetch_commit(lk.sha.lower(), remote=lk.repo):
            sha = repo.expand_sha(lk.sha)
    except GitError:
        return None
    if sha is None:
        return None
    return _raw("commit_ref", root, commit=sha, url=lk.url, note=f"via fork {lk.repo}")


def _strategy_links(osv: dict, repos: _Repos, canon: Canon) -> list[dict]:
    raws: list[dict] = []
    links = _links(osv, canon)
    have = repos.have

    # 1. commit links
    for lk in links:
        if lk.kind != "commit" or not lk.repo or not lk.sha:
            continue
        root = use_root(canon, lk.repo, have)
        raw = _fork_commit(repos, root, lk) if root else None
        if raw:
            raws.append(raw)
            continue
        repo = repos.get(lk.repo)
        sha = _find_commit(repo, lk.sha) if repo else None
        repo_url = lk.repo
        # the same project under another owner it moved to (javaserverfaces/mojarra links, history
        # in eclipse-ee4j/mojarra); only a full SHA, which cannot name another project's commit
        if sha is None and re.fullmatch(r"[0-9a-fA-F]{40}", lk.sha):
            for alt in _same_name_repos(repos, lk.repo):
                if (alt_repo := repos.get(alt)) and (sha := _find_commit(alt_repo, lk.sha)):
                    repo_url = alt
                    break
        if sha is None and repo is None:
            raws.append(_raw("commit_ref", lk.repo, url=lk.url, error="repo unavailable"))
            continue
        raws.append(_raw("commit_ref", repo_url, commit=sha, url=lk.url,
                         error=None if sha else f"commit {lk.sha} not found or ambiguous"))

    # 2. Apache SVN revisions, resolved in an apache GitHub mirror
    svn = [lk for lk in links if lk.kind == "svn_rev" and lk.svn_rev]
    if svn:
        mirrors = [e["url"] for e in repos.entries if e["url"].lower().startswith("https://github.com/apache/")]
        for lk in svn:
            found = None
            for m in mirrors:
                repo = repos.get(m)
                if repo is None:
                    continue
                out = repo.run("log", "--all", "-E", "--format=%H", "-n", "1",
                               f"--grep=git-svn-id: .*@{int(lk.svn_rev)} ", lazy_fetch=False)
                sha = out.decode().strip()
                if sha:
                    found = (m, sha)
                    break
            raws.append(_raw("svn", found[0] if found else None, commit=found[1] if found else None,
                             url=lk.url, error=None if found else f"svn r{lk.svn_rev} not found in mirrors"))

    # 3. Jenkins vHASH fixed versions
    for _name, ev in _fix_events(osv):
        h = vhash(ev.get("fixed", ""))
        if not h:
            continue
        prim = repos.primary()
        if prim is None:
            continue
        url, repo = prim
        sha = repo.expand_sha(h)
        raws.append(_raw("vhash", url, commit=sha, version_line=_version_line(ev["fixed"]),
                         error=None if sha else f"vhash {h} not found"))

    # 4. PR / MR links
    for lk in links:
        if lk.kind != "pull" or not lk.repo or not lk.number:
            continue
        root = use_root(canon, lk.repo, have)
        rrepo = repos.get(root) if root else None
        if rrepo is not None:  # PR of a fork: fetch its head from the fork into the root clone
            raw = _pr_candidate(rrepo, lk, remote=lk.repo, repo_url=root)
            if not raw["error"]:
                raws.append(raw)
                continue
        repo = repos.get(lk.repo)
        if repo is None:
            raws.append(_raw("pr", lk.repo, url=lk.url, error="repo unavailable"))
            continue
        raws.append(_pr_candidate(repo, lk))

    # 5. compare links
    for lk in links:
        if lk.kind != "compare" or not lk.repo or not lk.compare:
            continue
        repo = repos.get(lk.repo)
        if repo is None:
            continue
        raws.append(_compare_candidate(repo, lk))
    return raws


def _pr_ref(link) -> str | None:
    if link.host == "github.com":
        return f"refs/pull/{link.number}/head"
    if link.host.startswith("gitlab."):
        return f"refs/merge-requests/{link.number}/head"
    return None


def _pr_candidate(repo: Repo, link, remote: str | None = None, repo_url: str | None = None) -> dict:
    """PR candidate in `repo`. With `remote` (the fork the PR lives in) the PR head is fetched
    from there into `repo` (the fork network's root, `repo_url`)."""
    url = repo_url or link.repo
    note = f"via fork {remote}" if remote else None
    ref = _pr_ref(link)
    if ref is None:
        return _raw("pr", url, note=note, url=link.url, error=f"no fetchable PR ref for {link.host}")
    try:
        head = repo.fetch_ref(ref, remote=remote)
    except GitError as e:
        return _raw("pr", url, note=note, url=link.url, error=f"fetch failed: {str(e)[-500:]}")
    if head is None:
        return _raw("pr", url, note=note, url=link.url, error=f"{ref} not found")
    default = repo.default_branch()
    marker = f"(#{link.number})"
    # the merge or squash commit: on the default branch, else on any branch (backport PRs
    # target maintenance branches such as camel-4.18.x)
    for scope in ([default], ["--branches"]):
        log = repo.run("log", *scope, "--format=%H%x09%P%x09%s", "-n", "300000", lazy_fetch=False)
        for line in log.decode("utf-8", "replace").splitlines():
            sha, parents, subject = (line.split("\t", 2) + ["", ""])[:3]
            ps = parents.split()
            if ((len(ps) >= 2 and ps[1] == head) or marker in subject) and not repo.empty_commit(sha):
                return _raw("pr", url, note=note, commit=sha, url=link.url)
    if repo.merge_base(default, head) == head:  # rebased / fast-forwarded: the head is on the branch
        return _raw("pr", url, note=(note or "") + " PR head is on the default branch (rebase merge)",
                    commit=head, url=link.url)
    base = _closest_base(repo, head, default)
    if base is None:
        return _raw("pr", url, note=note, url=link.url, error="no merge base with any branch")
    return _raw("pr", url, note=note, rng={"from": base, "to": head}, url=link.url)


def _closest_base(repo: Repo, head: str, default: str) -> str | None:
    """Merge base of an unmerged PR head with the branches it forked from: the first parent of
    the oldest commit no other branch has (branches that already contain the head, its own, do
    not count). One rev-list, not a merge-base per branch (opennms has 1200 branches)."""
    try:
        refs = repo._text("for-each-ref", "--format=%(refname)", "refs/heads", lazy_fetch=False).split()
        own = set(repo._text("for-each-ref", "--format=%(refname)", "--contains", head, "refs/heads",
                             lazy_fetch=False).split())
        others = [r for r in refs if r not in own]
        if not others:
            return None
        stdin = "\n".join([head] + [f"^{r}" for r in others]) + "\n"
        pr_only = repo._text("rev-list", "--topo-order", "--reverse", "--stdin", input=stdin.encode(),
                             lazy_fetch=False).split()
        if not pr_only:
            return None
        return repo.parent(pr_only[0])
    except GitError:
        return None


def _compare_candidate(repo: Repo, link) -> dict:
    spec = link.compare
    three = "..." in spec
    a, _, b = spec.partition("..." if three else "..")
    try:
        ra, rb = repo.commit_of(a), repo.commit_of(b)
    except GitError as e:
        return _raw("compare", link.repo, url=link.url, error=f"cannot resolve {spec}: {str(e)[-300:]}")
    frm = repo.merge_base(ra, rb) if three else ra
    return _raw("compare", link.repo, rng={"from": frm or ra, "to": rb}, url=link.url)


def _grep_ids(osv: dict) -> list[str]:
    ids = [osv.get("id", "")] + [a for a in osv.get("aliases") or [] if isinstance(a, str)]
    text = (osv.get("details") or "") + " " + (osv.get("summary") or "")
    ids += _SECURITY_RE.findall(text)
    for r in osv.get("references") or []:
        url = unquote((r or {}).get("url", "") if isinstance(r, dict) else "")
        ids += _JIRA_RE.findall(url)
        ids += _SECURITY_RE.findall(url)  # jenkins.io/security/advisory/...#SECURITY-2855%20(2)
    ids += [k for k in _KEY_RE.findall(text) if k.split("-")[0] not in _NOT_KEYS]
    out = []
    for i in ids:
        if i and len(i) >= 6 and i not in out:
            out.append(i)
    return out


def _strategy_history(osv: dict, repos: _Repos, max_repos: int = 3) -> list[dict]:
    """History strategies in the primary repo; if it has no release range for the advisory, also
    in the next selected repos (apache/lucene-solr after apache/solr for Solr 8.x)."""
    prim = repos.primary()
    if prim is None:
        return []
    # repos only imported links name serve their fix links, not release history, unless the
    # advisory has no repo of its own
    own = [e for e in repos.entries if e.get("source") not in ("extra_ref", "link_only")]
    if own and prim[0] not in {e["url"] for e in own}:
        prim = next(((e["url"], r) for e in own if not e["error"] and (r := repos.get(e["url"])) is not None), None)
        if prim is None:
            return []
    order = [prim[0]] + [e["url"] for e in (own or repos.entries) if not e["error"] and e["url"] != prim[0]]
    raws: list[dict] = []
    lines = {_version_line(ev.get("fixed") or ev.get("last_affected", "")) for _, ev in _fix_events(osv)}
    done: set = set()
    for url in order[:max_repos]:
        repo = prim[1] if url == prim[0] else repos.get(url)
        if repo is None:
            continue
        got = _history_in(osv, repos, url, repo, raws, done)
        raws += got
        done |= {r["version_line"] for r in got if r["source"] == "tag_diff"}
        # go on only for version lines no repo had (tomcat 8.0.x lives in apache/tomcat80)
        if not _fix_events(osv) or (done and lines <= done):
            break
    return raws


def _history_in(osv: dict, repos: _Repos, url: str, repo: Repo, before: list[dict],
                done_lines: set = frozenset()) -> list[dict]:
    raws: list[dict] = []
    # 6a. log grep for advisory ids
    ids = _grep_ids(osv)
    seen = {r["commit"] for r in before if r["commit"]}
    # whole keys only: STORM-269 is not STORM-2690
    pats = [rf"(^|[^A-Za-z0-9]){_ere(i)}([^0-9A-Za-z]|$)" for i in ids]
    hits = [sha for sha in repo.log_grep(pats, limit=10 * MAX_LOG_GREP, regex=True) if sha not in seen]
    if len(hits) > MAX_LOG_GREP:  # newest are follow-ups and backports; the fix is often the oldest
        half = MAX_LOG_GREP // 2
        hits = hits[:half] + hits[::-1][:MAX_LOG_GREP] if len(hits) > 2 * half else hits
        hits = list(dict.fromkeys(hits))
    hits = [sha for sha in hits if not repo.empty_commit(sha)]
    for sha in hits[:MAX_LOG_GREP]:
        raws.append(_raw("log_grep", url, commit=sha))
    # issues of this repo the advisory links to: commits saying "#1325" (not "#13250")
    nums = sorted({lk.number for lk in _links(osv, repos.canon) if lk.kind == "issue" and lk.number
                   and (lk.repo or "").lower().rstrip("/") == url.lower().rstrip("/")})
    if nums:
        for sha in repo.log_grep([rf"#{n}([^0-9]|$)" for n in nums[:5]], limit=MAX_LOG_GREP, regex=True):
            raws.append(_raw("log_grep", url, commit=sha, note="issue " + ", ".join(f"#{n}" for n in nums[:5])))
    # 6b. tag diff per affected version line, plus security-looking commits inside it
    tags = repo.tags()
    repo_name = url.rstrip("/").rsplit("/", 1)[-1]
    seen_ranges = set()
    events = _fix_events(osv)
    # last_affected next to fixed ranges marks an EOL line or artifact (tomcat 8.5.x, jdom 1.x):
    # its "next release" is not a fix
    has_fixed = any(ev.get("fixed") for _, ev in events)
    for name, ev in events:
        if has_fixed and not ev.get("fixed"):
            continue
        line = _version_line(ev.get("fixed") or ev.get("last_affected", ""))
        if line in done_lines:
            continue
        artifact = name.partition(":")[2]
        fixed_tag, untagged = None, ""
        if ev.get("fixed"):
            fixed_tag = match_tag(ev["fixed"], tags, artifact, repo_name)
            if not fixed_tag and (fixed_tag := next_tag_in_line(ev["fixed"], tags, artifact, repo_name)):
                untagged = f" (no tag for {ev['fixed']})"
        elif ev.get("last_affected"):
            fixed_tag = next_tag_after(ev["last_affected"], tags, artifact, repo_name)
        if not fixed_tag:
            continue
        try:
            to = repo.commit_of(f"refs/tags/{fixed_tag}")
        except GitError:
            continue
        prev_tag, frm, pool, first, direct = None, None, list(tags), None, None
        # monorepo tags named after the artifact (azure-eventhubs_3.2.1): its own previous tag
        own = re.match(r"(.*?[-_/])v?\d", fixed_tag)
        if own and artifact and artifact.lower() in own.group(1).lower():
            same = [t for t in tags if t.startswith(own.group(1)) and re.match(r"v?\d", t[len(own.group(1)):])]
            # unless none of them is older (release-ranger-0.7.1 is the first; ranger-0.7.0 is not)
            if ev.get("fixed"):
                ok = prev_tag_before(ev["fixed"], same, artifact, repo_name)
            else:  # the affected release itself, not match_tag's pre-release fallback (1.0.1-rc1)
                ok = match_tag(ev["last_affected"], same, artifact, repo_name)
                ok = ok if ok and (ok == match_tag(ev["last_affected"], tags, artifact, repo_name)
                                   or not _PRE_TAG_RE.search(ok)) else None
            if len(same) >= 2 and ok:
                pool = same
        to_time = repo.commit_time(to)
        for _ in range(4):
            if ev.get("fixed"):
                prev_tag = prev_tag_before(ev["fixed"], pool, artifact, repo_name)
            else:
                prev_tag = match_tag(ev["last_affected"], pool, artifact, repo_name)
            if not prev_tag:
                break
            try:
                frm = repo.commit_of(f"refs/tags/{prev_tag}")
            except GitError:
                frm = None
                break
            if not ev.get("fixed") or (frm != to and repo.is_ancestor(frm, to)):
                break
            mb = None if frm == to else repo.merge_base(frm, to)
            # an older tag on its own branch (tomcat svn tag copies): the direct tree diff
            if mb is not None and repo.commit_time(frm) <= to_time:
                break
            # else skip: the fixed commit itself (2.11.0.M5-RC3 = M5), disconnected history
            # (openmeetings 3.3.0), or a maintenance release cut after the fix release branched
            # (3.1.9 after 3.2.0: its merge base is the fallback)
            if mb is not None and mb != to and first is None:
                first = (prev_tag, mb)
            if mb is None and frm != to and direct is None and repo.commit_time(frm) <= to_time:
                direct = (prev_tag, frm)  # svn-imported tags without shared history (cocoon, kylin)
            pool.remove(prev_tag)
            prev_tag = frm = None
        if frm is None and first:
            prev_tag, frm = first
            untagged += f" (from merge base with {prev_tag})"
        elif frm is None and direct:
            # a pre-release of the fixed version on the fixed tag's own history (kylin-5.0.0-beta
            # before kylin-5.0.0, whose 4.x tags were imported separately) beats a tree diff
            pre = [t for t in tags if t != fixed_tag and t.startswith(fixed_tag) and t[len(fixed_tag)] in "-._"]
            pre = [(repo.commit_time(c), t, c) for t in pre if (c := _commit_of(repo, t)) and c != to
                   and repo.is_ancestor(c, to)]
            if pre:
                _, prev_tag, frm = max(pre)
                untagged += f" (from pre-release {prev_tag})"
            else:
                prev_tag, frm = direct
                untagged += " (no shared history: tree diff)"
        if not prev_tag or frm is None:
            continue
        if (frm, to) in seen_ranges or frm == to:
            continue
        seen_ranges.add((frm, to))
        raws.append(_raw("tag_diff", url, rng={"from": frm, "to": to}, version_line=line,
                         note=f"tags {prev_tag}..{fixed_tag}{untagged}"))
        if (direct and frm == direct[1]) or (not repo.is_ancestor(frm, to) and repo.merge_base(frm, to) is None):
            continue  # no shared history: frm..to is the whole history of `to`, nothing to rank
        emitted = {r["commit"] for r in before + raws if r["commit"]}
        hits = [sha for sha in _rank_range(repo, frm, to, _advisory_terms(osv, url), ids) if sha not in emitted]
        for sha in hits[:MAX_TAG_LOG]:
            raws.append(_raw("tag_log", url, commit=sha, version_line=line,
                             note=f"in tags {prev_tag}..{fixed_tag}"))
    return raws


def _find_commit(repo: Repo, short: str) -> str | None:
    """Full SHA of a linked commit in `repo`; a full SHA missing locally is fetched by id (not on
    any branch: a PR or force-pushed commit, which GitHub still serves)."""
    sha = repo.expand_sha(short)
    if sha is None and re.fullmatch(r"[0-9a-fA-F]{40}", short):
        try:
            if repo.fetch_commit(short.lower()):
                sha = repo.expand_sha(short)
        except GitError:
            pass
    return sha


def _same_name_repos(repos: "_Repos", url: str) -> list[str]:
    """Other selected repos with the same repo name as `url` (another owner)."""
    name = url.rstrip("/").rsplit("/", 1)[-1].lower()
    return [e["url"] for e in repos.entries if e["url"].lower().rstrip("/") != url.lower().rstrip("/")
            and e["url"].rstrip("/").rsplit("/", 1)[-1].lower() == name and not e.get("error")]


def _commit_of(repo: Repo, tag: str) -> str | None:
    try:
        return repo.commit_of(f"refs/tags/{tag}")
    except GitError:
        return None


def _ere(s: str) -> str:
    """s as a literal in a POSIX extended regex."""
    return re.sub(r"([.\[\]()*+?{}|^$\\])", r"\\\1", s)


def _advisory_terms(osv: dict, repo_url: str = "") -> set[str]:
    """Lower-cased identifiers the advisory text names, as file stems (httpproxyhandler); not the
    project's own name (EventMesh, ShenYu match every commit) or generic words."""
    text = (osv.get("details") or "") + " " + (osv.get("summary") or "")
    own = {re.sub(r"[^a-z0-9]", "", x.lower()) for x in repo_url.rstrip("/").split("/")[-2:]}
    for name in maven_packages(osv):
        own |= {re.sub(r"[^a-z0-9]", "", x.lower()) for x in re.split(r"[:.]", name)}
        own |= {x.lower() for x in re.split(r"[-_:.]", name) if len(x) >= 4}
    terms = {re.sub(r"\.\w+$", "", t).lower() for t in _IDENT_RE.findall(text[:20000]) if len(t) >= 6}
    return {t for t in terms if t not in _GENERIC_TERMS and re.sub(r"[^a-z0-9]", "", t) not in own}


def _rank_range(repo: Repo, frm: str, to: str, terms: set[str], own_ids: list[str] = ()) -> list[str]:
    """Commits of a release range worth a judge's look, best first: a changed file named in the
    advisory (+3 each, so a "Merge commit from fork" touching HttpProxyHandler.java counts), an
    advisory identifier in the subject (+2), a security word in the subject (+2); release
    automation and component-name matches (-3); a GitHub private-fork merge (+2) and a security
    word in the body (+1); test/doc subjects -1. At most three commits per other tracker key
    ([SECURITY-218] floods). Only positive scores, except that a release of at most MAX_TAG_LOG
    commits with none offers its unscored ones; newest first on ties."""
    limit = 3000
    try:
        rows = repo.log_range_paths(frm, to, limit=limit)
    except GitError:
        rows = []
    if len(rows) >= limit or not rows:  # huge releases (liferay): subjects of the rest, paths unknown
        seen = {r[0] for r in rows}
        rows += [(sha, subj, None) for sha, subj in repo.log_range(frm, to, limit=80000) if sha not in seen]
    # GitHub private-fork and GHSA merges are merge commits; their paths are not listed
    rows += [(sha, subj, None) for sha, subj in repo.log_range(frm, to, limit=2000, merges=True)
             if re.search(r"(?i)^merge (commit|pull request|branch \S+) from (fork|ghsa-)", subj)]
    if len(rows) >= 20:  # a term in a fifth of the commits is the project's own vocabulary
        common = {t for t in terms if sum(t in r[1][:200].lower() for r in rows) * 5 > len(rows)}
        terms = terms - common
    scored, plain = [], []
    own = {i.upper() for i in own_ids}
    for i, (sha, subj, paths) in enumerate(rows):
        if paths is not None and (not paths or len(paths) > MAX_FILES):
            continue  # empty commits; mass reformatting and generated files
        subj, _, body = subj.partition("\x1f")
        score = 2 * bool(TAG_LOG_RE.search(subj)) or bool(_WEAK_RE.search(subj))
        score += 2 * bool(re.match(r"(?i)merge (commit|pull request) from (fork|ghsa-)", subj))
        score += bool(not score and TAG_LOG_RE.search(body[:3000]))
        low = subj.lower()
        flat = re.sub(r"[\s_-]", "", low)
        score += 2 * any(t in low or t.replace("_", "") in flat for t in terms)
        stems = {p.rsplit("/", 1)[-1].rsplit(".", 1)[0].lower() for p in (paths or [])[:500]}
        score += 3 * min(2, len(terms & stems))
        if _TAG_LOG_NOISE.search(subj):
            score -= 3
        score -= bool(_TEST_SUBJ_RE.search(subj))  # "[SECURITY-184] fix test failures" after the fix
        if paths and (all(is_test(p) for p in paths) or all(_DOC_PATH_RE.search(p) for p in paths)):
            score -= 2  # tests or docs only
        if score > 0:
            scored.append((-score, i, sha, _KEY_RE.search(subj)))
        elif score == 0 and not _TAG_LOG_NOISE.search(subj):
            plain.append(sha)
    if len(rows) <= 25 and not any(sc <= -2 for sc, *_ in scored):  # a small release, no strong hit: all
        scored += [(0, len(rows) + j, sha, None) for j, sha in enumerate(plain)]
    out, per_key = [], Counter()
    for _, _, sha, key in sorted(scored, key=lambda x: x[:2]):
        if key and key.group(0) not in own:
            per_key[key.group(0)] += 1
            if per_key[key.group(0)] > 3:
                continue
        out.append(sha)
    return out


def _same_diff_once(cands: list[dict], repos: _Repos | None = None) -> list[dict]:
    """Drop a later candidate whose diff equals an earlier one's: same endpoints (a commit c and
    the range c^..c from a tag pair or PR) or same endpoint trees (an svn tag copy of a commit);
    ids are renumbered."""
    seen, out = set(), []
    for c in cands:
        if usable(c):
            ends = own_ends(c)
            repo = repos.get(c["repo"]) if repos and c["repo"] else None
            if repo is not None:
                ends = tuple(repo.tree_of(e) or e if e != EMPTY_TREE else e for e in ends)
            key = ((c["repo"] or "").lower(), *ends)
            if key in seen:
                continue
            seen.add(key)
        out.append(c)
    for i, c in enumerate(out, start=1):
        c["id"] = f"c{i}"
    return out


def _dedupe(raws: list[dict]) -> list[dict]:
    seen, out = set(), []
    for r in raws:
        if r["commit"]:
            key = ((r["repo"] or "").lower(), r["commit"])
        elif r["range"]:
            key = ((r["repo"] or "").lower(), r["range"]["from"], r["range"]["to"])
        else:
            key = ((r["repo"] or "").lower(), r["source"], r["url"], r["error"])
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out


def _files(repo: Repo, frm: str, to: str) -> tuple[list[dict], bool]:
    paths = repo.changed_paths(frm, to)
    if len(paths) > MAX_FILES:  # too big to hydrate: list names only
        return [_file_row(p, None, None, None, binary=False) for p in paths[:MAX_FILES]], True
    raw = repo.diff(frm, to)  # hydrates every changed blob in the partial clone
    stats = {p: (a, d) for p, a, d in repo.numstat(frm, to)}
    rows = []
    for fd in parse_diff(raw):
        a, d = stats.get(fd.path, (None, None))
        rows.append(_file_row(fd.path, fd.old_path if fd.old_path != fd.new_path else None,
                              a, d, binary=fd.binary))
    return rows, False


def _file_row(path, old_path, added, deleted, *, binary) -> dict:
    return {"path": path, "old_path": old_path, "file_kind": file_kind(path),
            "language": language(path), "added": added, "deleted": deleted,
            "binary": binary, "is_test": is_test(path)}


def _build_candidate(i: int, r: dict, repos: _Repos) -> dict:
    cand = {"id": f"c{i}", "source": r["source"], "repo": r["repo"], "commit": r["commit"],
            "range": r["range"], "parent": None, "version_line": r["version_line"],
            "url": r["url"], "message": "", "files": [], "files_truncated": False,
            "error": r["error"]}
    if cand["error"] or not r["repo"]:
        return cand
    repo = repos.get(r["repo"])
    if repo is None:
        cand["error"] = "repo unavailable"
        return cand
    try:
        if r["commit"]:
            cand["parent"] = repo.parent(r["commit"])
            frm, to = cand["parent"] or EMPTY_TREE, r["commit"]
            cand["message"] = repo.message(r["commit"])[:MAX_MESSAGE]
        else:
            frm, to = r["range"]["from"], r["range"]["to"]
            cand["message"] = (r["note"] or f"range {frm[:12]}..{to[:12]}")[:MAX_MESSAGE]
        if r["note"] and r["commit"]:
            cand["message"] = (f"[{r['note']}] " + cand["message"])[:MAX_MESSAGE]
        cand["files"], cand["files_truncated"] = _files(repo, frm, to)
        if not cand["files"] and not cand["files_truncated"]:
            cand["error"] = "empty diff"
    except GitError as e:
        cand["error"] = str(e)[-2048:]
    return cand


def _hydrate_groups(cands: list[dict], repos: _Repos) -> None:
    """Fetch the blobs of every possible judge group (first..last on one ancestry line).

    Each candidate's own diff is hydrated by `_files`, but a group's diff from(first)..to(last)
    also covers files changed by commits between the members. validate and inspect read it with
    GIT_NO_LAZY_FETCH=1, so it must be local too. Best effort: a failure here only means the
    group is later rejected as unreadable, as before."""
    by_repo: dict[str, list[dict]] = {}
    for c in cands:
        if c["repo"] and usable(c) and not c["files_truncated"]:
            by_repo.setdefault(c["repo"].lower(), []).append(c)
    pairs = 0
    for group in by_repo.values():
        repo = repos.get(group[0]["repo"])
        if repo is None:
            continue
        checks = 0  # per repo: one repo's candidates must not use up another's budget
        # an ancestor is not (much) newer than its descendant: skip pairs that cannot follow
        # without a merge-base call each
        when = repo.commit_times([x.get("commit") or x["range"]["to"] for x in group]
                                 + [x.get("commit") or x["range"]["from"] for x in group])
        for a in group:
            for b in group:
                if a is b or pairs >= MAX_GROUP_PAIRS or checks >= MAX_GROUP_CHECKS:
                    continue
                a_end, b_start = a.get("commit") or a["range"]["to"], b.get("commit") or b["range"]["from"]
                if a_end in when and b_start in when and when[a_end] > when[b_start] + _CLOCK_SKEW:
                    continue
                checks += 1
                if not can_follow(repo, a, b):
                    continue
                frm, to = own_ends(a)[0], own_ends(b)[1]
                try:
                    if len(repo.changed_paths(frm, to)) <= MAX_FILES:
                        pairs += 1
                        repo.hydrate(frm, to)
                except GitError:
                    continue


def use_root(canon: Canon, url: str, have) -> str | None:
    """The fork network root to use instead of fork `url`, or None. Only when the root is a repo we
    have or need anyway (`have(root)`): many GitHub "forks" are the maintained project (e.g.
    jenkinsci/* plugins forked from an author's old repo), and cloning their stale root as well
    would cost more than it saves."""
    root = canon.fork_of(url)
    return root if root and not canon.unavailable(root) and have(root) else None


def selected_repos(osv: dict, repo_map: dict, canon: Canon, have=lambda u: False) -> list[tuple[str, str]]:
    """select_repos with renamed repos at their current URL (first spelling wins). A fork known
    only from a fix link (commit/PR/compare) is replaced by its root if `use_root` allows it; a
    fork named as the package's own repo always stays."""
    alive = lambda u: not canon.unavailable(canon.url(u))  # noqa: E731
    plain = [(canon.url(u), src) for u, src in select_repos(osv, repo_map, alive)]
    pkg = {u.lower().rstrip("/") for u, src in plain if src not in ("commit_ref", "extra_ref")}
    have_or_pkg = lambda u: u.lower().rstrip("/") in pkg or have(u)  # noqa: E731
    out, seen = [], set()
    for u, src in plain:
        if src in ("commit_ref", "extra_ref"):
            u = use_root(canon, u, have_or_pkg) or u  # a gone root keeps the fork
        if canon.unavailable(u):  # known gone/private: never the primary, never cloned
            continue
        if u.lower().rstrip("/") not in seen:
            seen.add(u.lower().rstrip("/"))
            out.append((u, src))
    # sibling repos of canonical URLs too (an alias of apache/tomcat), after the advisory's own
    # repos and before repos only imported links name
    own = [p for p in out if p[1] not in ("sibling", "extra_ref")]
    sib = [(x, "sibling") for u, src in own for x in SIBLINGS.get(u.rstrip("/").lower(), [])
           if alive(x)] + [p for p in out if p[1] == "sibling"]
    res, seen = [], set()
    for v, s in own + sib + [p for p in out if p[1] == "extra_ref"]:
        if v.lower().rstrip("/") not in seen:
            seen.add(v.lower().rstrip("/"))
            res.append((v, s))
    return res


def resolve(adv_dir: Path, cache: RepoCache, repo_map: dict, canon: Canon | None = None) -> dict:
    adv_dir = Path(adv_dir)
    osv = with_extra_refs(json.loads((adv_dir / "osv.json").read_bytes()), adv_dir)
    canon = canon or Canon()
    sel = selected_repos(osv, repo_map, canon, have=lambda u: cache.existing(u) is not None)
    osv = prune_extra_refs(osv, sel, canon)
    repos = _Repos(cache, sel, canon)
    raws: list[dict] = []
    raws += _strategy_links(osv, repos, canon)
    for r in raws:  # say which database a fix link came from (not from the advisory itself)
        if r.get("url") in (src := _extra_source(osv)):
            r["note"] = "; ".join(filter(None, [r.get("note"), f"link from {src[r['url']]}"]))
    raws += _strategy_history(osv, repos)
    cands = _same_diff_once([_build_candidate(i, r, repos) for i, r in enumerate(_dedupe(raws), start=1)], repos)
    _hydrate_groups(cands, repos)

    # a repo GitHub reports gone or private stays so: not a retryable failure
    gone = lambda e: (e["error"] or "").startswith(_GONE)  # noqa: E731
    clone_failed = any(e["error"] and not gone(e) for e in repos.entries)
    if cands and all(c["error"] for c in cands) and clone_failed:
        # every pointer is unusable because a repo could not be cloned/fetched: retryable
        hint, reason = "resolve_error", "candidate repositories could not be cloned or fetched"
    elif cands and all(c["error"] for c in cands):
        hint, reason = "no_candidates", "every fix pointer is unusable (commit, PR or revision not found)"
    elif cands:
        hint, reason = "ok", None
    elif not repos.entries:
        hint, reason = "no_candidates", "no source repository could be determined"
    elif all(gone(e) for e in repos.entries):
        hint, reason = "no_candidates", "every source repository is gone or private"
    elif all(e["error"] for e in repos.entries):
        hint, reason = "resolve_error", "every repository failed to clone"
    else:
        hint, reason = "no_candidates", "repositories cloned but no fix pointer found"
    if hint == "no_candidates" and not cands and not any(ev.get("fixed") for _, ev in _fix_events(osv)):
        reason = "unfixed advisory (no fixed version) and no fix link"

    out = {"osv_id": osv.get("id"), "osv_modified": osv.get("modified"),
           "resolver_version": PIPELINE_VERSION, "repos": repos.entries,
           "candidates": cands, "status_hint": hint, "reason": reason}
    write_json_atomic(adv_dir / "candidates.json", out)
    return out


def load_repo_map(path: Path | None) -> dict:
    if path and Path(path).exists():
        return json.loads(Path(path).read_text())
    return {}


def _cmd_resolve(args) -> int:
    adv = Path(args.adv_dir)
    map_path = Path(args.repo_map) if args.repo_map else adv.parent / "_repo_map.json"
    out = resolve(adv, RepoCache(Path(args.repos_dir)), load_repo_map(map_path),
                  Canon.load(adv.parent / "_repo_canon.json"))
    print(f"{out['osv_id']}: {out['status_hint']}, {len(out['candidates'])} candidates")
    return 0


def add_cli(sub) -> None:
    p = sub.add_parser("resolve", help="find candidate fix commits for one advisory")
    p.add_argument("adv_dir")
    p.add_argument("--repos-dir", default=paths.REPOS)
    p.add_argument("--repo-map", default=None)
    p.set_defaults(func=_cmd_resolve)
