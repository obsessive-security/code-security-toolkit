"""Choose the source repo(s) for an advisory, and learn package -> repo maps from the dataset.

Priority: PACKAGE reference, repos of commit/PR/compare links, repo security-advisory links.
Only when none of those exist: the learned package map, the learned groupId map, then static
groupId rules. Denylisted repos (advisory databases, CVE lists) are never returned.
"""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from pathlib import Path

from osvtool import paths
from osvtool.jsonio import write_json_atomic
from osvtool.repositories.urls import classify, is_denied_repo

_SAFE = re.compile(r"^[A-Za-z0-9._-]+$")
_FIX_KINDS = {"commit", "pull", "compare"}

# (groupId prefix, repo template). "{a}" = artifactId, "{x}" = the groupId component after the
# prefix (only for prefixes ending in "."), "{a3}" = the artifactId's first three dash-separated
# words (spring-cloud-openfeign-core -> spring-cloud-openfeign), "{an}" = the artifactId without
# a trailing "-jenkins" (jclouds-jenkins -> jclouds). A prefix without a trailing "." matches the groupId
# itself or any sub-group ("org.keycloak" matches "org.keycloak.foo"). Guesses are cheap: a repo
# that does not exist is dropped by the canon check (GitHub API 404).
# (groupId, artifactId regex, repo): artifacts that live outside their group's main repo; tried
# before the learned maps, which vote per group and package
ARTIFACT_RULES: list[tuple[str, str, str]] = [
    ("org.apache.activemq", r"artemis.*|apache-artemis", "https://github.com/apache/activemq-artemis"),
    ("org.apache.jackrabbit", r"oak-.*", "https://github.com/apache/jackrabbit-oak"),
    # one repo per Sling module: org.apache.sling.api -> apache/sling-org-apache-sling-api
    ("org.apache.sling", r"org\.apache\.sling\.[a-z0-9.]+", "https://github.com/apache/sling-{ad}"),
]

# repos whose older release lines live in another repo: also searched for uncovered lines
SIBLINGS: dict[str, list[str]] = {
    "https://github.com/apache/solr": ["https://github.com/apache/lucene-solr"],
    "https://github.com/apache/lucene": ["https://github.com/apache/lucene-solr"],
    "https://github.com/apache/tomcat": ["https://github.com/apache/tomcat80", "https://github.com/apache/tomcat55"],
}

GROUP_RULES: list[tuple[str, str]] = [
    ("org.jenkins-ci.plugins", "https://github.com/jenkinsci/{a}-plugin"),
    ("org.jenkins-ci.plugins", "https://github.com/jenkinsci/{a}"),
    ("org.jenkins-ci.plugins", "https://github.com/jenkinsci/{an}-plugin"),
    ("org.apache.", "https://github.com/apache/{a}"),
    ("org.apache.", "https://github.com/apache/{x}"),
    ("org.keycloak", "https://github.com/keycloak/keycloak"),
    ("org.xwiki.platform", "https://github.com/xwiki/xwiki-platform"),
    ("com.liferay", "https://github.com/liferay/liferay-portal"),
    ("org.springframework.security", "https://github.com/spring-projects/spring-security"),
    ("org.springframework.data", "https://github.com/spring-projects/{a}"),
    ("org.springframework.cloud", "https://github.com/spring-cloud/{a3}"),
    ("org.springframework.cloud", "https://github.com/spring-cloud/{a}"),
    ("org.mongodb", "https://github.com/mongodb/mongo-java-driver"),
    ("org.directwebremoting", "https://github.com/directwebremoting/dwr"),
    ("com.googlecode.wicket-jquery-ui", "https://github.com/sebfz1/wicket-jquery-ui"),
    ("org.apache.uima", "https://github.com/apache/uima-{a3}"),
    ("org.apache.uima", "https://github.com/apache/uima-uimaj"),
    ("org.apache.guacamole", "https://github.com/apache/guacamole-client"),
    ("com.azure", "https://github.com/Azure/azure-sdk-for-java"),
    ("com.microsoft.azure", "https://github.com/Azure/azure-sdk-for-java"),
    ("org.apache.portals.jetspeed-2", "https://github.com/apache/portals-jetspeed-2"),
    ("org.apache.taglibs", "https://github.com/apache/tomcat-taglibs-standard"),
    ("org.apache.heron", "https://github.com/apache/incubator-heron"),
    ("org.apache.xmlrpc", "https://github.com/apache/ws-xmlrpc"),
    ("org.craftercms", "https://github.com/craftercms/core"),
    ("com.typesafe.akka", "https://github.com/akka/akka"),
    ("org.eclipse.paho", "https://github.com/eclipse-paho/paho.mqtt.java"),
    ("org.glassfish.main", "https://github.com/eclipse-ee4j/glassfish"),
    ("io.jenkins.plugins", "https://github.com/jenkinsci/{a}-plugin"),
    ("org.jvnet.hudson.plugins", "https://github.com/jenkinsci/{a}-plugin"),
    ("hudson.plugins", "https://github.com/jenkinsci/{a}-plugin"),
]


def maven_packages(osv: dict) -> list[str]:
    out = []
    for a in osv.get("affected") or []:
        pkg = (a or {}).get("package") or {}
        name = pkg.get("name")
        if pkg.get("ecosystem") == "Maven" and isinstance(name, str) and name not in out:
            out.append(name)
    return out


def _split(name: str) -> tuple[str, str]:
    group, _, artifact = name.partition(":")
    return group, artifact


def _rule_repos(name: str) -> list[str]:
    group, artifact = _split(name)
    out = []
    for prefix, tpl in GROUP_RULES:
        if prefix.endswith("."):
            if not group.startswith(prefix):
                continue
            x = group[len(prefix):].split(".")[0]
        elif group == prefix or group.startswith(prefix + "."):
            x = ""
        else:
            continue
        if ("{a" in tpl and not _SAFE.match(artifact)) or ("{x}" in tpl and not _SAFE.match(x)):
            continue
        a3 = "-".join(artifact.split("-")[:3])
        repo = tpl.format(a=artifact, x=x, a3=a3, an=re.sub(r"-jenkins$", "", artifact))
        if repo.endswith("-plugin-plugin"):  # artifact already ends in -plugin
            continue
        if repo not in out:
            out.append(repo)
    return out


def _reference_repos(osv: dict) -> list[tuple[str, str]]:
    package, fix, advisory = [], [], []
    for ref in osv.get("references") or []:
        if not isinstance(ref, dict):
            continue
        link = classify(ref.get("url", ""))
        if not link.repo:
            continue
        if ref.get("type") == "PACKAGE":
            package.append((link.repo, "package_ref"))
        elif link.kind in _FIX_KINDS:
            fix.append((link.repo, "commit_ref"))
        elif link.kind == "advisory_repo":
            advisory.append((link.repo, "advisory_repo"))
    return package + fix + advisory


def _dedupe(pairs: list[tuple[str, str]]) -> list[tuple[str, str]]:
    seen, out = set(), []
    for repo, source in pairs:
        key = repo.lower().rstrip("/")
        if key in seen or is_denied_repo(repo):
            continue
        seen.add(key)
        out.append((repo, source))
    return out


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def _web_repos(osv: dict, names: list[str]) -> list[tuple[str, str]]:
    """Repos the advisory links to only by issue/repo/blob URL whose name matches one of its
    packages (spray/spray-json for io.spray:spray-json; not a PoC repo like x/Disclosures)."""
    keys = set()
    for n in names:
        g, a = _split(n)
        a = re.sub(r"[-_.](core|parent|plugin|api|common|all|server|client)$", "", a)
        keys |= {k for k in (_norm(a), _norm(g.split(".")[-1])) if len(k) >= 4}
    out = []
    for ref in osv.get("references") or []:
        link = classify(ref.get("url", "") if isinstance(ref, dict) else "")
        if link.repo and link.kind in ("issue", "repo", "blob", "release"):
            rn = _norm(link.repo.rstrip("/").rsplit("/", 1)[-1])
            if re.search(r"vuln|poc|exploit|disclos|advisor|cve\d|research", rn):
                continue  # RuoYi-v4.6-vulnerability
            if any(k in rn or (len(rn) >= 5 and rn in k) for k in keys):
                out.append((link.repo, "release_ref" if link.kind == "release" else "web_ref"))
    return out


def _known_group(group: str, grp_map: dict) -> str | None:
    """The group, or its closest parent with at least three components, in the learned map
    (org.apache.axis2.wso2 -> org.apache.axis2)."""
    if group in grp_map:
        return group
    parts = group.split(".")
    for i in range(len(parts) - 1, 2, -1):
        g = ".".join(parts[:i])
        if g in grp_map:
            return g
    return None


def select_repos(osv: dict, repo_map: dict, alive=lambda u: True) -> list[tuple[str, str]]:
    """Candidate repos, best first: the advisory's own selection (`_own_repos`), then sibling repos
    holding older release lines of any of them, then repos only named by links imported from other
    databases (references with a `source`, see resolve.with_extra_refs). Imported links come last
    and never count as the advisory's own references, so a wrong imported link cannot displace the
    package's repo or its release history."""
    refs = [r for r in osv.get("references") or [] if isinstance(r, dict)]
    own = _own_repos({**osv, "references": [r for r in refs if not r.get("source")]}, repo_map, alive)
    # imported commit, PR and compare links name the repo of their fix; imported issue links
    # (NVD often links downstream or PoC repos) only when the advisory has no repo of its own
    # and, when the advisory has repos, only within their owners (a multi-project CVE such as HTTP/2
    # Rapid Reset links fixes in kubernetes, nodejs, envoy, ... that are not this package's)
    imp = [lk for r in refs if r.get("source") and (lk := classify(r.get("url") or "")).repo and alive(lk.repo)]
    extra = [(lk.repo, "extra_ref") for lk in imp
             if not own or (lk.kind in _FIX_KINDS and _related(lk.repo, own, osv))]
    sib = [(u, "sibling") for r, _ in own for u in SIBLINGS.get(r.rstrip("/").lower(), []) if alive(u)]
    return _dedupe(own + sib + extra)


def _owner(url: str) -> str:
    """host/owner of a repo URL, lower-cased (github.com/apache)."""
    return "/".join(re.sub(r"^https?://", "", url.lower()).split("/")[:2])


def _repo_name(url: str) -> str:
    return _norm(url.rstrip("/").rsplit("/", 1)[-1])


def _related(repo: str, own: list[tuple[str, str]], osv: dict) -> bool:
    """An imported fix link's repo belongs to this package: same owner as one of its repos, the
    same repo name under another owner (javaserverfaces/mojarra moved to eclipse-ee4j; upstream
    swaldman/c3p0 of a selected fork), or a repo name inside an artifactId (spring-security for
    spring-security-core). Short names (http2) never match an artifact: too generic."""
    if _owner(repo) in {_owner(u) for u, _ in own}:
        return True
    name = _repo_name(repo)
    if name in _GENERIC_NAMES:
        return False
    if name in {_repo_name(u) for u, _ in own}:
        return True
    return len(name) >= 6 and any(name in _norm(_split(n)[1]) for n in maven_packages(osv))


# repo names that say nothing about the project (vendor/core is not other/core)
_GENERIC_NAMES = {"core", "server", "client", "common", "commons", "parent", "api", "sdk", "java",
                  "main", "app", "project", "framework", "lib", "library", "plugin", "plugins",
                  "web", "ui", "backend", "frontend", "service", "platform", "engine", "tools"}


def _own_repos(osv: dict, repo_map: dict, alive) -> list[tuple[str, str]]:
    """Repos named by references win; the learned maps, matching issue/repo links and group rules
    are used only if no referenced repo is `alive` (a PACKAGE ref to a deleted repo must not hide
    the fallback)."""
    found = [p for p in _dedupe(_reference_repos(osv)) if alive(p[0])]
    if found:
        # a release of the package's own repo next to an umbrella PACKAGE (jeecgboot/jimureport)
        rel = [p for p in _web_repos(osv, maven_packages(osv)) if p[1] == "release_ref" and alive(p[0])]
        return _dedupe(found + rel)
    pkg_map = (repo_map or {}).get("package") or {}
    grp_map = (repo_map or {}).get("group") or {}
    fallback: list[tuple[str, str]] = []
    names = maven_packages(osv)
    for n in names:
        g, a = _split(n)
        fallback += [(repo.format(ad=a.replace(".", "-")), "group_rule") for grp, pat, repo in ARTIFACT_RULES
                     if g == grp and re.fullmatch(pat, a)]
    fallback += [(pkg_map[n], "learned_package") for n in names if n in pkg_map]
    fallback += _web_repos(osv, names)
    fallback += [(grp_map[g], "learned_group") for n in names if (g := _known_group(_split(n)[0], grp_map))]
    for n in names:
        fallback += [(r, "group_rule") for r in _rule_repos(n)]
    if _jenkins_advisory(osv):  # Jenkins plugins under non-standard groupIds (com.soasta.jenkins)
        for n in names:
            a = _split(n)[1]
            if _SAFE.match(a):
                fallback += [(f"https://github.com/jenkinsci/{a}" + ("" if a.endswith("-plugin") else "-plugin"),
                              "group_rule"), (f"https://github.com/jenkinsci/{a}", "group_rule")]
    return [p for p in _dedupe(fallback) if alive(p[0])]


def _jenkins_advisory(osv: dict) -> bool:
    return any("jenkins.io/security/advisory" in ((r or {}).get("url") or "")
               for r in osv.get("references") or [] if isinstance(r, dict))


def _pick(counter: Counter) -> tuple[str, int]:
    # most votes; ties broken by repo name for determinism
    return min(counter.items(), key=lambda kv: (-kv[1], kv[0]))


def build_repo_map(dataset_dir: Path) -> dict:
    pkg_votes: dict[str, Counter] = defaultdict(Counter)
    grp_votes: dict[str, Counter] = defaultdict(Counter)
    for path in sorted(Path(dataset_dir).glob("*/osv.json")):
        try:
            osv = json.loads(path.read_bytes())
        except (OSError, ValueError):
            continue
        if not isinstance(osv, dict) or osv.get("withdrawn"):
            continue
        repos = [r for r, s in _dedupe(_reference_repos(osv)) if s in ("package_ref", "commit_ref")]
        if not repos:
            continue
        for name in maven_packages(osv):
            for r in repos:
                pkg_votes[name][r] += 1
                grp_votes[_split(name)[0]][r] += 1
    package = {n: _pick(c)[0] for n, c in sorted(pkg_votes.items())}
    group = {}
    for g, c in sorted(grp_votes.items()):
        repo, votes = _pick(c)
        if votes / sum(c.values()) >= 0.8:
            group[g] = repo
    return {"package": package, "group": group}


def _cmd_build(args) -> int:
    ds = Path(args.dataset)
    m = build_repo_map(ds)
    out = ds / "_repo_map.json"
    write_json_atomic(out, m, sort_keys=True, ensure_ascii=True)
    print(f"{out}: {len(m['package'])} packages, {len(m['group'])} groups")
    return 0


def add_cli(sub) -> None:
    p = sub.add_parser("build-repo-map", help="learn package -> repo map from the dataset")
    p.add_argument("--dataset", default=paths.MAVEN)
    p.set_defaults(func=_cmd_build)
