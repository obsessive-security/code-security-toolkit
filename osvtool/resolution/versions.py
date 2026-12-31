"""Version strings, git tag-name candidates and tolerant version ordering.

Version strings and tags come from untrusted data: no backtracking-prone
regexes, no exceptions from ordering, bounded input sizes.
"""
from __future__ import annotations

import functools
import re

_VHASH_RE = re.compile(r"^\d+(?:\.\d+)*\.v([0-9a-f][0-9a-f_]{6,48})(?:-\d+)?$")  # 588.v576c103a_ff86
_TOKEN_RE = re.compile(r"[0-9]+|[A-Za-z]+")
_MAX_LEN = 200
_MAX_DIGITS = 18

# Maven ComparableVersion-like model. Items are (class, number, word):
# pre-release 0 < release "" 1 < unknown word 2 < post-release 3 < number 4.
_PRE = {
    "alpha": 1, "a": 1, "beta": 2, "b": 2, "milestone": 3, "m": 3, "ea": 3,
    "preview": 3, "pre": 3, "rc": 4, "cr": 4, "snapshot": 5, "dev": 5,
}
_POST = {"sp", "fp", "u", "p", "patch", "hf", "hotfix"}
_RELEASE = {"final", "release", "ga", "incubating"}  # 0.7.1-incubating is release 0.7.1
_SKIP = {"q", "v"}  # quarterly / prefix markers: only the numbers matter
_ZERO = (4, 0, "")
_REL = (1, 0, "")


def vhash(version: str) -> str | None:
    m = _VHASH_RE.match(version) if isinstance(version, str) and len(version) < 100 else None
    h = m.group(1).replace("_", "") if m else ""
    # 9.4.11.v20180605 is a date qualifier, not a hash
    return h if 7 <= len(h) <= 40 and not h.isdigit() else None


def tag_names(version: str, artifact_id: str, repo_name: str) -> list[str]:
    names: list[str] = []

    def add(n: str) -> None:
        if n not in names:
            names.append(n)

    add(version)
    add(f"v{version}")
    for name in (artifact_id, repo_name):
        add(f"{name}-{version}")
        add(f"rel/{name}-{version}")
    add(f"release-{version}")
    for suffix in (".Final", ".RELEASE", "-Final", "-RELEASE"):
        add(version + suffix)
        add(f"v{version}{suffix}")
    add(f"{artifact_id}_{version}")
    add(f"{repo_name}_{version}")
    under = version.replace(".", "_")
    if under != version:
        for base in (under, f"v{under}", f"{artifact_id}-{under}", f"{repo_name}-{under}",
                     f"release-{under}", f"rel/{artifact_id}-{under}"):
            add(base)
    return names


def _norm(s: str) -> str:
    return s.lower().replace("_", ".")


# "<prefix><version>": the prefix is everything up to the first separator followed by a digit
# (or v+digit): shiro-root-1.5.2, STRUTS_2_3_20, releases/lucene-solr/8.6.0, log4j-2.17.0.
_PREFIX_RE = re.compile(r"^([A-Za-z0-9._/-]{0,80}?[-_/]|(?i:release|rel|r))??[vV]?(\d[A-Za-z0-9._+-]{0,80})$")
_GENERIC_PREFIXES = {"release-", "releases/", "rel/", "release_", "version-", "tags/", "release", "rel", "r"}
# Jenkins incremental versions: <commit count>.v<abbreviated hash>[_<more hash>]: only the count
# orders them (852.v8d35f0960a_43 < 853.v4a_1a_dd947520). GHSA sometimes truncates the hash.
_JENKINS_RE = re.compile(r"^(\d+(?:\.\d+)*)\.v[0-9a-f]{2,}(?:[._][0-9a-f]+)*(?:-\d+)?$")


_BC_RE = re.compile(r"r(\d+)rv(\d+)(?:v(\d+))?")  # Bouncy Castle: r1rv64 = 1.64, r1rv64v1 = 1.64.1
_WORD_PREFIX_RE = re.compile(r"(?:(?:rel|release|releases|staged-release|tags?|version|ver|v)[-_/])+")  # rel/release-


def _split_tag(tag: str, artifact_id: str = "") -> tuple[str, str] | None:
    if (end := _platform(tag, artifact_id)) is not None:  # v1.20.1-1.119.0 for cc-tweaked-1.20.1-core
        return tag[:end], tag[end:]
    bc = _BC_RE.fullmatch(tag)
    if bc:
        return "", ".".join(x for x in bc.groups() if x)
    m = _PREFIX_RE.match(tag) if len(tag) <= 160 else None
    return (m.group(1) or "", m.group(2)) if m else None


_OTHER_LANGS = {"go", "golang", "python", "py", "js", "node", "nodejs", "npm", "dotnet", "csharp", "cpp",
                "rust", "php", "ruby", "swift", "ios", "android-ndk"}
_CI_PREFIXES = ("build-", "nightly-", "ci-", "check-", "test-", "snapshot-")


def _ok_prefix(prefix: str, artifact_id: str, repo_name: str, dominant: str | None) -> bool:
    """A tag prefix belongs to this package's release tags: empty, a generic release word, one
    containing the artifact or repo name (shiro-root-, STRUTS_), or the repo's dominant one."""
    p = prefix.lower()
    if p.startswith(("history/", "branches/")):  # archived branch heads (history/branches/lucene_solr_5_3)
        return False
    # a non-JVM sub-module's tags (inlong-sdk/dataproxy-sdk-twins/dataproxy-sdk-golang/v1.0.8)
    if "/" in p and set(re.split(r"[-_/]", p)) & _OTHER_LANGS:
        return False
    if not p or p in _GENERIC_PREFIXES or p == dominant or _WORD_PREFIX_RE.fullmatch(p):
        return True
    names = {n.lower() for n in (artifact_id, repo_name) if n and len(n) >= 3}
    stem = p.rstrip("-_/")
    # de.tudarmstadt.ukp.dkpro.core-1.10.0 for artifact de.tudarmstadt.ukp.dkpro.core.api.datasets-asl
    if any(n in p for n in names) or (len(stem) >= 3 and (artifact_id or "").lower().startswith(stem)):
        return True
    # a platform version the artifact names: v1.20.1-1.119.0 for cc-tweaked-1.20.1-core
    plat = stem.lstrip("v")
    return bool(re.fullmatch(r"\d+(?:\.\d+)+", plat)) and f"-{plat}-" in f"-{(artifact_id or '').lower()}-"


def _dominant_prefix(tags: list[str]) -> str | None:
    """The prefix most tags share, if at least half of the version-like tags use it."""
    counts: dict[str, int] = {}
    total = 0
    for t in tags:
        sp = _split_tag(t)
        if sp:
            total += 1
            counts[sp[0].lower()] = counts.get(sp[0].lower(), 0) + 1
    if not counts:
        return None
    best = max(counts.items(), key=lambda kv: (kv[1], kv[0]))
    if best[0].startswith(_CI_PREFIXES):  # kotlin's build-1.4.20-300 CI tags outnumber its releases
        return None
    return best[0] if best[1] >= 5 and best[1] * 2 >= total else None


def _same_release(version: str, tag_version: str) -> bool:
    """Tag version names this exact release: equal after normalising separators, or with a
    release-only suffix (.Final, -RELEASE, -ga6 as Liferay tags 7.3.5-ga6), or a Jenkins
    incremental version GHSA truncated (6.848.ve3b for tag 6.848.ve3b_fd7839a_81)."""
    v, t = _norm(version), _norm(tag_version)
    if v == t or version_key(version) == version_key(tag_version):  # 16.0 == 16.0.0, 2.1 == 2.1.Final
        return True
    rest = t[len(v):] if t.startswith(v) else None
    if rest is None:
        return False
    if re.fullmatch(r"[.-]?(final|release|ga\d*)", rest):
        return True
    return bool(re.fullmatch(r"\d+(?:\.\d+)*\.v[0-9a-f]{2,}", v) and re.fullmatch(r"(?:\.[0-9a-f]+)+(?:-\d+)?", rest))


def match_tag(version: str, tags: list[str], artifact_id: str, repo_name: str) -> str | None:
    found = _match_known(version, tags, artifact_id, repo_name)
    if found:
        return found
    if not isinstance(version, str) or not version or len(version) > _MAX_LEN:
        return None
    dominant = _dominant_prefix(tags)
    hits = []
    for t in tags:
        sp = _split_tag(t, artifact_id)
        if sp and _ok_prefix(sp[0], artifact_id, repo_name, dominant) and _same_release(version, sp[1]):
            hits.append(t)
    # exact versions first, then the shortest suffix (7.3.5-ga6 over 7.3.5-ga6-hotfix)
    # exact first, then release words over build numbers (21.0.2-ga over 21.0.2+0), then shortest
    hits.sort(key=lambda t: (_norm(_split_tag(t, artifact_id)[1]) != _norm(version), "+" in t, len(t), t))
    if hits:
        return hits[0]
    # a product or build suffix the version does not carry: v1.5.2.1-PN, release-3.21.2-03
    v = _norm(version)
    suffixed = [t for t in tags if (sp := _split_tag(t, artifact_id)) and _ok_prefix(sp[0], artifact_id, repo_name, dominant)
                and re.fullmatch(re.escape(v) + r"-(?:\d{1,3}|[a-z]{1,4})", _norm(sp[1]))
                and not re.search(r"(?i)-(?:rc|cr|m|b|a|ea|beta|alpha|snap)", sp[1][len(version):])]
    if suffixed:
        return min(suffixed, key=lambda t: (len(t), t))
    return _last_candidate(version, tags, artifact_id, repo_name, dominant)


def _last_candidate(version: str, tags: list[str], artifact_id: str, repo_name: str, dominant) -> str | None:
    """No release tag: the highest release candidate of exactly this version (Apache projects that
    tag only votes: inlong 1.3.0-RC1, atlas release-0.7.1-rc3)."""
    want = _numbers(version_key(version))
    best = None
    for t in tags:
        sp = _split_tag(t, artifact_id)
        if not sp or not _ok_prefix(sp[0], artifact_id, repo_name, dominant):
            continue
        k = version_key(sp[1])
        if _numbers(k) == want and re.search(r"(?i)(?:^|[-._]|(?<=\d))(?:rc|cr)\.?\d*$", sp[1]):
            if best is None or k > best[0]:
                best = (k, t)
    return best[1] if best else None


def _match_known(version: str, tags: list[str], artifact_id: str, repo_name: str) -> str | None:
    cands = tag_names(version, artifact_id, repo_name)
    tagset = set(tags)
    for c in cands:
        if c in tagset:
            return c
    lower: dict[str, str] = {}
    for t in tags:
        lower.setdefault(t.lower(), t)
    for c in cands:
        if c.lower() in lower:
            return lower[c.lower()]
    normed: dict[str, str] = {}
    for t in tags:
        normed.setdefault(_norm(t), t)
    for c in cands:
        if _norm(c) in normed:
            return normed[_norm(c)]
    return None


def _items(v: object) -> tuple:
    s = v if isinstance(v, str) else str(v)
    out: list[tuple] = []
    for m in _TOKEN_RE.finditer(s[:_MAX_LEN]):
        t = m.group(0)
        if t.isdigit():
            out.append((4, int(t[:_MAX_DIGITS]), ""))
            continue
        w = t.lower()
        if w in _SKIP:
            continue
        while out and out[-1] == _ZERO:
            out.pop()  # 1.0.0-foo == 1.0-foo == 1-foo
        if w in _PRE:
            out.append((0, _PRE[w], ""))
        elif w in _RELEASE:
            out.append(_REL)
        elif w in _POST:
            out.append((3, 0, w))
        else:
            out.append((2, 0, w))
    while out and out[-1] in (_ZERO, _REL):
        out.pop()
    return tuple(out)


@functools.total_ordering
class _VKey:
    """Sortable version key; missing items pad as 0 (vs number) or release."""

    __slots__ = ("items",)

    def __init__(self, items: tuple) -> None:
        self.items = items

    def _cmp(self, other: "_VKey") -> int:
        a, b = self.items, other.items
        for i in range(max(len(a), len(b))):
            x = a[i] if i < len(a) else (_ZERO if b[i][0] == 4 else _REL)
            y = b[i] if i < len(b) else (_ZERO if a[i][0] == 4 else _REL)
            if x != y:
                return -1 if x < y else 1
        return 0

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _VKey) and self._cmp(other) == 0

    def __lt__(self, other: "_VKey") -> bool:
        return self._cmp(other) < 0

    def __hash__(self) -> int:
        return hash(self.items)

    def __repr__(self) -> str:
        return f"_VKey({self.items!r})"


def version_key(v: str) -> _VKey:
    m = _JENKINS_RE.match(v.replace("_", ".")) if isinstance(v, str) and len(v) < _MAX_LEN else None
    return _VKey(_items(m.group(1) if m else v))


_PLAT_RE = re.compile(r"v?(\d+(?:\.\d+)+)[-_](?=\d)")


def _platform(tag: str, artifact_id: str) -> int | None:
    """End of a platform-version prefix the artifact names (v1.20.1- of v1.20.1-1.119.0 for
    cc-tweaked-1.20.1-core); None without one."""
    m = _PLAT_RE.match(tag)
    if m and artifact_id and f"-{m.group(1)}-" in f"-{artifact_id.lower()}-":
        return m.end()
    return None


def _strip_tag(tag: str, artifact_id: str, repo_name: str, dominant: str | None = None) -> str | None:
    if (end := _platform(tag, artifact_id)) is not None:
        return tag[end:]
    if _PLAT_RE.match(tag) and re.search(r"-\d+(?:\.\d+)+-", f"-{(artifact_id or '').lower()}-"):
        return None  # another platform's build (v1.21.1-1.119.0 for the 1.20.1 artifact)
    s = _strip_known(tag, artifact_id, repo_name)
    if s is not None:
        return s
    sp = _split_tag(tag, artifact_id)
    if sp and _ok_prefix(sp[0], artifact_id, repo_name, dominant):
        return sp[1].replace("_", ".")
    return None


def _strip_known(tag: str, artifact_id: str, repo_name: str) -> str | None:
    s = tag
    for name in (artifact_id, repo_name):
        for p in (f"rel/{name}-", f"{name}-", f"{name}_"):
            if name and s.startswith(p):
                s = s[len(p):]
                break
        else:
            continue
        break
    else:
        if s.startswith("release-"):
            s = s[len("release-"):]
        elif s[:1] in ("v", "V") and s[1:2].isdigit():
            s = s[1:]
    s = s.replace("_", ".")
    return s if s[:1].isdigit() else None


def _line(v: str) -> tuple | None:
    toks = _items(v)[:2]
    if len(toks) == 2 and all(t[0] == 4 for t in toks):
        return (toks[0][1], toks[1][1])
    return None


def next_tag_in_line(version: str, tags: list[str], artifact_id: str, repo_name: str) -> str | None:
    """The first tag after an untagged release of the same line (9.0.2 for an untagged 9.0.1,
    perfecto-1.20 for 1.18): its range from the previous release still holds the fix."""
    t = next_tag_after(version, tags, artifact_id, repo_name)
    parsed = t and _strip_tag(t, artifact_id, repo_name, _dominant_prefix(tags))
    if not parsed:
        return None
    a, b = _numbers(version_key(version)), _numbers(version_key(parsed))
    return t if len(a) >= 2 and a[:-1] == b[:len(a) - 1] else None


def next_tag_after(version: str, tags: list[str], artifact_id: str, repo_name: str) -> str | None:
    base = version_key(version)
    line = _line(version)
    dominant = _dominant_prefix(tags)
    higher: list[tuple] = []
    for t in tags:
        parsed = _strip_tag(t, artifact_id, repo_name, dominant)
        if parsed is None:
            continue
        k = version_key(parsed)
        if k > base:
            higher.append((k, t, parsed))
    if not higher:
        return None
    major = _numbers(base)[:1]
    higher = [h for h in higher if _numbers(h[0])[:1] == major]  # 8.5.100 is never fixed by 9.0.0
    higher.sort(key=lambda x: (x[0], x[1]))
    # Prefer release tags; fall back to pre-releases only when none exist.
    releases = [h for h in higher if not any(t[0] == 0 for t in h[0].items)]
    # a pre-release only on the same line (not log4j's abandoned 1.3alpha after 1.2.17)
    pres = [h for h in higher if line is not None and _line(h[2]) == line]
    for pool in (releases, pres):
        if line is not None:
            for k, t, parsed in pool:
                if _line(parsed) == line:
                    return t
        if pool:
            return pool[0][1]
    return None


def prev_tag_before(version: str, tags: list[str], artifact_id: str, repo_name: str) -> str | None:
    """Highest release tag strictly below `version` (the last vulnerable release before a fix).
    Pre-release tags are ignored; None if no lower release tag exists."""
    base = version_key(version)
    fixed_pre = any(item[0] == 0 for item in base.items)
    dominant = _dominant_prefix(tags)
    lower = []
    for t in tags:
        parsed = _strip_tag(t, artifact_id, repo_name, dominant)
        if parsed is None:
            continue
        k = version_key(parsed)
        if fixed_pre and k.items[:len(base.items)] == base.items:
            continue  # the fixed pre-release's own votes (2.11.0.M5-RC2 for M5) precede no fix
        # a pre-release fix (4.0-beta2) follows the previous pre-release (4.0-beta1)
        if k < base and (fixed_pre or not any(item[0] == 0 for item in k.items)):
            lower.append((k, t))
    # release candidates of lower versions newer than every lower release: projects that tag only
    # votes (atlas, hop 2.7.0-rc1 above V0.30, openmeetings 4.0.1RC1)
    nums = _numbers(base)
    depth = max(len(nums), 2)
    top_rel = max((_at(k, depth) for k, _ in lower), default=())
    lower += [(version_key(p), t) for t in tags
              if (p := _strip_tag(t, artifact_id, repo_name, dominant)) is not None
              and top_rel < _at(version_key(p), depth) < _at(base, depth) and version_key(p) < base
              and (version_key(p), t) not in lower]
    if not lower:
        return None
    # shiro-root-1.5.1 over shiro-root-1.5.1-release-vote2, 17.0.0 over the 17.0.0-6 build:
    # unknown words or extra numbers mark non-releases
    clean = [x for x in lower if not any(item[0] == 2 for item in x[0].items)
             and not re.search(r"\d(?:\.\d+)+[-+]\d+$", x[1])]
    best = max(lower, key=lambda x: (x[0], x[1]))
    if clean:
        top = max(clean, key=lambda x: (x[0], x[1]))
        if _at(top[0], depth) == _at(best[0], depth):
            return top[1]
    return best[1]


def _at(k, depth: int) -> tuple:
    """The first `depth` numbers of a version key, zero-padded (17.0.0 -> (17, 0, 0))."""
    n = _numbers(k)[:depth]
    return n + (0,) * (depth - len(n))


def _numbers(k) -> tuple:
    """Leading numbers of a version key: (1, 5, 1) for 1.5.1-release-vote2."""
    out = []
    for i in k.items:
        if i[0] != 4:
            break
        out.append(i[1])
    return tuple(out)
