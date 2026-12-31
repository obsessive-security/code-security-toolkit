"""Upstream code licenses for materialized fixes.

For every selected file of every fix, locate its upstream license at the fixed commit (and parent
commit when different):
  1. Nearest license file in the file's directory or an ancestor (LICENSE*, LICENCE*, LICENSING*,
     COPYING*, UNLICENSE*, LGPL*, GPL*, copyright.txt), excluding source files and third-party
     binary notices.
  2. Common root license subdirs at the same commit (legal/, license/, licenses/, LICENSES/,
     src/dist/, src/docs/dist/).
  3. Nearest ancestor pom.xml <licenses> block.
  4. Fallback to the repo's HEAD root / common subdirs (recorded as source="head_license_file").

Output (re-runnable; never touches manifest.json, which materialize owns):
  <adv>/licenses.json                  per fix, per file: spdx, source, license path, blob
  <dataset>/_licenses/<blob>.txt       each distinct license text stored once

Trees are read offline (one `git ls-tree` per repo+commit); missing license blobs are batch-fetched
once per repo through gitrepo's git runner unless `--no-fetch` is set.
"""
from __future__ import annotations

import json
import re
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath

from osvtool import paths
from osvtool.repositories.gitrepo import CLONE_TIMEOUT, GitError, Repo, RepoCache, repos_root, run_git
from osvtool.jsonio import read_json

LICENSE_NAME = re.compile(
    r"^(?:(?:un)?licen[cs](?:e|ing)|copying|lgpl|gpl|copyright)(?:[._-].*)?$", re.I
)
_EXCLUDE_EXT = frozenset({
    ".java", ".kt", ".kts", ".scala", ".groovy", ".jsp", ".jspx", ".js", ".ts", ".py",
    ".rb", ".c", ".h", ".cpp", ".go", ".rs", ".xml", ".json", ".csv", ".yml", ".yaml",
    ".properties", ".class", ".jar", ".png", ".jpg", ".gif", ".svg", ".pdf", ".sh",
})
_EXCLUDE_SUB = (
    "3rd-part", "3rdpart", "third-part", "thirdpart", "-bin", "_bin", "binary",
    "protobuf", "junit", "dependencies", "notice",
)
_EXTRA_DIRS = (
    "legal", "license", "licenses", "LICENSES", "src/dist", "src/docs/dist",
    "src/main/resources/META-INF", "distribution/src/main/release",
)
_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_WS = re.compile(r"\s+")

# (spdx, phrase): earliest match in the normalized text wins, so a root LICENSE that starts with
# Apache-2.0 and appends third-party MIT/BSD notices stays Apache-2.0.
_TEXT_RULES: list[tuple[str, str]] = [
    ("SSPL-1.0", "server side public license"),
    ("Elastic-2.0", "elastic license 2.0"),
    ("Elastic-2.0", "elastic license, version 2.0"),
    ("ECL-2.0", "educational community license"),
    ("AGPL-3.0", "gnu affero general public license"),
    ("LGPL-3.0", "gnu lesser general public license version 3"),
    ("LGPL-3.0", "gnu lesser general public license, version 3"),
    ("LGPL-2.1", "gnu lesser general public license version 2.1"),
    ("LGPL-2.1", "gnu lesser general public license, version 2.1"),
    ("LGPL-2.0", "gnu library general public license"),
    ("LGPL-3.0", "gnu lesser general public license"),
    ("GPL-3.0", "gnu general public license version 3"),
    ("GPL-3.0", "gnu general public license, version 3"),
    ("GPL-2.0", "gnu general public license version 2"),
    ("GPL-2.0", "gnu general public license, version 2"),
    ("GPL-3.0", "gnu general public license"),
    ("Apache-2.0", "apache license version 2.0"),
    ("Apache-2.0", "apache license, version 2.0"),
    ("Apache-2.0", "apache license 2.0"),
    ("Apache-2.0", "licensed under the apache license, version 2"),
    ("Apache-2.0", "licensed under the apache license"),
    ("Apache-1.1", "apache software license, version 1.1"),
    ("MPL-2.0", "mozilla public license version 2.0"),
    ("MPL-2.0", "mozilla public license, version 2.0"),
    ("MPL-1.1", "mozilla public license version 1.1"),
    ("MPL-1.1", "mozilla public license 1.1"),
    ("EPL-2.0", "eclipse public license - v 2.0"),
    ("EPL-2.0", "eclipse public license version 2.0"),
    ("EPL-2.0", "eclipse public license v2.0"),
    ("EPL-2.0", "eclipse public license - version 2.0"),
    ("EPL-1.0", "eclipse public license - v 1.0"),
    ("EPL-1.0", "eclipse public license v1.0"),
    ("EPL-1.0", "eclipse public license, version 1.0"),
    ("EPL-1.0", "eclipse public license version 1.0"),
    ("BSD-3-Clause", "eclipse distribution license"),
    ("CDDL-1.1", "common development and distribution license (cddl) version 1.1"),
    ("CDDL-1.1", "common development and distribution license version 1.1"),
    ("CDDL-1.0", "common development and distribution license"),
    ("CC0-1.0", "cc0 1.0 universal"),
    ("Unlicense", "this is free and unencumbered software released into the public domain"),
    ("ISC", "permission to use, copy, modify, and/or distribute this software for any purpose"),
    ("MIT", "permission is hereby granted, free of charge, to any person obtaining a copy"),
    ("MIT", "the mit license"),
    ("BSD", "redistribution and use in source and binary forms"),
    ("BSD-3-Clause", "redistribution and use of this software and associated documentation"),
    ("LicenseRef-Public-Domain", "public domain."),
    ("Apache-2.0", "www.apache.org/licenses/license-2.0"),
    ("Apache-2.0", "apache.org/licenses/license-2.0"),
    ("LGPL-2.1", "gnu.org/licenses/old-licenses/lgpl-2.1"),
    ("LGPL-2.1", "gnu.org/licenses/lgpl-2.1"),
    ("LGPL-3.0", "gnu.org/licenses/lgpl-3.0"),
    ("GPL-2.0", "gnu.org/licenses/old-licenses/gpl-2.0"),
    ("GPL-3.0", "gnu.org/licenses/gpl-3.0"),
    ("MPL-2.0", "mozilla.org/mpl/2.0"),
    ("EPL-2.0", "eclipse.org/legal/epl-2.0"),
    ("EPL-1.0", "eclipse.org/legal/epl-v10"),
]

# pom.xml <license><name>/<url> values: whole-word / token matches so "mit" never matches "permitted".
_NAME_RULES: list[tuple[str, str]] = [
    ("AGPL-3.0", "affero"),
    ("LGPL-2.1", "lgpl-2.1"), ("LGPL-2.1", "lgpl 2.1"), ("LGPL-2.1", "lgplv2.1"),
    ("LGPL-2.1", "lesser general public license, version 2.1"),
    ("LGPL-2.1", "lesser general public license version 2.1"),
    ("LGPL-2.1", "lesser general public license v2.1"),
    ("LGPL-3.0", "lgpl-3"), ("LGPL-3.0", "lgpl 3"), ("LGPL-3.0", "lgplv3"),
    ("LicenseRef-LGPL-unversioned", "lesser general public license"),
    ("LicenseRef-LGPL-unversioned", "lgpl"),
    ("GPL-2.0-with-classpath-exception", "classpath exception"),
    ("GPL-2.0-with-classpath-exception", "classpath-exception"),
    ("GPL-2.0", "gpl-2"), ("GPL-2.0", "gpl 2"), ("GPL-2.0", "gpl v2"), ("GPL-2.0", "gplv2"),
    ("GPL-3.0", "gpl-3"), ("GPL-3.0", "gpl 3"), ("GPL-3.0", "gpl v3"), ("GPL-3.0", "gplv3"),
    ("LicenseRef-GPL-unversioned", "general public license"),
    ("LicenseRef-GPL-unversioned", "gpl"),
    ("Apache-2.0", "apache"), ("Apache-2.0", "asl 2"), ("Apache-2.0", "asl-2"), ("Apache-2.0", "asf 2"),
    ("MPL-2.0", "mpl 2"), ("MPL-2.0", "mpl-2"), ("MPL-2.0", "mozilla public license"),
    ("EPL-2.0", "epl-2"), ("EPL-2.0", "epl 2"), ("EPL-2.0", "eclipse public license - v 2"),
    ("EPL-2.0", "eclipse public license v2"), ("EPL-2.0", "eclipse public license 2"),
    ("EPL-2.0", "eclipse public license, version 2"),
    ("EPL-1.0", "epl-1"), ("EPL-1.0", "epl 1"), ("EPL-1.0", "epl-v10"),
    ("EPL-1.0", "eclipse public license - v 1"), ("EPL-1.0", "eclipse public license v1"),
    ("EPL-1.0", "eclipse public license 1"), ("EPL-1.0", "eclipse public license, version 1"),
    ("LicenseRef-EPL-unversioned", "eclipse public license"),
    ("BSD-3-Clause", "eclipse distribution license"), ("BSD-3-Clause", "edl-1"), ("BSD-3-Clause", "edl 1"),
    ("BSD-3-Clause", "bsd-3"), ("BSD-3-Clause", "bsd 3"), ("BSD-3-Clause", "new bsd"), ("BSD-3-Clause", "revised bsd"),
    ("BSD-2-Clause", "bsd-2"), ("BSD-2-Clause", "bsd 2"), ("BSD-2-Clause", "simplified bsd"),
    ("LicenseRef-BSD-unversioned", "bsd"),
    ("CDDL-1.1", "cddl 1.1"), ("CDDL-1.1", "cddl-1.1"),
    ("CDDL-1.0", "cddl"), ("CDDL-1.0", "common development and distribution"),
    ("MIT", "mit"), ("ISC", "isc"), ("CC0-1.0", "cc0"), ("Unlicense", "unlicense"),
]
_NAME_RES = [(spdx, re.compile(rf"(?<![a-z0-9]){re.escape(p)}(?![a-z0-9])")) for spdx, p in _NAME_RULES]

_POM_LICENSES = re.compile(r"<licenses>(.*?)</licenses>", re.S | re.I)
_POM_LICENSE = re.compile(r"<license>(.*?)</license>", re.S | re.I)
_POM_FIELD = re.compile(r"<(name|url)>\s*(.*?)\s*</\1>", re.S | re.I)


def is_license_filename(name: str) -> bool:
    if not LICENSE_NAME.match(name):
        return False
    low = name.lower()
    if PurePosixPath(low).suffix in _EXCLUDE_EXT:
        return False
    if any(sub in low for sub in _EXCLUDE_SUB):
        return False
    return True


def _norm(text: str) -> str:
    return _WS.sub(" ", text.lower().replace("\u2013", "-").replace("\u2014", "-")).strip()


def classify_text(text: str) -> str:
    """SPDX id of a license text, or NOASSERTION."""
    t = _norm(text)
    best: tuple[int, int, str] | None = None
    for order, (spdx, phrase) in enumerate(_TEXT_RULES):
        pos = t.find(phrase)
        if pos >= 0 and (best is None or (pos, order) < best[:2]):
            best = (pos, order, spdx)
    if best is None:
        return "NOASSERTION"
    spdx = best[2]
    if spdx == "BSD":
        spdx = "BSD-3-Clause" if ("neither the name" in t or "endorse or promote" in t) else "BSD-2-Clause"
    if spdx == "GPL-2.0" and "classpath exception" in t:
        spdx = "GPL-2.0-with-classpath-exception"
    if spdx == "LGPL-3.0" and "version 2.1" in t[:1500]:
        spdx = "LGPL-2.1"
    if spdx == "GPL-3.0" and "version 2," in t[:1500]:
        spdx = "GPL-2.0"
    return spdx


def classify_name(name: str) -> str:
    """SPDX id for a short license name/url (pom.xml), or NOASSERTION."""
    t = _norm(name)
    for spdx, rx in _NAME_RES:
        if rx.search(t):
            return spdx
    return "NOASSERTION"


def pom_licenses(pom: str) -> list[str]:
    """SPDX ids declared in a pom.xml <licenses> block (may be several: dual licensing)."""
    m = _POM_LICENSES.search(pom)
    if not m:
        return []
    out = []
    for lic in _POM_LICENSE.findall(m.group(1)):
        fields = " ".join(v for _, v in _POM_FIELD.findall(lic))
        spdx = classify_name(fields)
        if spdx not in out:
            out.append(spdx)
    return out


def ancestors(path: str) -> list[str]:
    """Directories from the file's own dir up to the repo root ('')."""
    parts = PurePosixPath(path).parts[:-1]
    return ["/".join(parts[:i]) for i in range(len(parts), -1, -1)]


def _expr(ids: list[str]) -> str:
    uniq = list(dict.fromkeys(ids))
    return " OR ".join(uniq) if uniq else "NOASSERTION"


def _ls_dirs(repo: Repo, commit: str, dirs: set[str]) -> dict[str, dict[str, str]]:
    """List blobs directly inside each directory in `dirs` at `commit` in one offline git call."""
    if not dirs:
        return {}
    args = ["." if d == "" else f"{d}/" for d in sorted(dirs)]
    by_dir: dict[str, dict[str, str]] = {}
    try:
        raw = repo.run("ls-tree", "-z", commit, "--", *args, lazy_fetch=False)
    except GitError:
        return {}
    for entry in raw.split(b"\0"):
        if not entry:
            continue
        meta, _, full = entry.partition(b"\t")
        parts = meta.split()
        if len(parts) == 3 and parts[1] == b"blob":
            full_s = full.decode("utf-8", "replace")
            parent_d = "" if "/" not in full_s else full_s.rsplit("/", 1)[0]
            bname = full_s.rsplit("/", 1)[-1]
            by_dir.setdefault(parent_d, {})[bname] = parts[2].decode()
    return by_dir


def fetch_missing_blobs(repo: Repo, oids: set[str]) -> int:
    """Batch-fetch any blobs in `oids` absent from a partial clone. Returns count fetched."""
    if not oids:
        return 0
    out = repo.run(
        "cat-file", "--batch-check=%(objectname)", lazy_fetch=False,
        input="\n".join(sorted(oids)).encode() + b"\n",
    )
    missing = [ln.split()[0] for ln in out.decode().splitlines() if ln.endswith(" missing")]
    if not missing:
        return 0
    for i in range(0, len(missing), 20000):
        chunk = missing[i:i + 20000]
        run_git(
            ["--git-dir", str(repo.path), "-c", "fetch.negotiationAlgorithm=noop", "fetch",
             "--no-tags", "--no-write-fetch-head", "--recurse-submodules=no",
             "--filter=blob:none", "origin", "--stdin"],
            timeout=CLONE_TIMEOUT, lazy_fetch=True, mount=repo.path,
            input="\n".join(chunk).encode() + b"\n",
        )
    repo.compact()
    return len(missing)


def _read_blob(repo: Repo, sha: str) -> str | None:
    try:
        return repo.run("cat-file", "blob", sha, lazy_fetch=False).decode("utf-8", "replace")
    except GitError:
        return None


def _pick_candidates(by_dir: dict[str, dict[str, str]], path: str, head_dirs: dict[str, dict[str, str]]) -> tuple[str, list[tuple[str, str]]]:
    """Return (source, [(rel_path, blob_sha), ...]) for one file path using pre-listed trees."""
    ancs = ancestors(path)
    for d in ancs:
        ent = by_dir.get(d, {})
        lfiles = sorted(n for n in ent if is_license_filename(n))
        if lfiles:
            return "license_file", [(f"{d}/{n}" if d else n, ent[n]) for n in lfiles]
    for sub in _EXTRA_DIRS:
        ent = by_dir.get(sub, {})
        lfiles = sorted(n for n in ent if is_license_filename(n))
        if lfiles:
            return "license_file", [(f"{sub}/{n}", ent[n]) for n in lfiles]
    poms = [(f"{d}/pom.xml" if d else "pom.xml", by_dir[d]["pom.xml"]) for d in ancs if "pom.xml" in by_dir.get(d, {})]
    if poms:
        return "pom", poms
    for sub in ("", *_EXTRA_DIRS):
        ent = head_dirs.get(sub, {})
        lfiles = sorted(n for n in ent if is_license_filename(n))
        if lfiles:
            return "head_license_file", [(f"{sub}/{n}" if sub else n, ent[n]) for n in lfiles]
    return "none", []


def resolve_repo_licenses(
    repo: Repo,
    queries: list[tuple[str, str]],
    store: Path,
    *,
    fetch: bool = True,
) -> dict[tuple[str, str], dict]:
    """Resolve licenses for all (commit, path) queries in one repo.

    Pass 1 lists trees offline (one git call per commit). Pass 2 batch-fetches any missing
    candidate blobs once for the repo. Pass 3 classifies blobs and saves each unique text once.
    """
    dirs_by_commit: dict[str, set[str]] = {}
    for commit, path in queries:
        s = dirs_by_commit.setdefault(commit, set(_EXTRA_DIRS))
        s.update(ancestors(path))

    trees = {c: _ls_dirs(repo, c, dirs) for c, dirs in dirs_by_commit.items()}
    head_dirs: dict[str, dict[str, str]] = {}

    picks: dict[tuple[str, str], tuple[str, list[tuple[str, str]]]] = {}
    need_head = False
    for q in queries:
        src, items = _pick_candidates(trees.get(q[0], {}), q[1], {})
        if src == "none":
            need_head = True
        picks[q] = (src, items)

    if need_head:
        head_dirs = _ls_dirs(repo, "HEAD", {"", *_EXTRA_DIRS})
        for q, (src, _) in list(picks.items()):
            if src == "none":
                picks[q] = _pick_candidates(trees.get(q[0], {}), q[1], head_dirs)

    # Also check ancestor pom.xml fallback if a pom had no <licenses> block (rare) or license file was NOASSERTION
    oids = {sha for _, items in picks.values() for _, sha in items}
    fetch_error: str | None = None
    if fetch and oids:
        try:
            fetch_missing_blobs(repo, oids)
        except GitError as e:
            fetch_error = str(e)

    blob_spdx: dict[str, str] = {}
    pom_spdx: dict[str, list[str]] = {}
    results: dict[tuple[str, str], dict] = {}

    for q, (src, items) in picks.items():
        if src == "none":
            results[q] = {"spdx": "NOASSERTION", "source": "none", "files": []}
            continue
        if src == "pom":
            # Walk ancestor poms nearest-first until one declares <licenses>.
            chosen_rel, chosen_sha, ids = items[0][0], items[0][1], []
            for rel, sha in items:
                if sha not in pom_spdx:
                    text = _read_blob(repo, sha)
                    pom_spdx[sha] = pom_licenses(text) if text is not None else []
                cand_ids = [x for x in pom_spdx[sha] if x != "NOASSERTION"]
                if cand_ids:
                    chosen_rel, chosen_sha, ids = rel, sha, cand_ids
                    break
            entry = {"spdx": _expr(ids), "source": "pom", "files": [{"path": chosen_rel, "blob": chosen_sha}]}
            if fetch_error and not ids:
                entry["error"] = fetch_error
            results[q] = entry
            continue

        found = []
        for rel, sha in items:
            if sha not in blob_spdx:
                text = _read_blob(repo, sha)
                resolved_symlink = False
                if text is not None and len(text) < 256 and "\n" not in text.strip():
                    # Symlink blob pointing to another repo path (e.g. src/main/resources/META-INF/LICENSE)
                    target = text.strip()
                    if "/" in target and not target.startswith(("/", "..")):
                        tcommit = "HEAD" if src == "head_license_file" else q[0]
                        try:
                            target_text = repo.run("cat-file", "blob", f"{tcommit}:{target}", lazy_fetch=fetch).decode("utf-8", "replace")
                            if target_text:
                                text = target_text
                                resolved_symlink = True
                        except GitError:
                            pass
                if text is None:
                    blob_spdx[sha] = "ERROR"
                else:
                    blob_spdx[sha] = classify_text(text)
                    out_file = store / f"{sha}.txt"
                    if resolved_symlink or not out_file.exists():
                        out_file.write_text(text, encoding="utf-8")
            found.append({"path": rel, "blob": sha, "spdx": blob_spdx[sha]})
        ids = [x["spdx"] for x in found if x["spdx"] not in ("NOASSERTION", "ERROR")]
        entry = {"spdx": _expr(ids), "source": src, "files": found}
        if fetch_error and not ids:
            entry["error"] = fetch_error
        results[q] = entry

    return results


def build_all(
    root: Path,
    cache: RepoCache,
    *,
    ids: set[str] | None = None,
    workers: int = 4,
    fetch: bool = True,
    force: bool = False,
) -> tuple[int, int, int]:
    """Compute and write `<adv>/licenses.json` for materialized advisories. Returns (written, skipped, failed)."""
    store = root / "_licenses"
    store.mkdir(exist_ok=True)
    dirs = [d for d in sorted(root.iterdir()) if (d / "manifest.json").exists()]
    if ids:
        dirs = [d for d in dirs if d.name in ids]

    pending: list[tuple[Path, dict]] = []
    skipped = 0
    for d in dirs:
        if (d / "licenses.json").exists() and not force:
            skipped += 1
            continue
        m = read_json(d / "manifest.json")
        if not isinstance(m, dict) or not m.get("fixes"):
            skipped += 1
            continue
        pending.append((d, m))

    # Group all (commit, path) queries by repo so each repo is processed once on one worker.
    repo_queries: dict[str, tuple[Repo, set[tuple[str, str]]]] = {}
    for _, m in pending:
        for fix in m["fixes"]:
            url = fix.get("repo") or ""
            repo = cache.existing(url)
            commit, parent = fix.get("commit") or "", fix.get("parent") or ""
            if repo is None or not _HEX40.match(commit):
                continue
            _, qset = repo_queries.setdefault(url, (repo, set()))
            for f in fix.get("files") or []:
                side = commit if f.get("change") != "deleted" else parent
                if _HEX40.match(side):
                    qset.add((side, f["path"]))
                if _HEX40.match(parent) and f.get("change") != "added":
                    qset.add((parent, f.get("old_path") or f["path"]))

    resolved_by_repo: dict[str, dict[tuple[str, str], dict]] = {}
    failed = 0

    def _run_repo(item: tuple[str, tuple[Repo, set[tuple[str, str]]]]) -> tuple[str, dict | Exception]:
        url, (repo, qset) = item
        try:
            return url, resolve_repo_licenses(repo, sorted(qset), store, fetch=fetch)
        except Exception as e:
            return url, e

    items = list(repo_queries.items())
    with ThreadPoolExecutor(max(1, workers)) as ex:
        for i, (url, res) in enumerate(ex.map(_run_repo, items), 1):
            if isinstance(res, Exception):
                failed += 1
                print(f"repo {url}: {type(res).__name__}: {res}", file=sys.stderr)
            else:
                resolved_by_repo[url] = res
            if i % 50 == 0 or i == len(items):
                print(f"repos: {i}/{len(items)} failed={failed}", file=sys.stderr)

    written = 0
    for d, m in pending:
        out: dict = {"fixes": {}}
        for fix in m["fixes"]:
            url = fix.get("repo") or ""
            commit, parent = fix.get("commit") or "", fix.get("parent") or ""
            entry: dict = {"repo": url, "commit": commit, "files": {}}
            rmap = resolved_by_repo.get(url)
            if rmap is None or not _HEX40.match(commit):
                entry["error"] = "repo clone missing" if cache.existing(url) is None else "no fixed commit"
                out["fixes"][fix["dir"]] = entry
                continue
            for f in fix.get("files") or []:
                side = commit if f.get("change") != "deleted" else parent
                lic = dict(rmap.get((side, f["path"]), {"spdx": "NOASSERTION", "source": "none", "files": []}))
                if _HEX40.match(parent) and f.get("change") != "added":
                    old = rmap.get((parent, f.get("old_path") or f["path"]))
                    if old and old["spdx"] != lic["spdx"]:
                        lic["vulnerable_spdx"] = old["spdx"]
                entry["files"][f["path"]] = lic
            entry["spdx"] = sorted({x["spdx"] for x in entry["files"].values()})
            out["fixes"][fix["dir"]] = entry
        (d / "licenses.json").write_text(json.dumps(out, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        written += 1

    return written, skipped, failed


def summary(root: Path) -> str:
    c: Counter = Counter()
    src: Counter = Counter()
    for f in root.glob("*/licenses.json"):
        for fix in (read_json(f) or {}).get("fixes", {}).values():
            for lic in fix.get("files", {}).values():
                c[lic["spdx"]] += 1
                src[lic["source"]] += 1
    lines = ["files by license:"] + [f"  {n:6d} {k}" for k, n in c.most_common()]
    lines += ["files by source:"] + [f"  {n:6d} {k}" for k, n in src.most_common()]
    return "\n".join(lines)


def _cmd(args) -> int:
    root = Path(args.dataset)
    cache = RepoCache(repos_root(args.repos_dir), fetch_existing=False)
    written, skipped, failed = build_all(
        root, cache,
        ids=set(args.ids) if args.ids else None,
        workers=args.workers,
        fetch=not args.no_fetch,
        force=args.force,
    )
    print(f"licenses: written={written} skipped={skipped} failed={failed}")
    print(summary(root))
    return 0 if not failed else 1


def add_cli(sub) -> None:
    p = sub.add_parser("licenses", help="find the upstream license of every materialized file")
    p.add_argument("--dataset", default=paths.MAVEN)
    p.add_argument("--repos-dir", default=None)
    p.add_argument("--ids", nargs="+", default=None)
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--no-fetch", action="store_true", help="do not fetch missing license blobs from remotes")
    p.add_argument("--force", action="store_true", help="recompute existing licenses.json")
    p.set_defaults(func=_cmd)


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Find upstream licenses for materialized fixes")
    ap.add_argument("--dataset", default=paths.MAVEN)
    ap.add_argument("--repos-dir", default=None)
    ap.add_argument("--ids", nargs="+", default=None)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--no-fetch", action="store_true")
    ap.add_argument("--force", action="store_true")
    sys.exit(_cmd(ap.parse_args()))
