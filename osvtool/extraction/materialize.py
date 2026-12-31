"""Stage 2c: write code pairs (file / method / hunk levels) and manifest.json from a judge decision.

Only this module writes `code/**` and `manifest.json`. For every fix the vulnerable side is the
group's `from`, and the fixed side is rebuilt: the vulnerable file plus only the selected hunks
(user decision 1a). Files, methods and hunk diffs are all computed from vulnerable vs rebuilt, so
the three levels show the same change.
"""
from __future__ import annotations

import json
import posixpath
import re
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from osvtool import PIPELINE_VERSION, paths
from osvtool.review.decision import validate
from osvtool.extraction.diffs import FileDiff, Hunk, hunk_hash, parse as parse_diff, patch_id, render, split_lines
from osvtool.extraction.filekind import file_kind, is_test, language
from osvtool.repositories.gitrepo import EMPTY_TREE, GitError, Repo, RepoCache, run_git
from osvtool.jsonio import write_json_atomic
from osvtool.resolution.candidates import fix_endpoints, fix_repo_url, members
from osvtool.extraction.methods import Method, extract, safe_filename

MANIFEST_SCHEMA_PATH = Path(__file__).parents[1] / "schemas" / "manifest.schema.json"
MAX_MESSAGE = 4096
_CVE_RE = re.compile(r"^CVE-(\d{4})-")
_FAMILIES = [("org.jenkins-ci", "jenkins"), ("io.jenkins", "jenkins"), ("org.apache.", "apache"),
             ("com.liferay", "liferay"), ("org.springframework", "spring"), ("org.xwiki", "xwiki"),
             ("org.keycloak", "keycloak")]


class MaterializeError(Exception):
    pass


# ---------------------------------------------------------------- paths

def safe_out(root: Path, *parts: str) -> Path | None:
    """root/parts... if it stays inside root without passing through a symlink; else None."""
    rel = posixpath.join(*parts)
    if rel.startswith("/") or "\0" in rel:
        return None
    segs = [s for s in rel.split("/") if s not in ("", ".")]
    if any(s == ".." for s in segs):
        return None
    cur = root
    for s in segs:
        cur = cur / s
        if cur.is_symlink():
            return None
    try:
        cur.resolve().relative_to(root.resolve())
    except ValueError:
        return None
    return cur


def _write(root: Path, errors: list[str], data: bytes, *parts: str) -> str | None:
    out = safe_out(root, *parts)
    if out is None:
        errors.append(f"unsafe output path skipped: {posixpath.join(*parts)!r}")
        return None
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
    except OSError as e:
        errors.append(f"cannot write {posixpath.join(*parts)!r}: {e}")
        return None
    return str(out.relative_to(root.parent))


def _rm_code(adv_dir: Path) -> None:
    code = adv_dir / "code"
    if code.is_symlink() or code.is_file():
        code.unlink()
    elif code.exists():
        shutil.rmtree(code)


# ---------------------------------------------------------------- osv labels

def osv_fields(osv: dict) -> dict:
    """Advisory labels taken from osv.json (ids, packages, CWEs, severity, project family)."""
    aliases = [a for a in osv.get("aliases") or [] if isinstance(a, str)]
    ids = [osv.get("id", "")] + aliases
    cve_year = next((int(m.group(1)) for a in ids if (m := _CVE_RE.match(a or ""))), None)
    packages = []
    for a in osv.get("affected") or []:
        name = ((a or {}).get("package") or {}).get("name")
        if name and name not in packages:
            packages.append(name)
    ds = osv.get("database_specific") or {}
    cwes = list(ds.get("cwe_ids") or [])
    if not cwes:
        for a in osv.get("affected") or []:
            for c in ((a or {}).get("database_specific") or {}).get("cwes") or []:
                if isinstance(c, dict) and c.get("cwe_id") and c["cwe_id"] not in cwes:
                    cwes.append(c["cwe_id"])
    family = "other"
    for pkg in packages:
        family = next((f for p, f in _FAMILIES if pkg.startswith(p)), "other")
        if family != "other":
            break
    return {
        "id": osv.get("id"), "aliases": aliases, "cve_year": cve_year, "packages": packages,
        "osv_modified": osv.get("modified"), "summary": osv.get("summary"),
        "details": osv.get("details"), "cwe_ids": cwes, "severity": ds.get("severity"),
        "cvss_vectors": [s.get("score") for s in osv.get("severity") or []
                         if isinstance(s, dict) and s.get("score")],
        "project_family": family,
    }


def _base_manifest(osv: dict, status: str, run_info: dict, reason: str | None) -> dict:
    m = osv_fields(osv)
    m.update({
        "status": status, "reason": reason, "notes": None,
        "problem_text": None, "cwe_primary": None, "vuln_class": None, "detectability": None,
        "incomplete_fix_of": None, "code_hints": [],
        "repo": None, "repo_source": None, "fixes": [],
        "file_kinds_touched": [], "languages": [], "has_java": False, "has_kotlin": False,
        "errors": [], "pipeline_version": PIPELINE_VERSION,
    })
    m["judge"] = run_info.get("judge")
    m["judge_model"] = run_info.get("judge_model")
    m["judge_attempts"] = list(run_info.get("judge_attempts") or [])
    m["judge_cost_usd"] = run_info.get("judge_cost_usd")
    m["prompt_hash"] = run_info.get("prompt_hash")
    m["created_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return m


def _save(adv_dir: Path, manifest: dict) -> dict:
    write_json_atomic(adv_dir / "manifest.json", manifest)
    return manifest


def write_status_manifest(adv_dir: Path, status: str, run_info: dict, reason: str) -> dict:
    adv_dir = Path(adv_dir)
    try:
        osv = json.loads((adv_dir / "osv.json").read_bytes())
        if not isinstance(osv, dict):
            raise ValueError("osv.json is not an object")
    except (OSError, ValueError):
        osv = {"id": adv_dir.name}  # unreadable advisory: still record a status
    _rm_code(adv_dir)
    return _save(adv_dir, _base_manifest(osv, status, run_info or {}, reason))


# ---------------------------------------------------------------- git helpers

def _blob(repo: Repo, sha: str, path: str | None) -> bytes | None:
    if path is None or sha == EMPTY_TREE:
        return None
    return repo.run("cat-file", "blob", f"{sha}:{path}")


def _no_index_diff(tmp: Path, a: str, b: str) -> bytes:
    """git diff --no-index between two relative paths inside tmp (either may be /dev/null)."""
    return run_git(["diff", "--no-index", "--no-prefix", "-U3", "-M", "--no-color", "--no-ext-diff",
                    "--", a, b], cwd=tmp, ok=(0, 1))


def _apply(tmp: Path, patch: str) -> str | None:
    """Apply patch inside tmp; None on success, else the error text."""
    try:
        run_git(["apply", "--whitespace=nowarn", "--unsafe-paths", "-"], cwd=tmp,
                input=patch.encode("utf-8", "surrogateescape"))
    except GitError as e:
        return str(e)[-500:]
    return None


def _is_symlink(fd: FileDiff) -> bool:
    return any(t in fd.header for t in (" 120000\n", " 120000 ", "mode 120000"))


def _changed_lines(h: Hunk) -> tuple[list[int], list[int]]:
    """Old-side line numbers of '-' lines and new-side line numbers of '+' lines. No anchors for
    pure insertions/deletions: the hunk's first line is a context line up to 3 lines away and
    tagged unrelated neighbour methods. The other side of a method is found by signature."""
    old_ln, new_ln = h.old_start, h.new_start
    olds, news = [], []
    for line in split_lines(h.text)[1:]:
        tag = line[:1]
        if tag == "-":
            olds.append(old_ln)
            old_ln += 1
        elif tag == "+":
            news.append(new_ln)
            new_ln += 1
        elif tag == "\\":
            continue
        else:
            old_ln += 1
            new_ln += 1
    return olds, news


def _overlap(m: Method, lines: list[int]) -> bool:
    return any(m.start_line <= ln <= m.end_line for ln in lines)


# ---------------------------------------------------------------- per file

def _rebuild(fd: FileDiff, sel, vuln: bytes | None, upstream: bytes | None, tmp: Path) -> dict:
    """Rebuilt fixed side for one file. Returns {fixed, rebuilt, rebuild_error, unselected}."""
    all_idx = [h.index for h in fd.hunks]
    chosen = all_idx if sel == "all" else sorted(set(sel))
    if fd.binary or _is_symlink(fd) or not fd.hunks or fd.change in ("added", "deleted"):
        return {"fixed": upstream, "rebuilt": False, "rebuild_error": None,
                "unselected": False, "chosen": all_idx}
    work = tmp / "apply"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir()
    old_rel = fd.old_path or fd.path
    target = safe_out(work, old_rel)
    if target is None:
        return {"fixed": upstream, "rebuilt": False, "rebuild_error": "unsafe path",
                "unselected": chosen != all_idx, "chosen": all_idx}
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(vuln or b"")
    err = _apply(work, render([fd], {fd.path: chosen}))
    new_file = safe_out(work, fd.new_path or fd.path)
    if err is None and new_file is not None and new_file.exists():
        rebuilt = new_file.read_bytes()
        if chosen == all_idx and rebuilt != upstream:
            return {"fixed": upstream, "rebuilt": False, "unselected": False, "chosen": all_idx,
                    "rebuild_error": "full selection did not reproduce upstream; used upstream"}
        return {"fixed": rebuilt, "rebuilt": True, "rebuild_error": None, "unselected": False,
                "chosen": chosen}
    return {"fixed": upstream, "rebuilt": False, "rebuild_error": f"apply failed: {err}",
            "unselected": chosen != all_idx, "chosen": all_idx}


def _final_diff(fd: FileDiff, vuln: bytes | None, fixed: bytes | None, tmp: Path) -> list[FileDiff]:
    work = tmp / "final"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir()
    old_rel, new_rel = fd.old_path or fd.path, fd.new_path or fd.path
    a = b = "/dev/null"
    if vuln is not None:
        pa = safe_out(work, "a", old_rel)
        pa.parent.mkdir(parents=True, exist_ok=True)
        pa.write_bytes(vuln)
        a = posixpath.join("a", old_rel)
    if fixed is not None:
        pb = safe_out(work, "b", new_rel)
        pb.parent.mkdir(parents=True, exist_ok=True)
        pb.write_bytes(fixed)
        b = posixpath.join("b", new_rel)
    if a == b == "/dev/null":
        return []
    return parse_diff(_no_index_diff(work, a, b))


def _decl_re(prefix: str) -> re.Pattern:
    """Class, field, constant and method declarations on lines starting with `prefix`."""
    mods = (r"(?:public|protected|private|static|final|abstract|synchronized|transient|volatile|val|var"
            r"|fun|const|override|internal)")
    return re.compile(rf"^{prefix}\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:(?:{mods})\s+)*"
                      rf"(?:(?:class|interface|enum|record)\s+([A-Za-z_]\w*)"
                      rf"|(?:{mods})\s+[\w<>\[\],.? ]*?\b([A-Za-z_]\w*)\s*(?:=|;|\(|:))", re.M)


_ADDED, _REMOVED, _ANY = _decl_re(r"\+"), _decl_re("-"), _decl_re("")


def _names(rx: re.Pattern, text: str) -> set[str]:
    return {m.group(1) or m.group(2) for m in rx.finditer(text)} - {None}


def _unresolved(fd: FileDiff, chosen: list[int], vuln: bytes | None, fixed: bytes | None) -> list[str]:
    """Names the hunk selection leaves dangling in the rebuilt fixed file, which then does not
    compile: a use kept while its new declaration sits in a dropped hunk, or a declaration removed
    by a kept hunk while a dropped hunk would have removed its uses. Textual, Java and Kotlin."""
    if fixed is None:
        return []
    kept = "".join(h.text for h in fd.hunks if h.index in chosen)
    dropped = "".join(h.text for h in fd.hunks if h.index not in chosen)
    text = fixed.decode("utf-8", "replace")
    old = vuln.decode("utf-8", "replace") if vuln is not None else ""
    declared_now = _names(_ANY, text)
    used = lambda n, t: re.search(rf"\b{re.escape(n)}\b", t) is not None  # noqa: E731
    out = {n for n in _names(_ADDED, dropped) if not used(n, old) and used(n, text)}
    out |= {n for n in _names(_REMOVED, kept) if n not in declared_now and not _loosely_declared(n, text)
            and used(n, text)}
    return sorted(out)


def _loosely_declared(name: str, text: str) -> bool:
    """`Type name =`, `Type name;`, `Type name(`, `name: Type` anywhere: also local variables and
    parameters, which carry no modifier."""
    n = re.escape(name)
    return re.search(rf"[\w>\]]\s+{n}\s*(?:=|;|\(|,|\))|\b(?:val|var|fun)\s+{n}\b", text) is not None


def _file_entry(fd: FileDiff, sel, repo: Repo, frm: str, to: str, c: str, code: Path,
                tmp: Path, errors: list[str]) -> tuple[dict, str, list[dict]]:
    path = fd.path
    vuln = _blob(repo, frm, fd.old_path) if fd.change != "added" else None
    upstream = _blob(repo, to, fd.new_path) if fd.change != "deleted" else None
    rb = _rebuild(fd, sel, vuln, upstream, tmp)
    fixed = rb["fixed"]
    lang = language(path)
    entry = {
        "path": path, "old_path": fd.old_path if fd.old_path != fd.new_path else None,
        "change": fd.change, "file_kind": file_kind(path), "language": lang,
        "is_test": is_test(path), "binary": fd.binary, "symlink": _is_symlink(fd),
        "rebuilt": rb["rebuilt"], "rebuild_error": rb["rebuild_error"],
        "dropped_hunks": [i for i in (h.index for h in fd.hunks) if i not in rb["chosen"]],
        "contains_unselected_changes": rb["unselected"],
        "unresolved_symbols": (_unresolved(fd, rb["chosen"], vuln, fixed)
                               if lang in ("java", "kotlin") and rb["rebuilt"] else []),
        "sources": {"vulnerable": None, "fixed": None, "fixed_upstream": None},
        "hunks": [],
    }
    # declarations of the whole fix decide (a method moved into a selected superclass is fine)
    entry["_fixed_text"] = fixed.decode("utf-8", "replace") if fixed is not None else ""
    entry["_declared"] = _names(_ANY, entry["_fixed_text"])
    if vuln is not None:
        entry["sources"]["vulnerable"] = _write(code, errors, vuln, "sources", "vulnerable", c, fd.old_path)
    if fixed is not None:
        entry["sources"]["fixed"] = _write(code, errors, fixed, "sources", "fixed", c, fd.new_path)
    if upstream is not None and upstream != fixed:
        entry["sources"]["fixed_upstream"] = _write(code, errors, upstream, "sources", "fixed_upstream",
                                                    c, fd.new_path)
    final = [] if (fd.binary or entry["symlink"]) else _final_diff(fd, vuln, fixed, tmp)
    patch = "".join(f.header + "".join(h.text for h in f.hunks) for f in final)
    if fd.binary or entry["symlink"]:
        patch = fd.header  # header-only record of a binary / symlink change
    hunks = [h for f in final for h in f.hunks]
    for h in hunks:
        rel = _write(code, errors, (final[0].header + h.text).encode("utf-8", "surrogateescape"),
                     "diffs", c, f"{path}.hunk-{h.index:02d}.diff")
        entry["hunks"].append({"index": h.index, "header": h.header.rstrip("\n"),
                               "old_start": h.old_start, "old_len": h.old_len,
                               "new_start": h.new_start, "new_len": h.new_len,
                               "path": rel, "hunk_hash": hunk_hash(h), "methods": []})
    methods = []
    if lang in ("java", "kotlin") and not fd.binary and not entry["symlink"] and hunks:
        methods = _methods(entry, hunks, vuln, fixed, fd, lang, c, code, errors)
    return entry, patch, methods


def _methods(entry, hunks, vuln, fixed, fd, lang, c, code, errors) -> list[dict]:
    v_all = extract(vuln, lang, filename=fd.old_path) if vuln is not None else []
    f_all = extract(fixed, lang, filename=fd.new_path) if fixed is not None else []
    v_by = {}
    for m in v_all:
        v_by.setdefault(m.signature, m)
    f_by = {}
    for m in f_all:
        f_by.setdefault(m.signature, m)
    touched: dict[str, set[int]] = {}
    for h in hunks:
        olds, news = _changed_lines(h)
        for m in v_by.values():
            if _overlap(m, olds):
                touched.setdefault(m.signature, set()).add(h.index)
        for m in f_by.values():
            if _overlap(m, news):
                touched.setdefault(m.signature, set()).add(h.index)
    out = []
    for sig in sorted(touched, key=lambda s: (min(touched[s]), s)):
        v, f = v_by.get(sig), f_by.get(sig)
        status = "modified" if v and f else ("removed" if v else "added")
        rec = {"signature": sig, "class": (v or f).cls, "file": entry["path"], "language": lang,
               "side_status": status, "hunks": sorted(touched[sig]),
               "vulnerable": None, "fixed": None}
        name = safe_filename(sig, lang)
        for side, m in (("vulnerable", v), ("fixed", f)):
            if m is None:
                continue
            rel = _write(code, errors, m.text.encode("utf-8", "surrogateescape"), "methods", side, c, name)
            rec[side] = {"path": rel, "start_line": m.start_line, "end_line": m.end_line}
        out.append(rec)
    for h in entry["hunks"]:
        h["methods"] = [r["signature"] for r in out if h["index"] in r["hunks"]]
    return out


# ---------------------------------------------------------------- per fix

def _fix_dir(group: list[dict], frm: str, to: str, commit: str | None = None) -> str:
    if commit:
        return to[:12]
    if len(group) == 1 and group[0].get("commit"):
        return group[0]["commit"][:12]
    return f"{frm[:12]}_{to[:12]}"


def _materialize_fix(n: int, fix: dict, cands: dict, repo: Repo, code: Path, tmp: Path,
                     errors: list[str]) -> dict:
    group = members(cands, fix["candidate_ids"])
    commit = fix.get("commit")
    frm, to = fix_endpoints(cands, fix["candidate_ids"], repo, commit)
    c = _fix_dir(group, frm, to, commit)
    files = parse_diff(repo.diff(frm, to))
    sel = {s["path"]: s["hunks"] for s in fix["selected"]}
    entries, patches, methods = [], [], []
    for fd in files:
        key = fd.path if fd.path in sel else (fd.old_path if fd.old_path in sel else None)
        if key is None:
            continue
        try:
            entry, patch, ms = _file_entry(fd, sel[key], repo, frm, to, c, code, tmp, errors)
        except GitError as e:
            errors.append(f"fix {n}: {fd.path}: {e}")
            continue
        entries.append(entry)
        patches.append(patch)
        methods += ms
    declared = set().union(*(e.pop("_declared") for e in entries)) if entries else set()
    fixed_texts = [e.pop("_fixed_text") for e in entries]
    for e in entries:
        e["unresolved_symbols"] = [x for x in e["unresolved_symbols"] if x not in declared
                                   and not any(_loosely_declared(x, t) for t in fixed_texts)]
        if e["unresolved_symbols"]:
            errors.append(f"fix {n}: {e['path']}: kept hunks leave {', '.join(e['unresolved_symbols'])} "
                          f"undeclared (dropped hunks {e['dropped_hunks']})")
    full_patch = "".join(patches)
    diff_rel = _write(code, errors, full_patch.encode("utf-8", "surrogateescape"), "diffs", f"{c}.diff")
    messages = []
    if commit:  # one commit inside a range: its own message, not the range's
        try:
            messages.append(repo.message(to))
        except GitError:
            pass
    for g in group if not commit else []:
        msg = g.get("message") or ""
        if msg and msg not in messages:
            messages.append(msg)
    try:
        commit_date = repo.commit_date(to)
    except GitError:
        commit_date = None
    try:
        pid = patch_id(full_patch) if full_patch.strip() else ""
    except GitError as e:  # a per-fix problem, not a reason to fail the whole advisory
        errors.append(f"fix {n}: patch-id: {e}")
        pid = ""
    return {
        "dir": c, "candidate_ids": fix["candidate_ids"], "range_commit": to if commit else None,
        "fix_source": fix["fix_source"],
        "repo": group[0]["repo"], "commit": to, "parent": None if frm == EMPTY_TREE else frm,
        "commit_date": commit_date, "message": "\n---\n".join(messages)[:MAX_MESSAGE],
        "version_line": next((g.get("version_line") for g in group if g.get("version_line")), None),
        "confidence": fix["confidence"], "selection_reason": fix["selection_reason"],
        "dropped": fix["dropped"], "patch_id": pid,
        "diff_path": diff_rel, "files": entries, "methods": methods,
    }


def materialize(adv_dir: Path, cache: RepoCache, run_info: dict) -> dict:
    adv_dir = Path(adv_dir)
    osv = json.loads((adv_dir / "osv.json").read_bytes())
    cands = json.loads((adv_dir / "candidates.json").read_text(encoding="utf-8", errors="surrogateescape"))
    decision = json.loads((adv_dir / "decision.json").read_text(encoding="utf-8"))
    errs = validate(decision, cands, cache.ensure)  # each fix checked in its own repo
    if errs:
        raise MaterializeError("invalid decision: " + "; ".join(errs[:5]))
    if decision["status"] == "refused":
        raise MaterializeError("refused decisions are handled by the runner")
    if decision.get("needs_commits"):
        raise MaterializeError("provisional decision: it asks for commits to be downloaded first")

    _rm_code(adv_dir)
    m = _base_manifest(osv, decision["status"], run_info or {}, None)
    labels = decision["labels"]
    for k in ("problem_text", "cwe_primary", "vuln_class", "detectability", "incomplete_fix_of"):
        m[k] = labels.get(k)
    m["code_hints"] = list(labels.get("code_hints") or [])
    m["notes"] = decision.get("notes")
    if decision["fixes"]:
        code = adv_dir / "code"
        code.mkdir()
        with tempfile.TemporaryDirectory(prefix="osvtool-mat-") as t:
            for n, fix in enumerate(decision["fixes"], start=1):
                frepo = cache.ensure(fix_repo_url(fix, cands))
                m["fixes"].append(_materialize_fix(n, fix, cands, frepo, code, Path(t), m["errors"]))
        m["repo"] = m["fixes"][0]["repo"]
        m["repo_source"] = next((r["source"] for r in cands.get("repos", [])
                                 if (r.get("url") or "").lower() == (m["repo"] or "").lower()), "commit_ref")
        files = [f for fx in m["fixes"] for f in fx["files"]]
        m["file_kinds_touched"] = sorted({f["file_kind"] for f in files})
        m["languages"] = sorted({f["language"] for f in files})
        m["has_java"] = "java" in m["languages"]
        m["has_kotlin"] = "kotlin" in m["languages"]
    return _save(adv_dir, m)


def _cmd(args) -> int:
    run_info = json.loads(args.run_info) if args.run_info else {}
    try:
        m = materialize(Path(args.adv_dir), RepoCache(Path(args.repos_dir)), run_info)
    except (MaterializeError, GitError, OSError, ValueError) as e:
        print(f"error: {e}")
        return 1
    print(f"{m['id']}: {m['status']}, {len(m['fixes'])} fixes, {len(m['errors'])} errors")
    return 0


def add_cli(sub) -> None:
    p = sub.add_parser("materialize", help="write code/** and manifest.json from decision.json")
    p.add_argument("adv_dir")
    p.add_argument("--repos-dir", default=paths.REPOS)
    p.add_argument("--run-info", default=None, help="JSON object with judge run info")
    p.set_defaults(func=_cmd)
