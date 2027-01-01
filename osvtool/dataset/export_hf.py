"""Export the materialized OSV Maven dataset into a clean, Hugging Face-ready bundle.

Produces flat, Windows-safe tables (Parquet when `pyarrow` is installed, or JSONL / gzipped JSONL)
with no pre-imposed train/test split, while supplying grouping keys (`duplicate_group`, `repo`,
`project_family`, `cve_year`, `commit_date`) so downstream users can build leak-free splits.

Sanitization & enrichment performed during export:
  - Strips local filesystem paths (`/Users/...`, `/home/...`, `/var/folders/...`) from all text.
  - Drops internal `judge_attempts[].log` file paths.
  - Backfills `judge_model` and `judge_cli_version` from judge run logs when available.
  - Maps free-text `vuln_class` to the 28-class canonical taxonomy (`vuln_class` + `vuln_class_raw`).
  - Separates `[link from pkb|nvd]` prefixes out of `commit_message` into `link_source`.
  - Attaches per-file upstream SPDX licenses from `<adv>/licenses.json` and exports all distinct
    upstream license texts in the `licenses` table for notice preservation.
  - Exports distinct judge prompt texts (`prompts` table) recovered from git history by `prompt_hash`.
  - Computes connected-component `duplicate_group` IDs across shared CVEs, commits, and patch IDs.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

from osvtool import paths
from osvtool.review import DEFAULT_PROMPT
from osvtool.jsonio import read_json
from osvtool.dataset.taxonomy import canonicalize_vuln_class

DATASET_CARD_TEMPLATE = Path(__file__).resolve().parent / "DATASET_CARD.md"

_REPOS_PATH_RE = re.compile(r"(?:/Users|/home)/[^\s'\"\]),]+/(repos/[^\s'\"\]),]+)")
_LOCAL_PATH_RE = re.compile(r"(?:/Users|/home|/private/var/folders|/var/folders)/[^\s'\"\]),]+")
_LINK_PREFIX_RE = re.compile(r"^\[link from ([A-Za-z0-9_-]+)\]\s*")
_MODEL_RE = re.compile(r'"model"\s*:\s*"([^"]+)"')
_LEAK_CHECK_RE = re.compile(r"(?:/Users/|/private/var/folders/|/var/folders/)")


def sanitize_text(text: str | None) -> str | None:
    """Replace local filesystem paths with relative repo paths or `<redacted-path>`."""
    if text is None:
        return None
    out = _REPOS_PATH_RE.sub(r"\1", text)
    out = _LOCAL_PATH_RE.sub("<redacted-path>", out)
    return out


def split_link_prefix(message: str | None) -> tuple[str | None, str | None]:
    """Extract `[link from <src>] ` prefix from a commit message, returning (link_source, clean_msg)."""
    if not message:
        return None, message
    m = _LINK_PREFIX_RE.match(message)
    if not m:
        return None, message
    return m.group(1), message[m.end():]


def _read_text(adv_dir: Path, rel: str | None) -> str | None:
    if not rel:
        return None
    p = adv_dir / rel
    if not p.is_file():
        return None
    try:
        return p.read_bytes().decode("utf-8", "replace")
    except OSError:
        return None


def index_judge_metadata(runs_dir: Path) -> dict[tuple[str, str], dict[str, str | None]]:
    """Scan judge logs under `runs_dir` to recover `(adv_id, judge) -> {model, cli_version}`."""
    meta: dict[tuple[str, str], dict[str, str | None]] = {}
    if not runs_dir.is_dir():
        return meta
    patterns = (
        "full/runs-*/judges/*/*.json",
        "judge-pilots/p*/judges/*/*.json",
        "judge-pilot/*/judges/*/*.json",
        "judges/*/*.json",
    )
    for pat in patterns:
        for jpath in sorted(runs_dir.glob(pat)):
            rec = read_json(jpath)
            if not isinstance(rec, dict):
                continue
            adv_id = jpath.parent.name
            judge = rec.get("judge")
            if not judge:
                continue
            key = (adv_id, judge)
            # Prefer accepted attempts over failed ones.
            existing = meta.get(key)
            is_accepted = rec.get("outcome") == "accepted"
            if existing and existing.get("_accepted") and not is_accepted:
                continue
            model = rec.get("model")
            if not model and judge == "claude":
                tpath = jpath.with_suffix(".transcript.jsonl")
                if tpath.is_file():
                    try:
                        # Model appears near the top in the assistant message / init event.
                        chunk = tpath.read_bytes()[:65536].decode("utf-8", "replace")
                        m = _MODEL_RE.search(chunk)
                        if m:
                            model = m.group(1)
                    except OSError:
                        pass
            meta[key] = {
                "model": model,
                "cli_version": rec.get("cli_version"),
                "_accepted": is_accepted,
            }
    return meta


def compute_duplicate_groups(manifests: dict[str, dict]) -> tuple[dict[str, str], dict[str, int]]:
    """Connected components over advisories sharing any CVE alias, (repo, commit), or patch_id.

    Returns (adv_id -> group_id, group_id -> size), where group_id is the smallest adv_id in the
    component.
    """
    parent: dict[str, str] = {aid: aid for aid in manifests}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            if ra < rb:
                parent[rb] = ra
            else:
                parent[ra] = rb

    by_key: dict[tuple[str, str], list[str]] = defaultdict(list)
    for aid, m in sorted(manifests.items()):
        for alias in m.get("aliases") or []:
            if alias:
                by_key[("alias", str(alias))].append(aid)
        for fix in m.get("fixes") or []:
            repo = fix.get("repo") or ""
            commit = fix.get("commit") or ""
            if repo and commit:
                by_key[("commit", f"{repo}@{commit}")].append(aid)
            pid = fix.get("patch_id") or ""
            if pid:
                by_key[("patch_id", pid)].append(aid)

    for aids in by_key.values():
        if len(aids) > 1:
            first = aids[0]
            for other in aids[1:]:
                union(first, other)

    groups: dict[str, str] = {aid: find(aid) for aid in manifests}
    sizes = Counter(groups.values())
    return groups, dict(sizes)


def collect_prompt_versions(repo_root: Path, wanted_hashes: set[str]) -> list[dict[str, Any]]:
    """Recover prompt texts for `wanted_hashes` from git history (and current working tree)."""
    found: dict[str, dict[str, Any]] = {}
    # Older releases stored the prompt at the repository root.
    locations = ("osvtool/review/prompts/ANALYZE.md", "prompts/ANALYZE.md")

    def record(raw: bytes, revision: str | None) -> None:
        digest = hashlib.sha256(raw).hexdigest()
        h = digest[:16]
        if h in wanted_hashes and h not in found:
            found[h] = {"prompt_hash": h, "sha256": digest, "git_commit": revision,
                        "prompt_text": raw.decode("utf-8", "replace")}

    for location in locations:
        try:
            commits = subprocess.check_output(
                ["git", "-C", str(repo_root), "log", "--format=%H", "HEAD", "--branches", "--", location],
                text=True, stderr=subprocess.DEVNULL,
            ).splitlines()
        except (OSError, subprocess.SubprocessError):
            commits = []
        for commit in commits:
            try:
                raw = subprocess.check_output(
                    ["git", "-C", str(repo_root), "show", f"{commit}:{location}"],
                    stderr=subprocess.DEVNULL,
                )
            except (OSError, subprocess.SubprocessError):
                continue
            record(raw, commit)
    for location in locations:
        current = repo_root / location
        if current.is_file():
            record(current.read_bytes(), "HEAD")
    if wanted_hashes - found.keys():
        record(DEFAULT_PROMPT.read_bytes(), None)
    return [found[h] for h in sorted(found)]


def _clean_attempts(attempts: list[dict] | None) -> list[dict]:
    out = []
    for a in attempts or []:
        out.append({
            "judge": a.get("judge"),
            "outcome": a.get("outcome"),
            "error": sanitize_text(a.get("error")),
        })
    return out


def _detect_format(fmt: str) -> str:
    if fmt != "auto":
        return fmt
    try:
        import pyarrow  # noqa: F401
        return "parquet"
    except ImportError:
        return "jsonl.gz"


def _write_table(rows: list[dict[str, Any]], out_dir: Path, config: str, fmt: str) -> Path:
    cfg_dir = out_dir / "data" / config
    cfg_dir.mkdir(parents=True, exist_ok=True)
    if fmt == "parquet":
        import pyarrow as pa
        import pyarrow.parquet as pq
        path = cfg_dir / "full-00000-of-00001.parquet"
        table = pa.Table.from_pylist(rows)
        pq.write_table(table, path, compression="zstd")
        return path
    if fmt == "jsonl.gz":
        path = cfg_dir / "full-00000-of-00001.jsonl.gz"
        with gzip.open(path, "wt", encoding="utf-8", compresslevel=6) as f:
            for r in rows:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        return path
    if fmt == "jsonl":
        path = cfg_dir / "full-00000-of-00001.jsonl"
        with path.open("w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        return path
    raise ValueError(f"unsupported format: {fmt!r}")


_OUR_TEXT_FIELDS = frozenset({
    "reason", "notes", "problem_text", "selection_reason", "rebuild_error", "commit_message", "judge_attempts",
})


def _verify_no_leaks(rows: Iterable[dict[str, Any]], config: str, host_markers: list[str]) -> list[str]:
    """Verify no local host path (home dir / repo root) appears anywhere, and no generic
    `/Users/` or `/var/folders/` path appears in pipeline-authored fields."""
    leaks: list[str] = []
    for i, row in enumerate(rows):
        blob = json.dumps(row, ensure_ascii=False)
        for marker in host_markers:
            if marker and marker in blob:
                leaks.append(f"{config}[{i}]: host marker {marker!r}")
                break
        if len(leaks) >= 10:
            break
        for k in _OUR_TEXT_FIELDS:
            if k in row and row[k]:
                m = _LEAK_CHECK_RE.search(json.dumps(row[k], ensure_ascii=False))
                if m:
                    leaks.append(f"{config}[{i}].{k}: {m.group(0)[:80]}")
                    break
        if len(leaks) >= 10:
            break
    return leaks


def _size_category(n: int) -> str:
    if n < 1_000:
        return "n<1K"
    if n < 10_000:
        return "1K<n<10K"
    if n < 100_000:
        return "10K<n<100K"
    if n < 1_000_000:
        return "100K<n<1M"
    return "1M<n<10M"


def _two_col_table(items: list[tuple[str, int]], col_header: str, val_header: str, limit: int = 20) -> str:
    top = items[:limit]
    rest = items[limit:]
    half = (len(top) + 1) // 2
    left, right = top[:half], top[half:]
    lines = [
        f"| {col_header} | {val_header} | {col_header} | {val_header} |",
        "|---|---:|---|---:|",
    ]
    for i in range(half):
        lk, lv = left[i]
        if i < len(right):
            rk, rv = right[i]
            lines.append(f"| `{lk}` | {lv:,} | `{rk}` | {rv:,} |")
        else:
            lines.append(f"| `{lk}` | {lv:,} | | |")
    if rest:
        tail = ", ".join(f"`{k}` {v:,}" for k, v in rest)
        lines.append("")
        lines.append(f"*(Remaining {len(rest)}: {tail}.)*")
    return "\n".join(lines)


def _license_table(lic_counts: dict[str, int], top_n: int = 11) -> str:
    items = list(lic_counts.items())
    top = items[:top_n]
    other = sum(v for _, v in items[top_n:])
    display = list(top)
    if other:
        display.append(("Other (dual / secondary SPDX)", other))
    half = (len(display) + 1) // 2
    left, right = display[:half], display[half:]
    lines = [
        "| SPDX License | Files | SPDX License | Files |",
        "|---|---:|---|---:|",
    ]
    for i in range(half):
        lk, lv = left[i]
        lfmt = f"`{lk}`" if not lk.startswith("Other ") else lk
        if i < len(right):
            rk, rv = right[i]
            rfmt = f"`{rk}`" if not rk.startswith("Other ") else rk
            lines.append(f"| {lfmt} | {lv:,} | {rfmt} | {rv:,} |")
        else:
            lines.append(f"| {lfmt} | {lv:,} | | |")
    return "\n".join(lines)


def render_dataset_card(
    stats: dict[str, Any],
    *,
    release_label: str = "next",
    template_path: Path = DATASET_CARD_TEMPLATE,
) -> str:
    """Render a Hugging Face dataset card from the tracked template and export stats."""
    tmpl = template_path.read_text(encoding="utf-8")
    rows = stats["rows"]
    status = stats["advisory_status"]
    total = rows["advisories"]
    pending = status.get("pending", 0)
    processed = total - pending
    fixed = status.get("fixed", 0)
    files_n = rows["files"]
    noassertion = stats["file_licenses"].get("NOASSERTION", 0)
    exact_spdx = files_n - noassertion
    processed_pct = f"{(processed / total * 100):.1f}" if total else "0.0"
    exact_spdx_pct = f"{(exact_spdx / files_n * 100):.2f}" if files_n else "0.0"

    status_parts = [f"`{k}`: {v:,}" for k, v in status.items() if k != "pending"]
    status_line = " · ".join(status_parts) if status_parts else "`none`: 0"
    pending_note = (
        f"The remaining {pending:,} advisories appear in `advisories` with `status=\"pending\"` and `processed=false`."
        if pending
        else "All snapshotted advisories in this export have been processed."
    )
    max_rows = max(rows.get("advisories", 0), rows.get("files", 0), rows.get("methods", 0), rows.get("hunks", 0))
    replacements = {
        "{{release_label}}": release_label,
        "{{size_category}}": _size_category(max_rows),
        "{{ext}}": stats["format"],
        "{{advisories_total}}": f"{total:,}",
        "{{processed_count}}": f"{processed:,}",
        "{{processed_pct}}": processed_pct,
        "{{pending_count}}": f"{pending:,}",
        "{{pending_note}}": pending_note,
        "{{fixed_count}}": f"{fixed:,}",
        "{{files_count}}": f"{files_n:,}",
        "{{methods_count}}": f"{rows['methods']:,}",
        "{{hunks_count}}": f"{rows['hunks']:,}",
        "{{licenses_count}}": f"{rows['licenses']:,}",
        "{{prompts_count}}": f"{rows['prompts']:,}",
        "{{repos_count}}": f"{stats['distinct_repos_fixed']:,}",
        "{{dup_clusters}}": f"{stats['duplicate_clusters_multi']:,}",
        "{{status_line}}": status_line,
        "{{vuln_class_table}}": _two_col_table([(k or "unclassified", v) for k, v in stats["vuln_class"].items()], "`vuln_class`", "Count"),
        "{{exact_spdx_pct}}": exact_spdx_pct,
        "{{exact_spdx_count}}": f"{exact_spdx:,}",
        "{{noassertion_count}}": f"{noassertion:,}",
        "{{license_table}}": _license_table(stats["file_licenses"]),
    }
    out = tmpl
    for k, v in replacements.items():
        out = out.replace(k, v)
    return out


def export_dataset(
    dataset_dir: Path,
    out_dir: Path,
    *,
    runs_dir: Path | None = None,
    repo_root: Path | None = None,
    fmt: str = "auto",
    include_pending: bool = True,
    release_label: str = "next",
    omit_unclear_code: bool = True,
) -> dict[str, Any]:
    """Build all HF dataset configs from `dataset_dir` into `out_dir`. Returns export stats."""
    resolved_fmt = _detect_format(fmt)
    judge_meta = index_judge_metadata(runs_dir) if runs_dir else {}

    adv_dirs = [d for d in sorted(dataset_dir.iterdir()) if d.is_dir() and (d / "osv.json").exists()]
    manifests: dict[str, dict] = {}
    licenses_map: dict[str, dict] = {}
    for d in adv_dirs:
        m = read_json(d / "manifest.json")
        if isinstance(m, dict):
            manifests[d.name] = m
        lic = read_json(d / "licenses.json")
        if isinstance(lic, dict):
            licenses_map[d.name] = lic

    dup_group, dup_sizes = compute_duplicate_groups(manifests)

    advisories_rows: list[dict[str, Any]] = []
    files_rows: list[dict[str, Any]] = []
    methods_rows: list[dict[str, Any]] = []
    hunks_rows: list[dict[str, Any]] = []
    referenced_blobs: dict[str, str] = {}
    wanted_prompts: set[str] = set()

    for d in adv_dirs:
        aid = d.name
        m = manifests.get(aid)
        if m is None:
            if not include_pending:
                continue
            osv = read_json(d / "osv.json") or {}
            pkgs = sorted({
                a["package"]["name"]
                for a in (osv.get("affected") or [])
                if isinstance(a, dict) and isinstance(a.get("package"), dict) and a["package"].get("name")
            })
            cwe_ids = list((osv.get("database_specific") or {}).get("cwe_ids") or [])
            advisories_rows.append({
                "id": aid,
                "processed": False,
                "status": "pending",
                "aliases": list(osv.get("aliases") or []),
                "cve_year": None,
                "packages": pkgs,
                "osv_modified": osv.get("modified"),
                "summary": osv.get("summary"),
                "details": osv.get("details"),
                "problem_text": None,
                "cwe_ids": cwe_ids,
                "cwe_primary": None,
                "vuln_class": None,
                "vuln_class_raw": None,
                "severity": (osv.get("database_specific") or {}).get("severity"),
                "cvss_vectors": [s.get("score") for s in (osv.get("severity") or []) if isinstance(s, dict) and s.get("score")],
                "project_family": None,
                "detectability": None,
                "incomplete_fix_of": None,
                "code_hints": [],
                "repo": None,
                "repo_source": None,
                "repo_licenses": [],
                "file_kinds_touched": [],
                "languages": [],
                "has_java": False,
                "has_kotlin": False,
                "fix_count": 0,
                "file_count": 0,
                "method_count": 0,
                "duplicate_group": aid,
                "duplicate_group_size": 1,
                "reason": None,
                "notes": None,
                "pipeline_version": None,
                "prompt_hash": None,
                "judge": None,
                "judge_model": None,
                "judge_cli_version": None,
                "judge_attempts": [],
                "created_at": None,
            })
            continue

        judge = m.get("judge")
        jmeta = judge_meta.get((aid, judge), {}) if judge else {}
        judge_model = m.get("judge_model") or jmeta.get("model")
        judge_cli = jmeta.get("cli_version")
        prompt_hash = m.get("prompt_hash")
        if prompt_hash:
            wanted_prompts.add(prompt_hash)

        raw_vc = m.get("vuln_class")
        cwe_primary = m.get("cwe_primary")
        canon_vc = canonicalize_vuln_class(raw_vc, cwe_primary)
        adv_lics = licenses_map.get(aid, {}).get("fixes") or {}
        adv_spdx: set[str] = set()
        dgroup = dup_group.get(aid, aid)
        dsize = dup_sizes.get(dgroup, 1)

        adv_file_count = 0
        adv_method_count = 0

        for fix_idx, fix in enumerate(m.get("fixes") or []):
            fix_dir = fix.get("dir") or f"fix-{fix_idx}"
            fix_id = f"{aid}:{fix_dir}"
            fix_lics = (adv_lics.get(fix_dir) or {}).get("files") or {}
            link_source, clean_msg = split_link_prefix(fix.get("message"))
            clean_msg = sanitize_text(clean_msg)
            fix_diff_text = _read_text(d, fix.get("diff_path"))

            # Map file path -> license info for method/hunk rows
            file_lic_lookup: dict[str, dict[str, Any]] = {}

            for f in fix.get("files") or []:
                adv_file_count += 1
                fpath = f["path"]
                lic = fix_lics.get(fpath) or {}
                spdx = lic.get("spdx") or "NOASSERTION"
                adv_spdx.add(spdx)
                lic_files = [x["path"] for x in (lic.get("files") or []) if x.get("path")]
                for lf in lic.get("files") or []:
                    if lf.get("blob") and lf.get("spdx") and lf["spdx"] != "ERROR":
                        referenced_blobs.setdefault(lf["blob"], lf["spdx"])
                file_lic_lookup[fpath] = {
                    "spdx": spdx,
                    "source": lic.get("source") or "none",
                    "files": lic_files,
                    "vulnerable_spdx": lic.get("vulnerable_spdx"),
                }

                sources = f.get("sources") or {}
                is_binary = bool(f.get("binary"))
                hide_code = is_binary or (omit_unclear_code and spdx == "NOASSERTION")
                vuln_code = None if hide_code else _read_text(d, sources.get("vulnerable"))
                fixed_code = None if hide_code else _read_text(d, sources.get("fixed"))
                upstream_code = None if hide_code else _read_text(d, sources.get("fixed_upstream"))

                hunk_texts = []
                for h in f.get("hunks") or []:
                    ht = None if hide_code else _read_text(d, h.get("path"))
                    if ht is not None:
                        hunk_texts.append(ht)
                    hunks_rows.append({
                        "advisory_id": aid,
                        "fix_id": fix_id,
                        "fix_dir": fix_dir,
                        "fix_source": fix.get("fix_source"),
                        "repo": fix.get("repo"),
                        "commit": fix.get("commit"),
                        "parent": fix.get("parent"),
                        "commit_date": fix.get("commit_date"),
                        "path": fpath,
                        "old_path": f.get("old_path"),
                        "language": f.get("language"),
                        "file_kind": f.get("file_kind"),
                        "hunk_index": h.get("index"),
                        "header": h.get("header"),
                        "old_start": h.get("old_start"),
                        "old_len": h.get("old_len"),
                        "new_start": h.get("new_start"),
                        "new_len": h.get("new_len"),
                        "hunk_hash": h.get("hunk_hash"),
                        "hunk_text": ht,
                        "methods": list(h.get("methods") or []),
                        "cwe_primary": cwe_primary,
                        "vuln_class": canon_vc,
                        "vuln_class_raw": raw_vc,
                        "detectability": m.get("detectability"),
                        "confidence": fix.get("confidence"),
                        "license_spdx": spdx,
                        "license_source": lic.get("source") or "none",
                        "duplicate_group": dgroup,
                        "duplicate_group_size": dsize,
                    })

                files_rows.append({
                    "advisory_id": aid,
                    "fix_id": fix_id,
                    "fix_dir": fix_dir,
                    "fix_source": fix.get("fix_source"),
                    "link_source": link_source,
                    "repo": fix.get("repo"),
                    "commit": fix.get("commit"),
                    "parent": fix.get("parent"),
                    "range_commit": fix.get("range_commit"),
                    "commit_date": fix.get("commit_date"),
                    "commit_message": clean_msg,
                    "version_line": fix.get("version_line"),
                    "patch_id": fix.get("patch_id"),
                    "path": fpath,
                    "old_path": f.get("old_path"),
                    "change": f.get("change"),
                    "file_kind": f.get("file_kind"),
                    "language": f.get("language"),
                    "is_test": bool(f.get("is_test")),
                    "binary": is_binary,
                    "symlink": bool(f.get("symlink")),
                    "rebuilt": bool(f.get("rebuilt")),
                    "rebuild_error": sanitize_text(f.get("rebuild_error")),
                    "dropped_hunks": list(f.get("dropped_hunks") or []),
                    "contains_unselected_changes": bool(f.get("contains_unselected_changes")),
                    "unresolved_symbols": list(f.get("unresolved_symbols") or []),
                    "vulnerable_code": vuln_code,
                    "fixed_code": fixed_code,
                    "fixed_upstream_code": upstream_code,
                    "diff_text": None if hide_code else ("".join(hunk_texts) if hunk_texts else fix_diff_text),
                    "hunk_count": len(f.get("hunks") or []),
                    "cwe_primary": cwe_primary,
                    "cwe_ids": list(m.get("cwe_ids") or []),
                    "vuln_class": canon_vc,
                    "vuln_class_raw": raw_vc,
                    "severity": m.get("severity"),
                    "detectability": m.get("detectability"),
                    "confidence": fix.get("confidence"),
                    "problem_text": sanitize_text(m.get("problem_text")),
                    "selection_reason": sanitize_text(fix.get("selection_reason")),
                    "cve_year": m.get("cve_year"),
                    "project_family": m.get("project_family"),
                    "license_spdx": spdx,
                    "license_source": lic.get("source") or "none",
                    "license_files": lic_files,
                    "vulnerable_license_spdx": lic.get("vulnerable_spdx"),
                    "duplicate_group": dgroup,
                    "duplicate_group_size": dsize,
                })

            for meth in fix.get("methods") or []:
                adv_method_count += 1
                fpath = meth.get("file") or ""
                flic = file_lic_lookup.get(fpath, {})
                meth_spdx = flic.get("spdx") or "NOASSERTION"
                hide_meth = omit_unclear_code and meth_spdx == "NOASSERTION"
                vside = meth.get("vulnerable") or {}
                fside = meth.get("fixed") or {}
                methods_rows.append({
                    "advisory_id": aid,
                    "fix_id": fix_id,
                    "fix_dir": fix_dir,
                    "fix_source": fix.get("fix_source"),
                    "repo": fix.get("repo"),
                    "commit": fix.get("commit"),
                    "parent": fix.get("parent"),
                    "commit_date": fix.get("commit_date"),
                    "file": fpath,
                    "language": meth.get("language"),
                    "class_name": meth.get("class"),
                    "signature": meth.get("signature"),
                    "side_status": meth.get("side_status"),
                    "hunk_indices": list(meth.get("hunks") or []),
                    "vulnerable_start_line": vside.get("start_line"),
                    "vulnerable_end_line": vside.get("end_line"),
                    "vulnerable_code": None if hide_meth else _read_text(d, vside.get("path")),
                    "fixed_start_line": fside.get("start_line"),
                    "fixed_end_line": fside.get("end_line"),
                    "fixed_code": None if hide_meth else _read_text(d, fside.get("path")),
                    "cwe_primary": cwe_primary,
                    "cwe_ids": list(m.get("cwe_ids") or []),
                    "vuln_class": canon_vc,
                    "vuln_class_raw": raw_vc,
                    "severity": m.get("severity"),
                    "detectability": m.get("detectability"),
                    "confidence": fix.get("confidence"),
                    "problem_text": sanitize_text(m.get("problem_text")),
                    "cve_year": m.get("cve_year"),
                    "project_family": m.get("project_family"),
                    "license_spdx": meth_spdx,
                    "license_source": flic.get("source") or "none",
                    "license_files": flic.get("files") or [],
                    "vulnerable_license_spdx": flic.get("vulnerable_spdx"),
                    "duplicate_group": dgroup,
                    "duplicate_group_size": dsize,
                })

        advisories_rows.append({
            "id": aid,
            "processed": True,
            "status": m.get("status"),
            "aliases": list(m.get("aliases") or []),
            "cve_year": m.get("cve_year"),
            "packages": list(m.get("packages") or []),
            "osv_modified": m.get("osv_modified"),
            "summary": m.get("summary"),
            "details": m.get("details"),
            "problem_text": sanitize_text(m.get("problem_text")),
            "cwe_ids": list(m.get("cwe_ids") or []),
            "cwe_primary": cwe_primary,
            "vuln_class": canon_vc,
            "vuln_class_raw": raw_vc,
            "severity": m.get("severity"),
            "cvss_vectors": list(m.get("cvss_vectors") or []),
            "project_family": m.get("project_family"),
            "detectability": m.get("detectability"),
            "incomplete_fix_of": m.get("incomplete_fix_of"),
            "code_hints": list(m.get("code_hints") or []),
            "repo": m.get("repo"),
            "repo_source": m.get("repo_source"),
            "repo_licenses": sorted(adv_spdx),
            "file_kinds_touched": list(m.get("file_kinds_touched") or []),
            "languages": list(m.get("languages") or []),
            "has_java": bool(m.get("has_java")),
            "has_kotlin": bool(m.get("has_kotlin")),
            "fix_count": len(m.get("fixes") or []),
            "file_count": adv_file_count,
            "method_count": adv_method_count,
            "duplicate_group": dgroup,
            "duplicate_group_size": dsize,
            "reason": sanitize_text(m.get("reason")),
            "notes": sanitize_text(m.get("notes")),
            "pipeline_version": m.get("pipeline_version"),
            "prompt_hash": prompt_hash,
            "judge": judge,
            "judge_model": judge_model,
            "judge_cli_version": judge_cli,
            "judge_attempts": _clean_attempts(m.get("judge_attempts")),
            "created_at": m.get("created_at"),
        })

    # Distinct license text table (preserves upstream attribution & license notices verbatim)
    lic_store = dataset_dir / "_licenses"
    licenses_rows: list[dict[str, Any]] = []
    for sha, spdx in sorted(referenced_blobs.items()):
        p = lic_store / f"{sha}.txt"
        if p.is_file():
            licenses_rows.append({
                "blob_sha": sha,
                "spdx": spdx,
                "text": p.read_bytes().decode("utf-8", "replace"),
            })

    prompts_rows = collect_prompt_versions(repo_root or Path("."), wanted_prompts)

    tables: dict[str, list[dict[str, Any]]] = {
        "advisories": advisories_rows,
        "files": files_rows,
        "methods": methods_rows,
        "hunks": hunks_rows,
        "licenses": licenses_rows,
        "prompts": prompts_rows,
    }

    # Verify zero local-path leaks before writing.
    home = str(Path.home())
    user = Path.home().name
    root_abs = str((repo_root or Path(".")).resolve())
    host_markers = [m for m in {home, root_abs, f"/Users/{user}", f"/home/{user}"} if len(m) > 6]
    leaks: list[str] = []
    for name, rows in tables.items():
        leaks.extend(_verify_no_leaks(rows, name, host_markers))
    if leaks:
        raise RuntimeError("local path leak detected in export:\n  " + "\n  ".join(leaks))

    out_dir.mkdir(parents=True, exist_ok=True)
    written_files: dict[str, str] = {}
    for name, rows in tables.items():
        p = _write_table(rows, out_dir, name, resolved_fmt)
        written_files[name] = str(p.relative_to(out_dir))

    status_counts = Counter(r["status"] for r in advisories_rows)
    vc_counts = Counter(r["vuln_class"] for r in advisories_rows if r["status"] == "fixed")
    lic_counts = Counter(r["license_spdx"] for r in files_rows)
    model_counts = Counter((r["judge"], r["judge_model"], r["judge_cli_version"]) for r in advisories_rows if r["processed"])

    stats = {
        "format": resolved_fmt,
        "rows": {k: len(v) for k, v in tables.items()},
        "files": written_files,
        "advisory_status": dict(status_counts.most_common()),
        "vuln_class": dict(vc_counts.most_common()),
        "file_licenses": dict(lic_counts.most_common()),
        "distinct_repos_fixed": len({r["repo"] for r in advisories_rows if r["status"] == "fixed" and r["repo"]}),
        "duplicate_clusters_multi": sum(1 for sz in dup_sizes.values() if sz > 1),
        "unclear_license_code_omitted": sum(1 for r in files_rows if r["license_spdx"] == "NOASSERTION") if omit_unclear_code else 0,
        "judges": [
            {"judge": j, "model": m, "cli_version": cv, "count": n}
            for (j, m, cv), n in model_counts.most_common()
        ],
    }
    (out_dir / "stats.json").write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")
    if DATASET_CARD_TEMPLATE.is_file():
        (out_dir / "README.md").write_text(
            render_dataset_card(stats, release_label=release_label),
            encoding="utf-8",
        )
    license_data = (repo_root or Path(".")) / "LICENSE-DATA.md"
    if not license_data.is_file():
        license_data = Path(__file__).resolve().parents[2] / "LICENSE-DATA.md"
    if license_data.is_file():
        shutil.copy2(license_data, out_dir / "LICENSE-DATA.md")
    return stats


def _cmd(args) -> int:
    stats = export_dataset(
        Path(args.dataset),
        Path(args.out),
        runs_dir=Path(args.runs_dir) if args.runs_dir else None,
        repo_root=Path(args.repo_root),
        fmt=args.format,
        include_pending=not args.only_processed,
        release_label=args.release_version,
        omit_unclear_code=not args.include_unclear_code,
    )
    print(f"exported ({stats['format']}) -> {args.out}")
    for k, n in stats["rows"].items():
        print(f"  {k:12s} {n:7d} rows  ({stats['files'][k]})")
    print(f"distinct repos (fixed): {stats['distinct_repos_fixed']}")
    print(f"multi-advisory duplicate clusters: {stats['duplicate_clusters_multi']}")
    return 0


def add_cli(sub) -> None:
    p = sub.add_parser("export-hf", help="export sanitized dataset tables for Hugging Face")
    p.add_argument("--dataset", default=paths.MAVEN)
    p.add_argument("--out", default=paths.EXPORT)
    p.add_argument("--runs-dir", default=paths.RUNS)
    p.add_argument("--repo-root", default=".")
    p.add_argument("--format", choices=("auto", "parquet", "jsonl.gz", "jsonl"), default="auto")
    p.add_argument("--only-processed", action="store_true", help="omit unprocessed pending advisories")
    p.add_argument("--release-version", default="next", help="release label rendered into README.md")
    p.add_argument("--include-unclear-code", action="store_true",
                   help="include third-party source text even when license_spdx is NOASSERTION")
    p.set_defaults(func=_cmd)


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Export sanitized dataset tables for Hugging Face")
    ap.add_argument("--dataset", default=paths.MAVEN)
    ap.add_argument("--out", default=paths.EXPORT)
    ap.add_argument("--runs-dir", default=paths.RUNS)
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--format", choices=("auto", "parquet", "jsonl.gz", "jsonl"), default="auto")
    ap.add_argument("--only-processed", action="store_true")
    ap.add_argument("--release-version", default="next")
    ap.add_argument("--include-unclear-code", action="store_true")
    sys.exit(_cmd(ap.parse_args()))
