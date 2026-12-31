"""Download OSV advisories for one ecosystem and lay them out one directory per advisory.

Output: <out>/<ecosystem>/<osv-id>/osv.json  (original bytes from the osv.dev export, unchanged)

Source: https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip
Re-runnable: only new advisories and those whose `modified` changed are written.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import tempfile
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from osvtool import paths

EXPORT_URL = "https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/all.zip"

# Advisory ids become directory names; zip content is untrusted, so be strict.
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
ECOSYSTEM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ :-]*$")


@dataclass
class Stats:
    new: list[str] = field(default_factory=list)
    updated: list[str] = field(default_factory=list)
    unchanged: list[str] = field(default_factory=list)
    invalid: list[str] = field(default_factory=list)  # zip entry names
    missing: list[str] = field(default_factory=list)  # ids on disk, absent from export


def download(url: str, dest: Path) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "code-security-toolkit-osv-dumper"})
    with urllib.request.urlopen(req, timeout=120) as resp, open(dest, "wb") as f:
        total = int(resp.headers.get("Content-Length") or 0)
        done = 0
        while chunk := resp.read(1 << 20):
            f.write(chunk)
            done += len(chunk)
            if total:
                print(f"\rdownloading {done / 1e6:.1f}/{total / 1e6:.1f} MB", end="", flush=True)
        print()


def _existing_modified(path: Path) -> str | None:
    try:
        rec = json.loads(path.read_bytes())
    except (OSError, ValueError):
        return None
    return rec.get("modified") if isinstance(rec, dict) else None


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".osv-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def dump_zip(zip_path: Path, out_dir: Path) -> Stats:
    stats = Stats()
    seen: set[str] = set()
    out_root = out_dir.resolve()

    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            if info.is_dir() or not info.filename.endswith(".json"):
                continue
            data = zf.read(info)
            try:
                record = json.loads(data)
                osv_id = record["id"]
                modified = record.get("modified")
            except (ValueError, KeyError, TypeError):
                stats.invalid.append(info.filename)
                continue
            if not isinstance(osv_id, str) or not ID_RE.match(osv_id):
                stats.invalid.append(info.filename)
                continue

            target = out_root / osv_id / "osv.json"
            if target.parent.resolve().parent != out_root:  # belt and braces
                stats.invalid.append(info.filename)
                continue
            seen.add(osv_id)

            if target.exists():
                if _existing_modified(target) == modified:
                    stats.unchanged.append(osv_id)
                    continue
                stats.updated.append(osv_id)
            else:
                stats.new.append(osv_id)
            _atomic_write(target, data)

    if out_root.exists():
        stats.missing = sorted(
            p.name for p in out_root.iterdir()
            if p.is_dir() and (p / "osv.json").exists() and p.name not in seen
        )
    return stats


def report(stats: Stats, ecosystem: str, out_dir: Path) -> None:
    print(f"ecosystem: {ecosystem}  ->  {out_dir}")
    print(f"new: {len(stats.new)}")
    print(f"updated: {len(stats.updated)}")
    print(f"unchanged: {len(stats.unchanged)}")
    print(f"invalid: {len(stats.invalid)}")
    for name in stats.invalid[:20]:
        print(f"  invalid entry: {name}")
    print(f"missing from export (kept on disk): {len(stats.missing)}")
    for osv_id in stats.missing[:20]:
        print(f"  missing: {osv_id}")


def _ecosystem(value: str) -> str:
    if not ECOSYSTEM_RE.fullmatch(value):
        raise argparse.ArgumentTypeError(f"invalid ecosystem name: {value!r}")
    return value


def add_cli(sub) -> None:
    ap = sub.add_parser("dump", help="download OSV advisories for one ecosystem",
                        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=paths.DATASET, help="dataset root (default: %(default)s)")
    ap.add_argument("--ecosystem", type=_ecosystem, default="Maven", help="OSV ecosystem name (default: Maven = JVM)")
    ap.add_argument("--zip", help="use a local all.zip instead of downloading")
    ap.set_defaults(func=_cmd_dump)


def _cmd_dump(args) -> int:
    out_dir = Path(args.out) / args.ecosystem

    if args.zip:
        stats = dump_zip(Path(args.zip), out_dir)
    else:
        url = EXPORT_URL.format(ecosystem=urllib.parse.quote(args.ecosystem))
        print(f"source: {url}")
        tmp_dir = Path(tempfile.mkdtemp(prefix="osv-dump-"))
        try:
            zip_path = tmp_dir / "all.zip"
            download(url, zip_path)
            stats = dump_zip(zip_path, out_dir)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    report(stats, args.ecosystem, out_dir)
    return 0
