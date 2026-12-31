"""Rebuild the shared v0.1 comparison input from the repository root, offline."""
from collections import Counter, defaultdict
from functools import lru_cache
import gzip
import json
from pathlib import Path
import re
import subprocess

ROOT = Path("workspace/export/hf-v0.1/data")
OUTPUT = Path("workspace/runs/comparison/baseline.jsonl")


def records(table):
    for path in sorted((ROOT / table).glob("*.jsonl.gz")):
        with gzip.open(path) as stream:
            yield from map(json.loads, stream)


@lru_cache(None)
def base_relationship(repo, commit, parent):
    if not all(re.fullmatch(r"[a-f0-9]{40}", value or "") for value in (commit, parent)):
        return None
    if not re.fullmatch(r"https://[\w.-]+/(?:[\w.-]+/)*[\w.-]+", repo or "") or ".." in repo:
        return None
    mirror = Path("workspace/repos") / (repo.removeprefix("https://") + ".git")
    if not mirror.is_dir():
        return None
    result = subprocess.run(
        ["git", "--no-lazy-fetch", "--no-replace-objects", "-C", str(mirror),
         "cat-file", "commit", commit], capture_output=True,
    )
    if result.returncode:
        return None
    if b"parent " + parent.encode() in result.stdout.split(b"\n\n", 1)[0].splitlines():
        return "direct"
    code = subprocess.run(
        ["git", "--no-lazy-fetch", "--no-replace-objects", "-C", str(mirror),
         "merge-base", "--is-ancestor", parent, commit], capture_output=True,
    ).returncode
    return {0: "ancestor", 1: "other"}.get(code, "unverified range")


def main():
    fixes = defaultdict(dict)
    keys = ("repo", "fix_id", "commit", "parent", "range_commit", "fix_source")
    for f in records("files"):
        fix = {k: f[k] for k in keys}
        group = fixes[f["advisory_id"]]
        assert group.setdefault((f["repo"], f["fix_id"]), fix) == fix
    counts = Counter()
    seen = set()
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    tmp = OUTPUT.with_suffix(".tmp")
    with tmp.open("w") as out:
        for a in records("advisories"):
            aid = a["id"]
            assert aid not in seen and re.fullmatch(r"[\w.-]+", aid) and ".." not in aid
            seen.add(aid)
            path = Path("workspace/dataset/Maven") / aid / "osv.json"
            osv = json.loads(path.read_bytes()) if path.is_file() else {}
            verified = osv.get("id") == aid and a["osv_modified"] and osv.get("modified") == a["osv_modified"]
            row = dict(advisory_id=aid, modified=a["osv_modified"],
                       published=osv.get("published") if verified else None,
                       **{k: a[k] for k in ("aliases", "status", "languages", "packages")})
            entries = fixes.pop(aid, {})
            assert bool(entries) == (a["status"] == "fixed")
            for fix in list(entries.values()) or [dict.fromkeys(keys)]:
                relation = base_relationship(fix["repo"], fix["commit"], fix["parent"])
                direct = None if relation is None else relation == "direct"
                if entries:
                    counts[relation] += 1
                print(json.dumps(dict(row, **fix, direct_parent=direct)), file=out)
    assert not fixes and len(seen) == 7322 and sum(counts.values()) == 1552
    tmp.replace(OUTPUT)
    print(OUTPUT, "base relationship", counts)


if __name__ == "__main__":
    main()
