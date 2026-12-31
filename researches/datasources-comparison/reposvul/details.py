"""Compare the unambiguous ReposVul subset on the same parent and endpoint."""
from collections import Counter, defaultdict
import csv
import gzip
import json
from pathlib import Path
import subprocess
from osvtool.repositories.canon import Canon, key
from osvtool.extraction.filekind import file_kind

canon = Canon.load(Path("workspace/dataset/Maven/_repo_canon.json"))
source = Path("workspace/runs/comparison/20261230T232200Z/reposvul/java.jsonl")
export = Path("workspace/export/hf-v0.1/data")


def records(table):
    for path in sorted((export / table).glob("*.jsonl.gz")):
        with gzip.open(path) as stream:
            yield from map(json.loads, stream)


def compare(left, right):
    if not left or not right:
        return "missing"
    return "equal" if left == right else "different"


assert compare("", "") == "missing"
links = {(r["advisory_id"], r["repo"], r["commit"])
         for r in csv.DictReader(open("workspace/runs/comparison/overlap.csv"))
         if r["source"] == "reposvul" and r["relation"] == "endpoint"}
aliases = {alias: r["id"] for r in records("advisories") for alias in r["aliases"]}
files = defaultdict(list)
for f in records("files"):
    files[f["advisory_id"], f["commit"], key(canon.url(f["repo"]))].append(f)
counts = Counter()
seen = set()
with source.open() as stream:
    for r in map(json.loads, stream):
        repo = key(canon.url("https://github.com/" + r["project"]))
        tip = r["commit_id"]
        aid = aliases.get(r["cve_id"])
        if (aid, repo, tip) not in links or (aid, repo, tip) in seen:
            continue
        seen.add((aid, repo, tip))
        group = files[aid, tip, repo]
        assert group
        if len(r["parents"]) != 1 or {x["parent"] for x in group} != {r["parents"][0]["commit_id_before"]}:
            counts["incompatible_parent"] += 1
            continue
        counts["same_parent"] += 1
        upstream = {d["file_name"]: d for d in r["details"]}
        assert len(upstream) == len(r["details"])
        assert len(group) == len({f["path"] for f in group})
        for path in upstream.keys() - {f["path"] for f in group}:
            counts["extra_" + file_kind(path)] += 1
        counts["external_paths"] += len(upstream)
        counts["local_paths"] += len(group)
        for f in group:
            path = f["path"]
            if path not in upstream:
                continue
            d = upstream[path]
            counts["change_" + f["change"]] += 1
            counts["shared_paths"] += 1
            counts["before_" + compare(f["vulnerable_code"], d.get("code_before"))] += 1
            text = f["fixed_upstream_code"]
            if text is None:
                mirror = "workspace/repos/" + f["repo"].removeprefix("https://") + ".git"
                result = subprocess.run(["git", "--no-lazy-fetch", "-C", mirror, "cat-file",
                                         "blob", tip + ":" + path], capture_output=True)
                if result.returncode == 0:
                    text = result.stdout.decode("utf-8", "replace")
            counts["after_" + compare(text, d.get("code"))] += 1
assert len(seen) == len(links)
print(json.dumps(counts, sort_keys=True))
