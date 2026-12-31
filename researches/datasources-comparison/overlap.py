"""Reconcile distinct full hashes in per-source matches.csv files against local Git."""
import csv
import json
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path
import re
import subprocess
import sys
from osvtool.repositories.canon import Canon, key

canon = Canon(json.loads(Path("workspace/dataset/Maven/_repo_canon.json").read_bytes()))


def normalize(repo):
    url = key(repo).removesuffix(".git").replace("http://github.com/", "https://github.com/")
    return key(canon.url(url))


@lru_cache(None)
def ancestor(mirror, base, tip):
    code = subprocess.run(["git", "--no-lazy-fetch", "--no-replace-objects", "-C", mirror,
                           "merge-base", "--is-ancestor", base, tip], capture_output=True).returncode
    return {0: True, 1: False}.get(code)


def relation(local, sha):
    if any(row["commit"] == sha for row in local):
        return "endpoint"
    for row in local:
        base, tip = row["parent"], row["commit"]
        if row["direct_parent"] is None or base == sha:
            continue
        mirror = Path("workspace/repos") / (row["repo"].removeprefix("https://") + ".git")
        if (ancestor(mirror, base, tip) and ancestor(mirror, sha, tip)
                and ancestor(mirror, sha, base) is False):
            return "interior"
    return "unresolved"


def main(paths, directory=Path("workspace/runs/comparison"), expected_fixed=963):
    fixes = defaultdict(list)
    aliases = defaultdict(set)
    status = {}
    candidates = defaultdict(set)
    combined = defaultdict(set)
    for row in map(json.loads, (directory / "baseline.jsonl").open()):
        aid = row["advisory_id"]
        status[aid] = row["status"]
        for alias in row["aliases"]:
            aliases[alias].add(aid)
        if row["status"] == "fixed":
            fixes[aid, normalize(row["repo"])].append(row)
    fixed_ids = {aid for aid, _ in fixes}
    assert len(fixed_ids) == expected_fixed
    output = directory / "overlap.csv"
    with output.open("w", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["source", "advisory_id", "repo", "commit", "relation"])
        for spec in paths:
            name, path = spec.split("=", 1)
            links = set()
            for r in evidence_rows(Path(path), name):
                aid = r["advisory_id"]
                if aid not in status or status[aid] == "pending" or r["outcome"] == "local_language_not_java":
                    continue
                if r["evidence_type"].replace(" ", "_") == "local_fix":
                    continue
                if r["source_id"] != aid and aliases[r["source_id"]] != {aid}:
                    continue
                sha = r["commit"].lower()
                if r["repo"] and re.fullmatch("[0-9a-f]{40}", sha):
                    link = (aid, normalize(r["repo"]), sha)
                    if aid in fixed_ids:
                        links.add(link)
                    else:
                        candidates[link].add(name)
            counts = Counter()
            ids = defaultdict(set)
            for aid, repo, sha in sorted(links):
                result = relation(fixes[aid, repo], sha)
                writer.writerow([name, aid, repo, sha, result])
                combined[aid, repo, sha, result].add(name)
                ids[result].add(aid)
                counts[result] += 1
            print(name, "links", dict(counts), "advisories with links", len({x[0] for x in links}),
                  "endpoint", len(ids["endpoint"]), "additional interior", len(ids["interior"] - ids["endpoint"]))
    with output.with_name("links.csv").open("w", newline="") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(["advisory_id", "repo", "commit", "relation", "sources"])
        for link, sources in sorted(combined.items()):
            writer.writerow([*link, " ".join(sorted(sources))])
    with output.with_name("candidates.csv").open("w", newline="") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(["advisory_id", "status", "repo", "commit", "sources"])
        for (aid, repo, sha), sources in sorted(candidates.items()):
            label = status[aid]
            if label.endswith("_budget_exceeded"):
                label = "budget_exceeded"
            elif label.endswith("_failed"):
                label = "review_failed"
            writer.writerow([aid, label, repo, sha, " ".join(sorted(sources))])
    print("review candidates", len(candidates), "links on", len({x[0] for x in candidates}), "advisories")


def evidence_rows(path, name):
    inputs = [path]
    if name == "osv":
        inputs.extend([path.with_name("review.csv"), path.with_name("candidates.csv")])
    for candidate in inputs:
        with candidate.open() as stream:
            yield from csv.DictReader(stream)


if __name__ == "__main__":
    main(sys.argv[1:])
