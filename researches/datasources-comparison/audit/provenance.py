"""Trace the selected fixes of the 405 advisories back to retained resolver inputs."""
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from osvtool.repositories.urls import classify

ROOT = Path(__file__).parent
RUN = Path("workspace/runs/comparison")


def url_key(url):
    return url.rstrip("/")


def trace(aid, rows):
    d = Path("workspace/dataset/Maven") / aid

    def read(name):
        return json.loads((d / (name + ".json")).read_bytes())

    osv, manifest, candidates = map(read, ["osv", "manifest", "candidates"])
    assert aid == osv["id"] == manifest["id"] == candidates["osv_id"]
    assert rows[0]["modified"] == osv["modified"] == manifest["osv_modified"] == candidates["osv_modified"]
    sources = defaultdict(set)
    for ref in osv.get("references", []):
        sources[url_key(ref["url"])].add("osv")
    if (d / "extra_refs.json").exists():
        for ref in read("extra_refs"):
            sources[url_key(ref["url"])].add(ref.get("source") or "extra")
    by_id = {c["id"]: c for c in candidates["candidates"]}
    for row in rows:
        fix, = [f for f in manifest["fixes"] if all(f[k] == row[k] for k in ("commit", "parent", "repo"))]
        assert fix["fix_source"] == row["fix_source"]
        for cid in fix["candidate_ids"]:
            c = by_id[cid]
            url = c.get("url") or ""
            labels = sources.get(url_key(url), set())
            ref = classify(url)
            sha = ref.sha if ref.kind == "commit" else None
            if sha and row["commit"].startswith(sha.lower()):
                evidence = "full_endpoint" if len(sha) == 40 else "endpoint_prefix"
            elif sha:
                evidence = "other_revision"
            elif labels:
                evidence = ref.kind
            else:
                evidence = "no_input_url_match"
            yield dict(advisory_id=aid, fix_id=row["fix_id"], repo=row["repo"], endpoint=row["commit"],
                       direct_parent=row["direct_parent"], fix_source=row["fix_source"], candidate_id=cid,
                       candidate_source=c["source"], input_source=" ".join(sorted(labels)),
                       evidence=evidence, url=url)


def main():
    covered = {r["advisory_id"] for r in csv.DictReader((RUN / "overlap.csv").open())}
    groups = defaultdict(list)
    for r in map(json.loads, (RUN / "baseline.jsonl").open()):
        if r["status"] == "fixed" and r["advisory_id"] not in covered:
            groups[r["advisory_id"]].append(r)
    assert len(groups) == 405
    results = [r for aid in sorted(groups) for r in trace(aid, groups[aid])]
    assert {r["fix_id"] for r in results} == {x["fix_id"] for rows in groups.values() for x in rows}
    out = RUN / "audit"
    out.mkdir(exist_ok=True)
    with (out / "provenance.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=results[0], lineterminator="\n")
        writer.writeheader()
        writer.writerows(results)
    print(len(results), Counter((x["input_source"], x["evidence"]) for x in results))


if __name__ == "__main__":
    main()
