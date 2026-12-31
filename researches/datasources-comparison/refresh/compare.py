"""Reconcile frozen source projections and separate newly fixed IDs from v0.1."""
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from shutil import copyfile

here = Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent))
import overlap
from audit.provenance import trace

run = Path("workspace/runs/comparison/refresh")
sources = "ghsa osv sap cvefixes morefixes reposvul".split()
overlap.main([f"{s}={run}/sources/{s}/matches.csv" for s in sources],run,3102)
for file in ("links.csv","candidates.csv"):
    copyfile(run/file,here/file)

def save(file, rows):
    with (here/file).open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=rows[0], lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)

def fixed(path):
    groups = defaultdict(list)
    for r in map(json.loads,path.open()):
        if r["status"]=="fixed":
            groups[r["advisory_id"]].append(r)
    return groups

old = fixed(run.parent/"baseline.jsonl")
current = fixed(run/"baseline.jsonl")
def endpoints(rows):
    return {(overlap.normalize(r["repo"]),r["commit"]) for r in rows}
assert len(old)==963 and all(endpoints(old[k])==endpoints(current[k]) for k in old)
links = list(csv.DictReader((here/"links.csv").open()))
by_id = defaultdict(set)
for row in links:
    by_id[row["advisory_id"]].add(row["relation"])
for s in [*sources,"union"]:
    part = [r for r in links if s=="union" or s in r["sources"].split()]
    print(s,len(part),len({x["advisory_id"] for x in part}),len({x["advisory_id"] for x in part if x["relation"]!="unresolved"}),Counter(x["relation"] for x in part))

# Keep lower-scoring evidence out of the primary matrix.
by_repo = defaultdict(list)
aliases = defaultdict(set)
for x in map(json.loads,(run/"baseline.jsonl").open()):
    for alias in x["aliases"]:
        aliases[alias].add(x["advisory_id"])
    if x["commit"]:
        by_repo[x["advisory_id"],overlap.normalize(x["repo"])].append(x)
extra = set()
for x in csv.DictReader((run/"inclusive.csv").open()):
    aid = x["advisory_id"]
    if aid not in current or aid in by_id or aliases[x["source_id"]]!={aid}:
        continue
    if len(x["commit"])==40 and overlap.relation(by_repo[aid,overlap.normalize(x["repo"])],x["commit"])!="unresolved":
        extra.add(aid)
summary=[]
for aid,rows in current.items():
    category = next((k for k in ("endpoint","interior","unresolved") if k in by_id[aid]),"absent")
    check = ""
    if category=="absent":
        if not all(r["published"] for r in rows):
            check = "metadata_unverified"
        else:
            evidence = list(trace(aid,rows))
            assert {r["fix_id"] for r in rows}=={e["fix_id"] for e in evidence}
            check = "selected_reference" if any(e["input_source"] for e in evidence) else "review"
        if aid in extra and check=="review":
            check="lower_score"
    summary.append(dict(advisory_id=aid,cohort="original" if aid in old else "added",
                        best_match=category,no_link_audit=check,inclusive_morefixes_match=aid in extra,
                        fixes=len(rows),selection_methods=" ".join(sorted({x["fix_source"] for x in rows}))))
save("advisories.csv",summary)
for cohort in ["original","added","all"]:
    part=[r for r in summary if cohort=="all" or r["cohort"]==cohort]
    print(cohort,Counter(r["best_match"] for r in part),Counter(r["no_link_audit"] for r in part))
