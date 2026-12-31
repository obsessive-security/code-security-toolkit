"""Reconstruct the unmatched patch population using frozen link and fingerprint tables."""
import csv
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0,str(here.parents[1]))
from overlap import normalize

run = Path("workspace/runs/comparison/refresh")
def read(path):
    with path.open() as f:
        return list(csv.DictReader(f))

def write(name,rows):
    with (here/name).open("w",newline="") as stream:
        writer=csv.DictWriter(stream,fieldnames=rows[0],lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)

def utc_day(value):
    if not value:
        return ""
    t=datetime.fromisoformat(value.replace("Z","+00:00"))
    assert t.tzinfo is not None
    return t.astimezone(timezone.utc).date().isoformat()

def rank(row):
    fields = ("patch_id","advisory_id","repo","commit")
    return sha256(("maven-gap-20261231\t"+"\t".join(row[k] for k in fields)).encode()).digest()

base = (run/"baseline.jsonl").read_bytes()
assert sha256(base).hexdigest()=="9bbd3ba82b37d694cfe16d10fd5d7e953e452c59db46a27032dea04034404370"
fixed = defaultdict(list)
for row in map(json.loads,base.splitlines()):
    if row["status"]=="fixed":
        fixed[row["advisory_id"]].append(row)
external=read(run/"fingerprints.csv")
refs={(r["repo"],r["commit"]) for r in external}
assert refs=={(r["repo"],r["commit"]) for r in read(here.parent/"links.csv")}
full={r["patch_id"] for r in external if r["patch_id"]}
loose={(normalize(r["repo"]),r["commit"].lower()) for r in read(run/"inclusive.csv")
       if r["advisory_id"] in fixed and len(r["commit"])==40}
groups=defaultdict(list)
coverage=Counter()
for aid,rows in fixed.items():
    d=Path("workspace/dataset/Maven")/aid
    m=json.loads((d/"manifest.json").read_bytes())
    fixes={f["dir"]:f for f in m["fixes"]}
    for r in rows:
        f=fixes[r["fix_id"].split(":",1)[1]]
        assert all(r[k]==f[k] for k in ("commit","repo","parent","fix_source"))
        pid=f["patch_id"]
        groups[pid].append(dict(patch_id=pid,advisory_id=aid,repo=r["repo"],commit=r["commit"],
            fix_source=r["fix_source"],project_family=m.get("project_family") or "other",
            published=utc_day(r["published"]),commit_date=utc_day(f.get("commit_date")),
            direct_parent=r["direct_parent"],confidence=f.get("confidence"),files=len(f["files"]),
            hunks=sum(len(x["hunks"]) for x in f["files"]),methods=len(f["methods"])))
gap={}
for pid,rows in sorted(groups.items()):
    keys={(normalize(r["repo"]),r["commit"]) for r in rows}
    category="linked" if keys&refs else "equivalent" if pid in full else "loose" if keys&loose else "gap"
    coverage[category]+=1
    if category=="gap":
        gap[pid]=rows
assert coverage==dict(linked=2122,equivalent=9,loose=253,gap=1682),coverage
write("cohort.csv",[r for rows in gap.values() for r in rows])
print(coverage)
for name,source in (("gap",gap),("all",groups)):
    print(name,Counter(min(rows,key=rank)["fix_source"] for rows in source.values()))
print("mixed methods",sum(len({x["fix_source"] for x in rows})>1 for rows in gap.values()))

# Use a separate random ordering for sampling, independent of the number of rows per patch.
def sample_rank(row):
    return sha256(("gap-sample-v1:"+row["patch_id"]).encode()).digest()

allocation=dict(tag_log=96,tag_diff=74,log_grep=56,commit_ref=32,pr=22,svn=13,vhash=5,compare=2)
sample=[]
for method,n in allocation.items():
    population=[x for rows in gap.values() if (x:=min(rows,key=rank))["fix_source"]==method]
    for x in sorted(population,key=sample_rank)[:n]:
        sample.append(dict(x,stratum=method,population=len(population),sample_size=n,
                           inclusion_probability=n/len(population)))
assert len(sample)==len({r["patch_id"] for r in sample})==300
write("sample.csv",sample)

advisories={r["advisory_id"]:r for r in read(here.parent/"advisories.csv")}
def cutoff(row):
    d=row["published"]
    return ("unknown" if not d else "early" if d<="2024-01-24" else
            "between" if d<="2024-07-23" else "later")

def paired_time(row):
    if not row["published"] or not row["commit_date"]:
        return ""
    return (datetime.fromisoformat(row["published"])-datetime.fromisoformat(row["commit_date"])).days

population=[]
for pid,rows in groups.items():
    representative=min(rows,key=rank)
    matched={advisories[r["advisory_id"]]["best_match"] for r in rows}
    relation=next(k for k in ("endpoint","interior","unresolved","absent") if k in matched)
    population.append(dict(representative,gap=pid in gap,rows=len(rows),
        advisory_count=len({r["advisory_id"] for r in rows}),commit_count=len({r["commit"] for r in rows}),
        selection_methods=" ".join(sorted({r["fix_source"] for r in rows})),best_advisory_match=relation,
        period=cutoff(representative),all_periods=" ".join(sorted({cutoff(r) for r in rows})),
        lead_days=paired_time(representative)))
subset=[r for r in population if r["gap"]]
write("patches.csv",sorted(subset,key=lambda x:x["patch_id"]))
def tabulate(field):
    total=Counter(r[field] for r in population)
    missing=Counter(r[field] for r in subset)
    return [dict(group=field,value=k,total=n,unmatched=missing[k],percent=round(100*missing[k]/n,1))
            for k,n in total.most_common()]
write("breakdown.csv",[x for f in ("period","project_family","fix_source","direct_parent","confidence","best_advisory_match") for x in tabulate(f)])
print("distinct",len({x["advisory_id"] for rows in gap.values() for x in rows}),len({normalize(x["repo"]) for rows in gap.values() for x in rows}))
for key in ("all_periods","selection_methods","commit_count","advisory_count"):
    print(key,Counter(r[key] for r in subset).most_common(10))
print("repos",Counter(x["repo"] for x in subset).most_common(6))
print("early publication and early commit",sum(r["period"]=="early" and r["commit_date"]<="2024-01-24" for r in subset))
print("tag-only",sum(set(r["selection_methods"].split())<={"tag_log","tag_diff"} for r in subset))
print("timing",Counter("unknown" if r["lead_days"]=="" else "before" if r["lead_days"]>0 else "after" if r["lead_days"]<0 else "same" for r in subset))
