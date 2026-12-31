"""Estimate metadata coverage by design. No semantic correctness labels are inferred."""
from collections import Counter, defaultdict
from pathlib import Path
import csv
import json
import math
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent))
from overlap import normalize

def read(path):
    with (here/path).open() as stream:
        return list(csv.DictReader(stream))

def key(row):
    return row["advisory_id"], normalize(row["repo"]), row["commit"]

def indexed(path):
    rows = read(path)
    result = {key(r): r for r in rows}
    assert len(result)==len(rows)
    return result

def write(path, rows):
    with (here/path).open("w",newline="") as out:
        w=csv.DictWriter(out,fieldnames=rows[0],lineterminator="\n")
        w.writeheader()
        w.writerows(rows)

sample = indexed("sample.csv")
refs = indexed("review/results.csv")
git = indexed("corroboration/results.csv")
assert len(sample)==300 and sample.keys()==refs.keys()==git.keys()
links = indexed("links.csv")
tags = {key(x) for x in read("corroboration/evidence.csv") if x["outcome"]=="ancestor"}
methods = defaultdict(list)
base = Path("workspace/runs/comparison/refresh/baseline.jsonl")
for x in map(json.loads,base.open()):
    if x["status"]=="fixed":
        methods[x["fix_source"]].append(key(x))
assert sum(map(len,methods.values()))==5440
assert all(k in set(methods[x["stratum"]]) for k,x in sample.items())
endpoint = {k for k,x in links.items() if x["relation"]=="endpoint"}
assert endpoint <= set().union(*methods.values())
observations=[]
for k,r in sample.items():
    a,b=refs[k]["verdict"],git[k]["verdict"]
    assert a in ("supported","inconclusive") and b in ("supported","inconclusive")
    assert r["stratum"]==refs[k]["stratum"]==git[k]["stratum"]
    category={("supported","supported"):"both",("supported","inconclusive"):"reference_only",
              ("inconclusive","supported"):"message_only",("inconclusive","inconclusive"):"neither"}[a,b]
    observations.append(dict(advisory_id=r["advisory_id"], repo=r["repo"], commit=r["commit"],
        stratum=r["stratum"],reference=a,message=b,metadata=category,
        tag_ancestor=k in tags,external_endpoint=k in endpoint,
        endpoint_sources=links[k]["sources"] if k in endpoint else ""))
write("assessment.csv",observations)
summary=[]
estimate=variance=0
for name,pop in methods.items():
    selected=[r for r in observations if r["stratum"]==name]
    n,N=len(selected),len(pop)
    assert n==int(sample[key(selected[0])]["sample_size"]) and N==int(sample[key(selected[0])]["population"])
    counts=Counter(r["metadata"] for r in selected)
    p=1-counts["neither"]/n
    estimate+=N/5440*p
    variance+=(N/5440)**2*(1-n/N)*p*(1-p)/(n-1)
    summary.append(dict(method=name,population=N,external_endpoints=sum(k in endpoint for k in pop),
                        sample=n,**{v:counts[v] for v in ("both","reference_only","message_only","neither")},
                        endpoint_without_signal=sum(r["external_endpoint"] and r["metadata"]=="neither" for r in selected)))
write("methods.csv",summary)
print(Counter(x["metadata"] for x in observations))
print("weighted signal coverage",estimate,"SE",math.sqrt(variance))
print("tag links",len(tags),"IDs",len({x[0] for x in sample}))
print(Counter((x["metadata"]=="neither",x["external_endpoint"]) for x in observations))

# Compare like-for-like snapshots, including unresolved rows and source attribution.
original = indexed("../links.csv")
assert len(original)==930 and all(links[k]==r for k,r in original.items())
assert all(("ghsa" in r["sources"].split())==("osv" in r["sources"].split()) for r in links.values())
previous = {x["advisory_id"] for x in read("../audit/advisories.csv")
            if x["review_group"]=="no_selected_url_or_excluded_match"}
advisories = {r["advisory_id"]:r for r in read("advisories.csv")}
remaining = {aid for aid,r in advisories.items() if r["no_link_audit"]=="review"}
assert previous <= remaining and len(previous)==286 and len(remaining)==744
print("review sample",Counter(x["metadata"] for x in observations if x["advisory_id"] in remaining))
print("tag methods only",sum(set(advisories[aid]["selection_methods"].split()) <= {"tag_log","tag_diff"}
                             for aid in remaining))
dates = {x["advisory_id"]:x["published"] for x in map(json.loads,base.open()) if x["status"]=="fixed"}
assert set(dates)==set(advisories)
print("review through 2024-01-24",sum(dates[aid][:10]<="2024-01-24" for aid in remaining))
