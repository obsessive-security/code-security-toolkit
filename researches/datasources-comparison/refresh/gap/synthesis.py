"""Combine review evidence without counting repeated advisory mappings as new patches."""
from collections import Counter, defaultdict
from pathlib import Path
import csv
import math
import re
import json
from urllib.parse import urlparse

here=Path(__file__).parent
run=Path("workspace/runs/comparison/refresh/gap")
def read(name):
    with (here/name).open() as stream:
        return list(csv.DictReader(stream))

def key(r):
    return r["patch_id"],r["advisory_id"],r["repo"],r["commit"]

def indexed(name):
    rows=read(name)
    idx={key(r):r for r in rows}
    assert len(rows)==len(idx)
    return idx

def write(name,rows):
    with (here/name).open("w",newline="") as stream:
        w=csv.DictWriter(stream,fieldnames=rows[0],lineterminator="\n")
        w.writeheader()
        w.writerows(rows)

cohort=indexed("cohort.csv")
sample=indexed("sample.csv")
refs=indexed("sources/results.csv")
inputs=indexed("review/all.csv")
second=indexed("corroboration/results.csv")
assert cohort.keys()==refs.keys()==inputs.keys() and sample.keys()==second.keys()<=cohort.keys()
by_patch=defaultdict(list)
for k in cohort:
    by_patch[k[0]].append(k)
patches=[]
for record in read("patches.csv"):
    pid=record["patch_id"]
    keys=by_patch[pid]
    outcomes={refs[k]["outcome"] for k in keys}
    exposure={inputs[k]["reason"] for k in keys}
    # Reconcile a patch with any linked occurrence. Retain the identity of the advisory relationship.
    tier=next((x for x in ("exact_same_advisory","verified_prefix_same_advisory","exact_other_advisory",
                            "verified_prefix_other_advisory","same_sha_other_repository")
               if x in outcomes),"unresolved")
    has_full=any(inputs[k]["input_full"]=="True" for k in keys)
    has_prefix=any(inputs[k]["input_prefix"]=="True" for k in keys)
    if tier=="unresolved":
        if has_full:
            tier="retained_full"
        elif has_prefix:
            tier="retained_prefix"
        elif "snapshot_mismatch" in exposure:
            tier="snapshot_mismatch"
        elif "selected_other_url" in exposure:
            tier="other_selected_url"
    patches.append(dict(patch_id=pid,category=tier,source_checks=" ".join(sorted(outcomes)),
                        inputs=" ".join(sorted(exposure)),input_full=has_full,input_prefix=has_prefix,
                        period=record["period"],fix_source=record["fix_source"],
                        best_advisory_match=record["best_advisory_match"]))
assert len(patches)==len(by_patch)==1682
print("ladder",Counter(x["category"] for x in patches))
for field in ("period","fix_source","best_advisory_match"):
    print(field,Counter(r[field] for r in patches if r["category"]=="unresolved"))
release=defaultdict(list)
for x in read((run/"releases/evidence.csv").resolve()):
    release[x["advisory_id"],x["repo"],x["commit"]].append(x)
assert set(release)=={k[1:] for k in sample}
results=[]
for k,r in sample.items():
    current=inputs[k]["current"]=="True"
    obs=release[k[1:]] if current else []
    fixed={(x["package"],x["observed"]) for x in obs if x["check"]=="fixed" and x["outcome"]=="contained"}
    previous={(x["package"],x["check"].removeprefix("affected_branch_before_")) for x in obs
              if x["check"].startswith("affected_branch_before_") and x["outcome"]=="not_contained_or_incomplete"}
    prior_hit=any(x["check"].startswith("affected_branch_before_") and x["outcome"]=="contained" for x in obs)
    tested=any(x["check"]=="fixed" and x["outcome"]!="unavailable" for x in obs)
    results.append(dict(patch_id=k[0],method=r["stratum"],weight=int(r["population"])/int(r["sample_size"]),
                        input_check=inputs[k]["reason"],reference=second[k]["verdict"] if current else "unknown",
                        tag_tested=tested,fixed_tag=bool(fixed),paired=bool(fixed&previous),prior_present=prior_hit))
write("assessment.csv",results)
assert math.isclose(sum(r["weight"] for r in results),1682)
print("sample",Counter(r["reference"] for r in results))
for field in ("tag_tested","fixed_tag","paired","prior_present","reused","paired_reused"):
    def flag(r):
        if field=="reused":return r["reference"]=="reused"
        if field=="paired_reused":return r["paired"] and r["reference"]=="reused"
        return r[field]
    hits=[r for r in results if flag(r)]
    print(field,len(hits),round(sum(r["weight"] for r in hits)/1682*100,1),Counter(r['method'] for r in hits))
# Count the subset with no eligible links even at advisory level.
strict=[r for r in patches if r["category"]=="unresolved" and r["best_advisory_match"]=="absent"]
assert len(strict)==966
print("no advisory link",Counter(r["period"] for r in strict),Counter(r["fix_source"] for r in strict))
print("early available",sum(x["commit_date"]<="2024-01-24" and x["period"]=="early"
                            for x in read("patches.csv") if x["patch_id"] in {r["patch_id"] for r in strict}))
print("tag methods",Counter((x["tag_tested"],x["paired"],x["prior_present"]) for x in results if x["method"] in {"tag_diff","tag_log"}))

# Extend the scoped sample checks to every occurrence, then group by patch.
expanded=indexed((run/"all-refs/results.csv").resolve())
assert expanded.keys()==cohort.keys() and all(expanded[k]==v for k,v in second.items())
signals=defaultdict(set)
for e in read((run/"all-refs/evidence.csv").resolve()):
    if inputs[key(e)]["current"]=="True" and e["source"] in {"tracker_match","pr_match","extra_refs","local_osv_reference","retained_publisher"}:
        signals[e["patch_id"]].add(e["source"])
# Require both the Apache tracker and a compatible project identifier.
apache_keys={"struts":"WW","lucene-solr":"SOLR","tapestry-5":"TAP5","ws-wss4j":"WSS",
             "jackrabbit":"JCR","activemq":"AMQ","axis-axis2-java-core":"AXIS2",
             "httpcomponents-client":"HTTPCLIENT","xerces2-j":"XERCESJ",
             "sling-org-apache-sling-servlets-post":"SLING","olingo-odata4":"OLINGO","mina-sshd":"SSHD"}
for k,r in cohort.items():
    repo=r["repo"].lower()
    if not repo.startswith("https://github.com/apache/") or inputs[k]["current"]!="True":
        continue
    project=repo.split("/")[-1]
    prefix=apache_keys.get(project,project.removeprefix("commons-").upper())
    d=Path("workspace/dataset/Maven")/r["advisory_id"]
    tokens=set()
    for ref in json.loads((d/"osv.json").read_bytes()).get("references",[]):
        url=urlparse(ref["url"])
        if url.hostname=="issues.apache.org":
            t=re.fullmatch(r"/jira/browse/("+re.escape(prefix)+r"-[0-9]+)/?",url.path,re.I)
            if t:
                tokens.add(t[1].upper())
    if not tokens:
        continue
    for candidate in json.loads((d/"candidates.json").read_bytes())["candidates"]:
        if candidate.get("commit")==r["commit"] and (candidate.get("repo") or "").lower().rstrip("/")==repo:
            if tokens.intersection(re.findall(r"(?<![A-Z0-9-])[A-Z0-9]+-[0-9]+(?![A-Z0-9-])",(candidate.get("message") or "").upper())):
                signals[k[0]].add("apache_tracker")
for x in patches:
    x["reference_types"]=" ".join(sorted(signals[x["patch_id"]]))
write("attribution.csv",patches)
for group in [patches,[r for r in patches if r["category"]=="unresolved"],strict]:
    remaining=[r for r in group if not r["reference_types"]]
    print("expanded",len(group),len(remaining),Counter(r["reference_types"] for r in group))
    print("no signals",Counter(r["period"] for r in remaining),Counter(r["fix_source"] for r in remaining))
priority={r["patch_id"] for r in strict if not r["reference_types"]}
prioritized=[r for r in read("patches.csv") if r["patch_id"] in priority]
assert len(prioritized)==853
print("priority",Counter(r["confidence"] for r in prioritized),
      Counter(r["project_family"] for r in prioritized),
      Counter(r["direct_parent"] for r in prioritized))
print("old both",sum(r["period"]=="early" and r["commit_date"]<="2024-01-24" for r in prioritized))
print("priority tag-only",sum(set(r["selection_methods"].split())<={"tag_log","tag_diff"} for r in prioritized))
print("priority release observations",Counter((r["fixed_tag"],r["paired"],r["prior_present"]) for r in results if r["patch_id"] in priority))
print("priority advisories",len({r["advisory_id"] for r in cohort.values() if r["patch_id"] in priority}))
