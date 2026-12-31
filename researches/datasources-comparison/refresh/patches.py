"""Count distinct selected diffs and check commit references in the frozen comparison."""
import csv
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent))
from overlap import normalize

run = Path("workspace/runs/comparison/refresh")
mirrors = Path("workspace/repos").resolve()
sources = "ghsa osv sap cvefixes morefixes reposvul".split()
inputs = defaultdict(list)
for row in map(json.loads,(run/"baseline.jsonl").open()):
    if row["status"]=="fixed":
        inputs[row["advisory_id"]].append(row)
external = defaultdict(set)
links = defaultdict(set)
for x in csv.DictReader((here/"links.csv").open()):
    k = (x["repo"], x["commit"])
    external[k].update(x["sources"].split())
    links[(x["advisory_id"],*k)].update(x["sources"].split())
assert len(links)==3364 and len(inputs)==3102

env = dict(os.environ,GIT_NO_LAZY_FETCH="1",GIT_NO_REPLACE_OBJECTS="1",GIT_TERMINAL_PROMPT="0",
           GIT_CONFIG_GLOBAL=os.devnull,GIT_CONFIG_NOSYSTEM="1")
def fingerprint(data):
    result = subprocess.run(["git","patch-id","--stable"],input=data,capture_output=True,check=True,env=env)
    values = result.stdout.splitlines()
    return values[0].split()[0].decode() if len(values)==1 else None

def local(aid):
    d = Path("workspace/dataset/Maven")/aid
    fixes = {f["dir"]:f for f in json.loads((d/"manifest.json").read_bytes())["fixes"]}
    result=[]
    for row in inputs[aid]:
        f=fixes[row["fix_id"].split(":",1)[1]]
        assert all(f[k]==row[k] for k in ("commit","repo","parent"))
        diff=(d/f["diff_path"]).resolve()
        assert diff.is_relative_to(d.resolve())
        pid=fingerprint(diff.read_bytes())
        assert pid and pid==f["patch_id"], (aid,row["fix_id"])
        result.append((aid,normalize(f["repo"]),f["commit"],pid))
    return result

def upstream(key):
    url,sha=key
    mirror=repo_paths.get(url,mirrors/(url.removeprefix("https://")+".git"))
    assert mirror.resolve().is_relative_to(mirrors) and re.fullmatch("[0-9a-f]{40}",sha)
    if not mirror.is_dir():
        return "missing_mirror",None
    def git(*args):
        return subprocess.run(["git","--no-lazy-fetch","--no-replace-objects","-C",str(mirror),*args],
                              env=env,capture_output=True,timeout=15)
    try:
        p=git("rev-list","--parents","-n","1",sha)
        if p.returncode:
            return "missing_commit",None
        parents=p.stdout.decode().split()[1:]
        if len(parents)!=1:
            return "root_or_merge",None
        p=git("diff","--no-ext-diff","--no-textconv","-U3","-M","--no-color",parents[0],sha,"--")
        if p.returncode or not p.stdout:
            return "missing_or_empty_diff",None
        if b"Binary files " in p.stdout:
            return "binary",None
        pid=fingerprint(p.stdout)
        return ("checked",pid) if pid else ("unavailable",None)
    except subprocess.TimeoutExpired:
        return "timeout",None

repo_paths={normalize(r["repo"]):mirrors/(r["repo"].removeprefix("https://")+".git")
            for rows in inputs.values() for r in rows}
with ThreadPoolExecutor(5) as pool:
    records=[x for group in pool.map(local,inputs) for x in group]
    assert len(records)==5440 and len({x[3] for x in records})==4066
    print("verified saved patches",len(records),flush=True)
    observed=dict(zip(external,pool.map(upstream,external)))
print(Counter(status for status,_ in observed.values()))
with (run/"fingerprints.csv").open("w",newline="") as stream:
    writer=csv.writer(stream,lineterminator="\n")
    writer.writerow(["repo","commit","status","patch_id"])
    for k,value in observed.items():
        writer.writerow([*k,*value])
inclusive = {(normalize(x["repo"]),x["commit"].lower()) for x in csv.DictReader((run/"inclusive.csv").open())
             if x["advisory_id"] in inputs and len(x["commit"])==40}
rows=[]
for source in sources+["union"]:
    def hit(names):
        return bool(names) if source=="union" else source in names
    refs={k for k,names in external.items() if hit(names)}
    paired={(a,r,c) for a,r,c,p in records if hit(links.get((a,r,c),set()))}
    matched={p for a,r,c,p in records if (a,r,c) in paired}
    commits={p for a,r,c,p in records if (r,c) in refs}
    full={observed[k][1] for k in refs if observed[k][1]}
    all_ids={p for _,_,_,p in records}
    unique={(r,c) for _,r,c,_ in records}
    assert matched <= commits
    if source=="union":
        loose={p for a,r,c,p in records if (r,c) in inclusive}
        print("Additional endpoint matches using unfiltered MoreFixes aliases and scores",len(loose-commits-full))
    rows.append(dict(source=source,fix_records=len(records),same_advisory_commit=len(paired),
                     distinct_repo_commits=len(unique),referenced_repo_commits=len(unique&refs),
                     selected_patch_ids=len(all_ids),same_advisory_patch_ids=len(matched),
                     linked_patch_ids=len(commits),unlinked_patch_ids=len(all_ids-commits),
                     external_commits=len(refs),external_diffs_checked=sum(bool(observed[k][1]) for k in refs),
                     identical_full_patch_ids=len(all_ids&full),additional_patch_ids=len((all_ids-commits)&full),
                     without_either_match=len(all_ids-commits-full)))
with (here/"patches.csv").open("w",newline="") as stream:
    writer=csv.DictWriter(stream,fieldnames=rows[0],lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
