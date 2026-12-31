import os
import collections, csv, hashlib, json, re, sys
from pathlib import Path
from osvtool.repositories.canon import Canon, key

root = Path('workspace/runs/comparison/20261230T232200Z/reposvul')
source = root / 'java.jsonl'
baseline = Path(os.environ.get('COMPARISON_BASELINE', 'workspace/runs/comparison/baseline.jsonl'))
canon = Canon.load(Path('workspace/dataset/Maven/_repo_canon.json'))
def repo(u):
    return key(canon.url(u))
def link(row):
    p, c, v = row.get('project'), row.get('commit_id'), row.get('cve_id')
    if not isinstance(p, str) or not re.fullmatch(r'[\w.-]+/[\w.-]+', p) or not isinstance(c, str) or not re.fullmatch(r'[a-fA-F0-9]{40}', c) or not isinstance(v, str) or not re.fullmatch(r'CVE-\d{4}-\d{4,}', v):
        return None
    return v, repo('https://github.com/' + p), c.lower()
assert link({'project':'x/y','commit_id':'a'*40,'cve_id':'CVE-2020-1234'}) == ('CVE-2020-1234','https://github.com/x/y','a'*40)
assert link({'project':'x/y','commit_id':'short','cve_id':'CVE-2020-1234'}) is None
local = [json.loads(x) for x in baseline.open()]
byid = collections.defaultdict(list)
for r in local:
    for i in {r['advisory_id'], *r['aliases']}:
        byid[i].append(r)
rows = [json.loads(line) for line in source.open()]
unique = {}; rejected = 0
for x in rows:
    k = link(x)
    if k is None: rejected += 1; continue
    unique.setdefault(k, x)
counts = collections.Counter(); out=[]; linked = collections.defaultdict(set)
for (cve, repository, commit), x in sorted(unique.items()):
    candidates = byid.get(cve, [])
    if not candidates:
        counts['no_local_id'] += 1
        out.append(['',cve,repository,commit,'dataset_commit',x.get('html_url',''),'no_local_id'])
        continue
    ids = {r['advisory_id'] for r in candidates}
    for aid in sorted(ids):
        group = [r for r in candidates if r['advisory_id']==aid]
        java = 'java' in {v.lower() for r in group for v in r['languages']}
        localrepos = {repo(r['repo']) for r in group if r['repo']}
        exact = any(r['commit'] and r['commit'].lower()==commit and r['repo'] and repo(r['repo'])==repository for r in group)
        status = group[0]['status']
        if status != 'fixed': outcome = 'pending' if status == 'pending' else 'review_candidate'
        elif not java: outcome = 'local_language_not_java'
        elif exact: outcome = 'same_endpoint'
        elif repository not in localrepos: outcome = 'repository_conflict'
        else: outcome = 'different_endpoint_history_unknown'
        counts[outcome] += 1
        linked[aid].add(outcome)
        out.append([aid,cve,repository,commit,'dataset_commit',x.get('html_url',''),outcome])
for name, data in [('matches.csv',out),('review.csv',[x for x in out if x[-1] != 'same_endpoint'])]:
    with (Path(os.environ.get('COMPARISON_OUTPUT',str(root))) / name).open('w',newline='') as f:
        w=csv.writer(f);w.writerow(['advisory_id','source_id','repo','commit','evidence_type','url','outcome']);w.writerows(data)
print(json.dumps({'source_rows':len(rows),'rejected_rows':rejected,'distinct_links':len(unique),'duplicate_link_rows':len(rows)-rejected-len(unique),'outcomes':counts,'advisory_outcomes':{k:len({a for a,v in linked.items() if k in v}) for k in sorted(counts)},'details':len([d for x in rows for d in x.get('details',[])]),'labels':dict(collections.Counter(str(d.get('target','MISSING')) for x in rows for d in x.get('details',[]))),'local_status_advisories':dict(collections.Counter(next(r['status'] for r in local if r['advisory_id']==a) for a in {r['advisory_id'] for r in local}))},indent=2))
