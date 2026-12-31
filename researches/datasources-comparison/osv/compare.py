import os
import csv, json, sys, zipfile
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, '.')
from osvtool.repositories.urls import classify

archive = Path(sys.argv[1])
out = Path(sys.argv[2]); out.mkdir(parents=True, exist_ok=True)
with zipfile.ZipFile(archive) as z:
    names = z.namelist()
    assert all('/' not in n and n.endswith('.json') for n in names)
    fresh = {v['id']: v for n in names for v in [json.loads(z.read(n))]}
assert len(fresh) == len(names)
local = {v['id']: v for p in Path('workspace/dataset/Maven').glob('*/osv.json') for v in [json.loads(p.read_text())]}
base = defaultdict(list)
for line in Path(os.environ.get('COMPARISON_BASELINE', 'workspace/runs/comparison/baseline.jsonl')).open():
    row = json.loads(line); base[row['advisory_id']].append(row)

def evidence(v):
    result = []
    for a in v.get('affected', []):
        for r in a.get('ranges', []):
            for e in r.get('events', []):
                if 'fixed' in e: result.append((r.get('type', ''), r.get('repo', ''), e['fixed'], ''))
    for ref in v.get('references', []):
        u = ref['url']; link = classify(u)
        result.append(('reference_' + link.kind, link.repo or '', link.sha or '', u))
    return sorted(set(result))
assert ('ECOSYSTEM', '', '1.2.3', '') in evidence({'affected':[{'ranges':[{'type':'ECOSYSTEM','events':[{'fixed':'1.2.3'}]}]}]})
assert not any(x[0] == 'GIT' for x in evidence({'affected':[{'ranges':[{'type':'ECOSYSTEM','events':[{'fixed':'1.2.3'}]}]}]}))
common = local.keys() & fresh.keys()
stats = Counter(local_ids=len(local), fresh_ids=len(fresh), common_ids=len(common), local_only_ids=len(local.keys()-fresh.keys()), fresh_only_ids=len(fresh.keys()-local.keys()), modified_changed=sum(local[i].get('modified') != fresh[i].get('modified') for i in common), evidence_changed=sum(evidence(local[i]) != evidence(fresh[i]) for i in common), local_withdrawn=sum(bool(v.get('withdrawn')) for v in local.values()), fresh_withdrawn=sum(bool(v.get('withdrawn')) for v in fresh.values()), fresh_ghsa_import=sum(any('github.com/github/advisory-database/' in a.get('database_specific', {}).get('source', '') for a in v.get('affected', [])) for v in fresh.values()))
for v in fresh.values():
    for typ, repo, commit, url in evidence(v): stats['evidence_'+typ] += 1
for status in ('fixed','pending'):
    ids={i for i, rows in base.items() if rows[0]['status']==status}; stats['baseline_'+status]=len(ids); stats['baseline_'+status+'_fresh_exact']=len(ids & fresh.keys())
stats['baseline_other_processed']=sum(rows[0]['status'] not in ('fixed','pending') for rows in base.values())
fields = ['advisory_id','source_id','repo','commit','evidence_type','url','local_repo','local_commit','fix_source','outcome']
rows=[]; review=[]; candidates=[]; counts=Counter()
norm = lambda repo: (repo or '').lower().removesuffix('.git').rstrip('/')
for aid, localrows in sorted(base.items()):
    if aid not in fresh: continue
    ext={}
    for typ, repo, sha, url in evidence(fresh[aid]):
        if typ == 'reference_commit' and repo and len(sha)==40:
            ext.setdefault((norm(repo),sha.lower()),url)
    status=localrows[0]['status']
    if status != 'fixed':
        category='pending' if status=='pending' else 'other_processed'
        counts[category+'_advisories_with_reference']+=bool(ext)
        counts[category+'_reference_links']+=len(ext)
        if category == 'other_processed':
            for (repo, sha), url in sorted(ext.items()):
                candidates.append(dict(advisory_id=aid, source_id=aid, repo=repo, commit=sha, evidence_type='reference_commit', url=url, local_repo='', local_commit='', fix_source='', outcome='review_candidate'))
        continue
    loc=defaultdict(set)
    for l in localrows:
        if l['repo'] and l['commit']: loc[(norm(l['repo']),l['commit'].lower())].add(l['fix_source'] or '')
    for key in sorted(loc.keys() | ext.keys()):
        overlap=key in loc and key in ext
        outcome='endpoint' if overlap else 'local_only' if key in loc else 'reference_only'
        source=','.join(sorted(loc.get(key, set())))
        row=dict(advisory_id=aid,source_id=aid,repo=key[0],commit=key[1],evidence_type='reference_commit' if key in ext else 'local_fix',url=ext.get(key,''),local_repo=key[0] if key in loc else '',local_commit=key[1] if key in loc else '',fix_source=source,outcome=outcome)
        (rows if overlap else review).append(row)
        if overlap:
            for x in loc[key]: counts['endpoint_fix_source_'+x]+=1
    if not ext: counts['fixed_without_full_reference']+=1
for name,data in [('matches.csv',rows),('review.csv',review),('candidates.csv',candidates)]:
    with (out/name).open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(data)
(out/'stats.json').write_text(json.dumps(stats | counts,indent=2,sort_keys=True)+'\n')
print(json.dumps(counts,indent=2,sort_keys=True))
