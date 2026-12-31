import os
import collections, csv, json, re, sys, tarfile
from pathlib import Path
import yaml

REV='730d2192bfa9b909246e02bc051e4fad2958a6d9'
root=Path('workspace/runs/comparison/20261230T231821Z/sap-project-kb')
def norm(url):
    return re.sub(r'\.git$', '', (url or '').rstrip('/')).lower().replace('http://github.com/', 'https://github.com/')
def links(d):
    return [(f['id'], norm(c['repository']), str(c['id']).lower()) for f in (d.get('fixes') or []) for c in f.get('commits', [])]
assert links(yaml.safe_load('fixes: [{id: a, commits: [{id: abc, repository: https://github.com/X/Y}]}, {id: b, commits: [{id: def, repository: https://github.com/X/Y}]}]')) == [('a','https://github.com/x/y','abc'),('b','https://github.com/x/y','def')]
base=[json.loads(s) for s in open(os.environ.get('COMPARISON_BASELINE', 'workspace/runs/comparison/baseline.jsonl'))]; adv={}; aliases=collections.defaultdict(set)
for r in base:
    adv.setdefault(r['advisory_id'],[]).append(r)
    for a in [r['advisory_id'],*r['aliases']]: aliases[a.upper()].add(r['advisory_id'])
source={}; rejected=[]; refs=0
with tarfile.open(root/'input.tar.gz') as tar:
    for m in tar:
        if '/statements/' not in m.name or not m.name.endswith('/statement.yaml'): continue
        try:
            d=yaml.safe_load(tar.extractfile(m)); vid=d['vulnerability_id'].upper(); ls=links(d)
            if vid in source: raise ValueError('duplicate CVE')
            source[vid]=(m.name,ls); refs+=len(re.findall(r'https?://', json.dumps(d.get('notes',[]))))
        except Exception as e: rejected.append((m.name,str(e)))
rows=[]; categories=collections.Counter(); common=[]
for vid,(path,ls) in source.items():
    ids=aliases.get(vid,set())
    for aid in sorted(ids):
        local={(norm(r['repo']),r['commit'].lower()) for r in adv[aid] if r['repo'] and r['commit']}
        ext={(repo,sha) for _,repo,sha in ls}
        exact=local & ext
        category=('no_local_links' if not local else 'no_source_links' if not ext else 'full' if local==ext else 'partial' if exact else 'disjoint')
        categories[category]+=1; common.append((aid,vid,category,len(ids)))
        for group,repo,sha in ls:
            outcome='exact' if (repo,sha) in local else 'external_only_or_unknown_history'
            rows.append([aid,vid,repo,sha,'fix_group:'+str(group),f'https://github.com/SAP/project-kb/blob/{REV}/statements/{vid}/statement.yaml',outcome])
        for repo,sha in sorted(local-ext): rows.append([aid,vid,repo,sha,'local_fix','', 'local_only_or_unknown_history'])
for name, rs in [('matches.csv',rows),('review.csv',[r for r in rows if r[-1]!='exact'])]:
    with open(Path(os.environ.get('COMPARISON_OUTPUT',str(root)))/name,'w',newline='') as f:
        w=csv.writer(f); w.writerow(['advisory_id','source_id','repo','commit','evidence_type','url','outcome']); w.writerows(sorted(rs))
counts=collections.Counter(next(iter(v))['status'] for v in adv.values()); langs=collections.Counter(l for v in adv.values() if v[0]['status']=='fixed' for l in set().union(*(set(r['languages']) for r in v)))
print(json.dumps({'baseline_advisories':len(adv),'baseline_status':counts,'fixed_languages':langs,'fixed_with_cve':sum(any(a.startswith('CVE-') for a in v[0]['aliases']) for v in adv.values() if v[0]['status']=='fixed'),'statements':len(source),'rejected':rejected,'fix_groups':sum(len(set(g for g,_,_ in ls)) for _,ls in source.values()),'source_commit_rows':sum(len(ls) for _,ls in source.values()),'source_distinct_triples':len({(vid,repo,sha) for vid,(_,ls) in source.items() for _,repo,sha in ls}),'note_urls':refs,'common_pairs':len(common),'common_unique_local':len({a for a,_,_,_ in common}),'ambiguous_pairs':sum(n>1 for _,_,_,n in common),'categories':categories,'common_by_status':collections.Counter(adv[a][0]['status'] for a,_,_,_ in common),'row_outcomes':collections.Counter(r[-1] for r in rows)},indent=2))
# Distinct links, excluding ambiguous CVEs and any non-full source hashes.
full=lambda s: bool(re.fullmatch(r'[0-9a-f]{40}',s))
fixed={a for a,v in adv.items() if v[0]['status']=='fixed'}
local_all={(a,norm(r['repo']),r['commit'].lower()) for a in fixed for r in adv[a] if r['repo'] and r['commit'] and full(r['commit'].lower())}
common_fixed={a for a in fixed if any(a in aliases[v] for v in source)}
eligible=set(); short=set(); ambiguous=set(); candidates=set()
for vid,(_,ls) in source.items():
 ids=aliases.get(vid,set())
 for a in ids:
  for _,repo,sha in ls:
   link=(a,repo,sha)
   if len(ids)>1: ambiguous.add(link)
   elif not full(sha): short.add(link)
   elif a in fixed: eligible.add(link)
   elif adv[a][0]['status'] != 'pending': candidates.add(link)
local_common={x for x in local_all if x[0] in common_fixed}
local_eligible={x for x in local_common if not any(x[0] in aliases[v] and len(aliases[v])>1 for v in source)}
print(json.dumps({'fixed_local_full_links':len(local_all),'common_fixed_advisories':len(common_fixed),'common_fixed_local_full_links':len(local_common),'eligible_common_local_full_links':len(local_eligible),'eligible_fixed_external_full_links':len(eligible),'exact_distinct':len(local_eligible & eligible),'local_only_unresolved_history':len(local_eligible-eligible),'external_only_unresolved_history':len(eligible-local_eligible),'ambiguous_rows_distinct':len(ambiguous),'short_rows_distinct':len(short),'other_processed_external_candidates_distinct':len(candidates),'other_processed_candidate_advisories':len({x[0] for x in candidates})},indent=2))
