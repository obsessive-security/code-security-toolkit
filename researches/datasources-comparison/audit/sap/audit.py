import csv, json, hashlib
from pathlib import Path
from collections import defaultdict, Counter
base=Path('workspace/runs/comparison'); out=base/'audit/sap'; out.mkdir(parents=True,exist_ok=True)
rows=[json.loads(s) for s in open(base/'baseline.jsonl')]; fixed={r['advisory_id'] for r in rows if r['status']=='fixed'}
def read(p):
 with open(p,newline='') as f: return list(csv.DictReader(f))
over=read(base/'overlap.csv'); cohort=fixed-{r['advisory_id'] for r in over}; assert len(cohort)==405
links={(r['advisory_id'],r['repo'],r['commit']) for r in over if r['relation']=='unresolved'}; assert len(links)==188
paths={'ghsa':'20261230T231929Z/ghsa/matches.csv','osv':'20261230T231821Z/osv/result/matches.csv','sap':'20261230T231821Z/sap-project-kb/matches.csv','cvefixes':'20261230/cvefixes/matches.csv','morefixes':'20261230T2322Z/morefixes/matches.csv','reposvul':'20261230T232200Z/reposvul/matches.csv'}
evidence=[]; per=defaultdict(set)
aliases=defaultdict(set)
for r in rows:
 for x in [r['advisory_id'],*r['aliases']]: aliases[x].add(r['advisory_id'])
scoped={(r['advisory_id'],r['source_id'],r['repo'],r['commit']) for r in read(base/'20261230T2322Z/morefixes/scoped.csv')}
expanded={(r['advisory_id'],r['repo'],r['short']):r for r in read(base/'20261230T231821Z/sap-project-kb/short_hashes.csv')}
local=defaultdict(list)
for r in rows: local[r['advisory_id']].append(r)

for source,path in paths.items():
 for r in read(base/path):
  a=r.get('advisory_id','')
  if a not in cohort: continue
  if r.get('evidence_type','').lower() in ('local fix','local_fix') or r.get('outcome')=='local_only': continue
  sid=r.get('source_id',''); repo=r.get('repo',''); sha=r.get('commit',''); reasons=[]
  if len(aliases.get(sid,()))>1: reasons.append('ambiguous alias: '+','.join(sorted(aliases[sid])))
  if source=='morefixes' and (a,sid,repo,sha) not in scoped: reasons.append('excluded from scoped dataset: score below 65')
  if source=='reposvul' and not any('java' in x['languages'] for x in local[a]): reasons.append('local Java eligibility absent')
  if sha and len(sha)<40:
   ex=expanded.get((a,repo,sha)); reasons.append('short hash: '+('verified '+ex['full'] if ex else 'see exclusions.py'))
  match=any(x['repo'] and x['repo'].lower().rstrip('/')==repo.lower().rstrip('/') and x['commit']==sha for x in local[a])
  reasons.append('local endpoint match' if match else 'endpoint not matched; range unchecked')
  per[a].add(source)
  evidence.append([a,source,sid,r.get('url',''),repo,sha,r.get('evidence_type',''),r.get('outcome',''), '; '.join(reasons)])
def write(name,header,rows):
 with open(out/name,'w',newline='') as f:
  w=csv.writer(f); w.writerow(header); w.writerows(sorted(set(map(tuple,rows))))
write('evidence.csv',['advisory_id','source','record_id','url','repo','commit','evidence_type','classification','reason'],evidence)
write('results.csv',['advisory_id','sources_with_retained_rows','status'],[[a,';'.join(sorted(per[a])),'inventory only; see excluded.csv for canonical comparison'] for a in cohort])
for p in ['baseline.jsonl','overlap.csv']:
 print(p,hashlib.sha256((base/p).read_bytes()).hexdigest())
print('cohort',len(cohort),'unresolved',len(links),'evidence',len(set(map(tuple,evidence))),'covered IDs',len(per),'sources',dict(Counter(x[1] for x in evidence)))
