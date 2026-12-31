import csv, json, tarfile, zipfile, sys
from pathlib import Path
from collections import defaultdict, Counter
sys.path.insert(0,'.')
from osvtool.repositories.urls import classify
out=Path(sys.argv[1]);out.mkdir(parents=True,exist_ok=True)
b=defaultdict(list)
for l in open('workspace/runs/comparison/baseline.jsonl'):
 r=json.loads(l)
 if r['status']=='fixed':b[r['advisory_id']].append(r)
with open('workspace/runs/comparison/overlap.csv') as f: seen={r['advisory_id'] for r in csv.DictReader(f)}
cohort=set(b)-seen
assert len(b)==963 and len(cohort)==405
with open('workspace/runs/comparison/overlap.csv') as f:
 unresolved={(r['advisory_id'],r['repo'],r['commit']) for r in csv.DictReader(f) if r['relation']=='unresolved'}
assert len(unresolved)==188
z=zipfile.ZipFile('workspace/runs/comparison/20261230T231821Z/osv/all.zip'); names=set(z.namelist()); osv={i:json.loads(z.read(i+'.json')) for i in cohort if i+'.json' in names}
gh={}
with tarfile.open('workspace/runs/comparison/20261230T231929Z/ghsa/source.tar.gz','r|gz') as t:
 for m in t:
  if m.isfile() and m.name.endswith('.json'):
   ident=Path(m.name).stem
   if ident in cohort and '/github-reviewed/' in m.name: gh[ident]=(m.name,json.load(t.extractfile(m)))
rows=[]; ev=[]
for i in sorted(cohort):
 local=json.loads(Path('workspace/dataset/Maven',i,'osv.json').read_text()); v=osv.get(i); g=gh.get(i)
 refs=[]
 for src,obj,loc in [('osv',v,'https://osv.dev/vulnerability/'+i),('ghsa',g[1] if g else None,g[0] if g else '')]:
  if obj is None: continue
  for r in obj.get('references',[]):
   url=r.get('url',''); x=classify(url); kind=x.kind
   if kind=='commit': kind='full_commit' if x.sha and len(x.sha)==40 else 'short_commit'
   refs.append(src+':'+kind)
   ev.append(dict(advisory_id=i,source=src,record_id=i,locator=loc,url=url,observed_fields=r.get('type',''),classification=kind,reason='published reference; fix relevance not verified'))
  for a in obj.get('affected',[]):
   for rg in a.get('ranges',[]):
    for event in rg.get('events',[]):
     if 'fixed' in event: ev.append(dict(advisory_id=i,source=src,record_id=i,locator=loc,url='',observed_fields=json.dumps(event,sort_keys=True),classification=rg.get('type','unknown')+'_fixed',reason='range boundary'))
 packages=sorted({p for r in b[i] for p in r['packages']}); aliases=local.get('aliases',[])
 rows.append(dict(advisory_id=i,osv_record='present' if v else 'absent',ghsa_record='present' if g else 'absent',withdrawn=bool(v and v.get('withdrawn')),cve=';'.join(x for x in aliases if x.startswith('CVE-')),packages=';'.join(packages),fix_sources=';'.join(sorted({r['fix_source'] or '' for r in b[i]})),reference_classes=';'.join(sorted(set(refs))),published=local.get('published','') if v and v.get('modified')==local.get('modified') else '',modified_match=bool(v and v.get('modified')==local.get('modified')),local_source=';'.join(sorted({a.get('database_specific',{}).get('source','') for a in local.get('affected',[])}))))
for filename,data in [('results.csv',rows),('evidence.csv',ev)]:
 with (out/filename).open('w',newline='') as f:
  w=csv.DictWriter(f,fieldnames=list(data[0]));w.writeheader();w.writerows(data)
print('records',len(rows),'ghsa',len(gh),'osv',len(osv),'evidence',len(ev));print(Counter(r['reference_classes'] for r in rows).most_common(10));print('no osv full',sum('osv:full_commit' not in r['reference_classes'] for r in rows),'withdrawn',sum(r['withdrawn'] for r in rows),'no cve',sum(not r['cve'] for r in rows),'modified match',sum(r['modified_match'] for r in rows))
