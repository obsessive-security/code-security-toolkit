import csv, json, os, re, subprocess
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse
root=Path('workspace/runs/comparison/20261230T231821Z/sap-project-kb')
base=[json.loads(s) for s in open('workspace/runs/comparison/baseline.jsonl')]
fixed={r['advisory_id'] for r in base if r['status']=='fixed'}
local={(r['advisory_id'],(r['repo'] or '').lower().rstrip('/').removesuffix('.git'),r['commit']) for r in base if r['commit']}
rows=list(csv.DictReader(open(root/'matches.csv')))
aliases={}
for r in rows: aliases.setdefault(r['source_id'],set()).add(r['advisory_id'])
def mirror(url):
 p=urlparse(url); parts=p.path.strip('/').split('/')
 return Path('workspace/repos')/p.netloc/('/'.join(parts)+'.git') if p.scheme in ('http','https') and len(parts)==2 and all(x not in ('.','..') for x in parts) else None
assert str(mirror('https://github.com/apache/example'))=='workspace/repos/github.com/apache/example.git'
c=Counter(); details=[]
for r in rows:
 a,repo,sha=r['advisory_id'],r['repo'],r['commit']
 if a not in fixed or not r['evidence_type'].startswith('fix_group:') or not re.fullmatch('[0-9a-f]{4,39}',sha): continue
 if len(aliases[r['source_id']])!=1: c['ambiguous_alias']+=1; continue
 p=mirror(repo)
 if not p or not p.is_dir(): c['missing_mirror']+=1; continue
 env={**os.environ,'GIT_NO_LAZY_FETCH':'1'}
 proc=subprocess.run(['git','--git-dir',str(p),'rev-parse',f'--disambiguate={sha}'],capture_output=True,text=True,env=env)
 objects=proc.stdout.splitlines()
 if proc.returncode: c['git_error']+=1; continue
 if len(objects)!=1: c['ambiguous_object' if objects else 'absent_object']+=1; continue
 oid=objects[0]
 typ=subprocess.run(['git','--git-dir',str(p),'cat-file','-t',oid],capture_output=True,text=True,env=env)
 if typ.returncode or typ.stdout.strip()!='commit': c['not_commit_or_error']+=1; continue
 match=(a,repo,oid) in local; c['verified_expansions']+=1; c['additional_exact_matches']+=match
 details.append([a,r['source_id'],repo,sha,oid,match])
with open(root/'short_hashes.csv','w',newline='') as f:
 w=csv.writer(f); w.writerow(['advisory_id','source_id','repo','short','full','exact_local']); w.writerows(sorted(details))
print(json.dumps(c,indent=2,sort_keys=True))
