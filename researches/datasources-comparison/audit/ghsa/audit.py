import csv,json,os,subprocess,hashlib
from collections import defaultdict,Counter
from pathlib import Path
from osvtool.repositories.canon import Canon
canon=Canon.load(Path("workspace/dataset/Maven/_repo_canon.json"))
def norm(u): return canon.url(u).lower().rstrip("/")
base=Path('workspace/runs/comparison/baseline.jsonl'); overlap=Path('workspace/runs/comparison/overlap.csv'); out=Path('workspace/runs/comparison/audit/ghsa')
out.mkdir(parents=True, exist_ok=True)
local=defaultdict(list)
for line in base.open():
 r=json.loads(line); local[r['advisory_id']].append(r)
with overlap.open() as f: rows=list(csv.DictReader(f))
keys=defaultdict(set)
for r in rows:
 if r['relation']=='unresolved': keys[(r['advisory_id'],r['repo'],r['commit'])].add(r['source'])
assert len(keys)==188
assert len({k for k,v in local.items() if v[0]['status']=='fixed'}-{r['advisory_id'] for r in rows})==405
os.environ.update(GIT_NO_LAZY_FETCH='1',GIT_NO_REPLACE_OBJECTS='1',GIT_TERMINAL_PROMPT='0',GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL='/dev/null')
def git(repo,*args,input=None):
 return subprocess.run(['git','-C',str(repo),'-c','diff.external=','-c','core.attributesFile=/dev/null',*args],input=input,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
def exists(repo,sha): return bool(sha) and git(repo,'cat-file','-e',sha+'^{commit}').returncode==0
def ancestor(repo,a,b):
 p=git(repo,'merge-base','--is-ancestor',a,b); return 'yes' if p.returncode==0 else 'no' if p.returncode==1 else 'unknown'
def patch(repo,sha):
 p=git(repo,'rev-list','--parents','-n','1',sha)
 if p.returncode: return '', 'unavailable'
 parts=p.stdout.decode().split()
 if len(parts)!=2: return '', 'root_or_merge'
 diff=git(repo,'diff','--no-ext-diff','--no-textconv','--no-renames','--binary',parts[1],sha,'--')
 if diff.returncode or not diff.stdout: return '', 'empty_or_error'
 if b'GIT binary patch' in diff.stdout or b'Binary files ' in diff.stdout: return '', 'binary'
 p=git(repo,'patch-id','--stable',input=diff.stdout)
 return (p.stdout.decode().split()[0], 'ok') if p.returncode==0 and p.stdout.strip() else ('','patch_id_unavailable')
results=[]; evidence=[]
for (aid,url,sha),sources in sorted(keys.items()):
 same=[r for r in local[aid] if r.get('repo') and norm(r['repo'])==norm(url) and r.get('commit')]; mirror=canon.url(same[0]['repo'] if same else url); repo=Path('workspace/repos')/(mirror.removeprefix('https://').rstrip('/')+'.git'); present=repo.exists() and exists(repo,sha)
 outcomes=[]
 for r in same:
  tip=r['commit']; parent=r.get('parent'); tipok=repo.exists() and exists(repo,tip); baseok=repo.exists() and exists(repo,parent)
  relation='unknown_history'; pstatus='unchecked'; pp=''; lp=''
  if present and tipok:
   if sha==tip: relation='endpoint'
   elif baseok and ancestor(repo,parent,tip)=='yes':
    a=ancestor(repo,sha,tip); b=ancestor(repo,sha,parent)
    if a=='yes' and b=='no': relation='interior'
    elif a=='yes' and b=='yes': relation='at_or_before_base'
    elif a=='no': relation='later' if ancestor(repo,tip,sha)=='yes' else 'divergent_or_incomplete'
   if r.get('direct_parent') is True:
    pp,p1=patch(repo,sha); lp,p2=patch(repo,tip); pstatus=('equal' if pp==lp else 'different') if p1==p2=='ok' else p1+'/'+p2
   else: pstatus='local_range_skipped'
  outcomes.append(relation)
  evidence.append(dict(advisory_id=aid,repo=url,commit=sha,source=';'.join(sorted(sources)),record_id=aid,locator='workspace/runs/comparison/overlap.csv',local_tip=tip,local_base=parent or '',external_object='present' if present else 'unavailable',local_object='present' if tipok else 'unavailable',base_object='present' if baseok else 'unavailable',classification=relation,patch_result=pstatus,external_patch_id=pp,local_patch_id=lp,reason='offline ancestry; divergent may reflect incomplete history'))
 if not same:
  evidence.append(dict(advisory_id=aid,repo=url,commit=sha,source=';'.join(sorted(sources)),record_id=aid,locator='workspace/runs/comparison/overlap.csv',local_tip='',local_base='',external_object='present' if present else 'unavailable',local_object='unchecked',base_object='unchecked',classification='repository_conflict',patch_result='unchecked',external_patch_id='',local_patch_id='',reason='no same-repository local fix'))
 results.append(dict(advisory_id=aid,repo=url,commit=sha,sources=';'.join(sorted(sources)),repository='present' if repo.exists() else 'unavailable',object='present' if present else 'unavailable',same_repo_fixes=len(same),outcomes=';'.join(sorted(set(outcomes))) if outcomes else 'repository_conflict'))
for name,data in [('results.csv',results),('evidence.csv',evidence)]:
 with (out/name).open('w',newline='') as f:
  w=csv.DictWriter(f,fieldnames=data[0].keys());w.writeheader();w.writerows(data)
print('results',len(results),Counter(r['outcomes'] for r in results),'evidence',len(evidence),Counter(r['patch_result'] for r in evidence))
for p in (base,overlap): print(p,hashlib.sha256(p.read_bytes()).hexdigest())
