import csv,json,hashlib,os,subprocess,re,sys
from osvtool.resolution.versions import tag_names, match_tag
from collections import defaultdict,Counter
from pathlib import Path
from osvtool.repositories.canon import Canon
os.environ.update(GIT_NO_LAZY_FETCH='1',GIT_NO_REPLACE_OBJECTS='1',GIT_TERMINAL_PROMPT='0',GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL='/dev/null')
priority=Path('researches/datasources-comparison/audit/priority.csv'); baseline=Path('workspace/runs/comparison/baseline.jsonl'); out=Path('workspace/runs/comparison/validation/ghsa')
gap_sample = sys.argv[1:] == ["--gap-sample"]
if gap_sample:
 priority=Path("researches/datasources-comparison/refresh/gap/sample.csv")
 baseline=Path("workspace/runs/comparison/refresh/baseline.jsonl")
 out=baseline.parent/"gap/releases"
out.mkdir(parents=True,exist_ok=True)
canon=Canon.load(Path('workspace/dataset/Maven/_repo_canon.json'))
rows=list(csv.DictReader(priority.open())); local=defaultdict(list)
for line in baseline.open():
 r=json.loads(line);local[(r['advisory_id'],r['repo'],r['commit'])].append(r)
keys={(r['advisory_id'],r['repo'],r['commit']) for r in rows}; assert len(rows)==len(keys)==(300 if gap_sample else 187)
if not gap_sample: assert len({x[0] for x in keys})==142
cache={}; results=[]; evidence=[]
def git(repo,*args): return subprocess.run(['git','-C',str(repo),*args],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
for aid,repo,commit in sorted(keys):
 matching=local[(aid,repo,commit)]; assert len(matching)==1 and (gap_sample or matching[0]['direct_parent'] is True)
 fix=matching[0]['fix_id']; path=Path('workspace/dataset/Maven')/aid/'osv.json'; mirror=Path('workspace/repos')/(canon.url(repo).removeprefix('https://').rstrip('/')+'.git')
 if str(mirror) not in cache:
  p=git(mirror,'for-each-ref','--format=%(refname:strip=2) %(objectname) %(*objectname)','refs/tags') if mirror.exists() else None
  cache[str(mirror)]={} if p is None or p.returncode else {v[0]:v[-1] for l in p.stdout.decode(errors='replace').splitlines() if len(v:=l.split())>=2}
 tags=cache[str(mirror)]; record=json.loads(path.read_text()) if path.exists() else {}; entries=[]
 for a in record.get('affected',[]):
  pkg=a.get('package',{}).get('name',''); fixed=[e['fixed'] for r in a.get('ranges',[]) if r.get('type')=='ECOSYSTEM' for e in r.get('events',[]) if 'fixed' in e]; versions=a.get('versions',[])
  for v in fixed: entries.append((pkg,'fixed',v))
  for fv in fixed:
   m=re.fullmatch(r'(\d+)\.(\d+)(?:\.\d+)*',fv)
   if not m: continue
   branch=tuple(map(int,m.groups()))
   candidates=[v for v in versions if re.fullmatch(r'\d+\.\d+(?:\.\d+)*',v) and tuple(map(int,v.split('.')[:2]))==branch and v not in fixed and tuple(map(int,v.split('.')))<tuple(map(int,fv.split('.')))]
   if candidates: entries.append((pkg,'affected_branch_before_'+fv,max(candidates,key=lambda v:tuple(map(int,v.split('.'))))))
 checks=[]
 for pkg,kind,version in entries:
  # Generic version tags are only accepted when the record has a single package.
  packages={a.get('package',{}).get('name','') for a in record.get('affected',[])}
  artifact=pkg.split(':')[-1]; repo_name=repo.rstrip('/').split('/')[-1]; exact=[t for t in (version,'v'+version) if t in tags] if len(packages)==1 else []
  names=tag_names(version,artifact,repo_name)
  if len(packages)>1: names=[n for n in names if artifact and (n.startswith(artifact+'-') or n.startswith(artifact+'_') or n.startswith('rel/'+artifact+'-'))]
  extended=[t for t in names if t in tags and t not in exact]
  candidates=exact if exact else extended
  basis='exact' if exact else 'extended'
  reason='no unambiguous supported tag' if not candidates else 'multiple matching tags' if len(candidates)>1 else ''
  tag=match_tag(version,candidates,artifact,repo_name) if len(candidates)==1 else ''; peeled=''; outcome='unavailable'
  if tag:
   verified=git(mirror,'rev-parse','--verify','refs/tags/'+tag+'^{commit}')
   peeled=verified.stdout.decode().strip() if verified.returncode==0 else ''
   if peeled:
    p=git(mirror,'merge-base','--is-ancestor',commit,peeled)
    outcome='contained' if p.returncode==0 else 'not_contained_or_incomplete' if p.returncode==1 else 'unavailable'; reason='offline Git ancestry; negative may reflect incomplete history; mapping '+basis
   else: reason='tag cannot be peeled to local commit'
  checks.append(outcome)
  evidence.append(dict(advisory_id=aid,repo=repo,commit=commit,fix_id=fix,source='local OSV and Git tags',locator=str(path),check=kind,observed=version,outcome=outcome,reason=reason,selection_dependency='possible: version evidence may have informed resolver',package=pkg,tag=tag,tag_commit=peeled))
 if not entries:
  evidence.append(dict(advisory_id=aid,repo=repo,commit=commit,fix_id=fix,source='local OSV',locator=str(path),check='version_evidence',observed='',outcome='unavailable',reason='no explicit ecosystem fixed or listed affected version' if path.exists() else 'local OSV record unavailable',selection_dependency='unknown',package='',tag='',tag_commit=''))
 observed=sum(x!='unavailable' for x in checks); status='observed' if checks and observed==len(checks) else 'mixed' if observed else 'unavailable'
 results.append(dict(advisory_id=aid,repo=repo,commit=commit,fix_id=fix,status=status,reason='tag ancestry evaluated' if observed else 'no unambiguous testable tag',checks=len(checks),tested=observed,contained=checks.count('contained'),negative_or_incomplete=checks.count('not_contained_or_incomplete')))
assert len(results)==len(keys) and {(x['advisory_id'],x['repo'],x['commit']) for x in results}==keys and {(x['advisory_id'],x['repo'],x['commit']) for x in evidence}==keys
for name,data in [('results.csv',results),('evidence.csv',evidence)]:
 with (out/name).open('w',newline='') as f:
  w=csv.DictWriter(f,fieldnames=data[0].keys());w.writeheader();w.writerows(data)
print('statuses',Counter(x['status'] for x in results),'checks',Counter(x['outcome'] for x in evidence))
for p in (priority,baseline):print(p,hashlib.sha256(p.read_bytes()).hexdigest())
