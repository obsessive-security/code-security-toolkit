import collections,csv,gzip,hashlib,json,os,subprocess
from pathlib import Path
P=Path('researches/datasources-comparison/audit/priority.csv'); B=Path('workspace/runs/comparison/baseline.jsonl'); E=Path('workspace/export/hf-v0.1/data/files'); O=Path('workspace/runs/comparison/validation/reposvul'); O.mkdir(parents=True,exist_ok=True)
env=dict(os.environ,GIT_NO_LAZY_FETCH='1',GIT_NO_REPLACE_OBJECTS='1',GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL='/dev/null',GIT_TERMINAL_PROMPT='0')
def git(repo,*args):
 return subprocess.run(['git','-C',str(repo),'-c','core.hooksPath=/dev/null',*args],env=env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
def blob(repo,rev,path):
 if not repo.is_dir() or git(repo,'cat-file','-e',rev+'^{commit}').returncode: return 'unavailable',None
 r=git(repo,'ls-tree','-z','--full-tree',rev,'--',path)
 if r.returncode:return 'unavailable',None
 if not r.stdout:return 'absent',None
 entries=r.stdout.split(b'\0'); entries=[e for e in entries if e]
 if len(entries)!=1:return 'unavailable',None
 header,name=entries[0].split(b'\t',1)
 if name.decode('utf-8','surrogateescape')!=path:return 'absent',None
 mode,kind,oid=header.split()
 if kind!=b'blob' or mode==b'120000':return 'incompatible',None
 b=git(repo,'cat-file','blob',oid.decode())
 return ('available',b.stdout) if b.returncode==0 else ('unavailable',None)
def check(state,data,text,expected_absent):
 if state in ('unavailable','incompatible'):return state
 if expected_absent:return 'match' if state=='absent' else 'mismatch'
 if state=='absent':return 'mismatch'
 if text is None:return 'missing_export'
 return 'match' if data==text.encode('utf-8') else 'mismatch'
assert check('absent',None,None,True)=='match'
assert check('available',b'', '',False)=='match'
priority=list(csv.DictReader(P.open())); keys={(x['advisory_id'],x['repo'],x['commit']) for x in priority}; assert len(keys)==len(priority)==187
base=collections.defaultdict(list)
for line in B.open():
 x=json.loads(line);base[x['advisory_id'],x['repo'],x['commit']].append(x)
files=collections.defaultdict(list)
for p in sorted(E.glob('*.jsonl.gz')):
 with gzip.open(p,'rt') as f:
  for line in f:
   x=json.loads(line);files[x['advisory_id'],x['fix_id']].append(x)
results=[]; evidence=[]
for aid,repo,commit in sorted(keys):
 b=base[aid,repo,commit]; fix=b[0]['fix_id'] if len(b)==1 else ''; counts=collections.Counter(); reason=[]
 if len(b)!=1 or not b[0].get('direct_parent') or not b[0].get('parent'):
  reason.append('baseline fix or direct parent unavailable or ambiguous')
 else:
  parent=b[0]['parent']; group=files[aid,fix]; mirror=Path('workspace/repos') / (repo.removeprefix('https://')+'.git')
  if not group:reason.append('no exported files')
  for f in group:
   if f['repo']!=repo or f['commit']!=commit or f['parent']!=parent:
    counts['incompatible']+=1; evidence.append([aid,repo,commit,fix,'export/files',f['path'],'file key','incompatible','incompatible','file coordinates differ from baseline','unknown']);continue
   for side,rev,path,text,absent in [('before',parent,f.get('old_path') or f['path'],f.get('vulnerable_code'),f['change']=='added'),('after',commit,f['path'],f.get('fixed_upstream_code') if f.get('fixed_upstream_code') is not None else (f.get('fixed_code') if not f.get('contains_unselected_changes') else None),f['change']=='deleted')]:
    state,data=blob(mirror,rev,path); outcome=check(state,data,text,absent); counts[outcome]+=1
    evidence.append([aid,repo,commit,fix,'local git and export/files',rev+':'+path,side+' blob',state,outcome,'byte comparison; absent expected for addition/deletion' if absent else 'byte comparison with exported upstream text','unknown'])
 if not any(row[:3]==[aid,repo,commit] for row in evidence):evidence.append([aid,repo,commit,fix,'baseline','baseline key','blob checks','not tested','unchecked','; '.join(reason),'unknown'])
 tested=counts['match']+counts['mismatch']; gaps=sum(counts[x] for x in ('unavailable','incompatible','missing_export'))
 status='mixed' if tested and (gaps or counts['mismatch']) else 'observed' if tested else 'unavailable' if gaps else 'unchecked'
 results.append([aid,repo,commit,fix,status,'; '.join(reason) or ('one or more checks differ or are unavailable' if status=='mixed' else 'byte comparisons completed' if status=='observed' else 'no comparable blobs'),len(files.get((aid,fix),[])),counts['match'],counts['mismatch'],counts['unavailable'],counts['incompatible'],counts['missing_export']])
assert len(results)==187 and len({tuple(r[:3]) for r in results})==187 and {tuple(r[:3]) for r in evidence}==keys
for name,head,rows in [('results.csv',['advisory_id','repo','commit','fix_id','status','reason','files','matched_sides','mismatched_sides','unavailable_sides','incompatible_sides','missing_export_sides'],results),('evidence.csv',['advisory_id','repo','commit','fix_id','source','locator','check','observed','outcome','reason','selection_dependency'],sorted(evidence))]:
 with (O/name).open('w',newline='') as f:w=csv.writer(f);w.writerow(head);w.writerows(rows)
print('status',dict(collections.Counter(r[4] for r in results)));print('sides',dict(collections.Counter(r[8] for r in evidence)));print('advisories',len({r[0] for r in results}));print('sha256',*[f'{p}:{hashlib.sha256(p.read_bytes()).hexdigest()}' for p in (P,B,*sorted(E.glob('*.jsonl.gz')),O/'results.csv',O/'evidence.csv')],sep='\n')
