import csv,os,re,subprocess,collections,functools
from pathlib import Path
from osvtool.repositories.canon import Canon
os.environ.update(GIT_NO_LAZY_FETCH='1',GIT_NO_REPLACE_OBJECTS='1',GIT_TERMINAL_PROMPT='0',GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL='/dev/null')
e=list(csv.DictReader(open('workspace/runs/comparison/validation/ghsa/evidence.csv'))); priority=list(csv.DictReader(open('researches/datasources-comparison/audit/priority.csv'))); groups=collections.defaultdict(list)
for x in e:
 if x['check']=='fixed' and x['outcome']!='unavailable':groups[(x['advisory_id'],x['repo'],x['commit'])].append(x)
keys=sorted(k for k,v in groups.items() if all(x['outcome']=='not_contained_or_incomplete' for x in v));assert len(keys)==9
canon=Canon.load(Path('workspace/dataset/Maven/_repo_canon.json'))
def git(repo,*args,input=None):
 try: return subprocess.run(['git','-C',str(repo),'-c','diff.external=','-c','core.attributesFile=/dev/null',*args],input=input,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=3)
 except subprocess.TimeoutExpired: return subprocess.CompletedProcess(args,124,b'',b'')
@functools.lru_cache(maxsize=None)
def patch(repo,sha):
 p=git(repo,'rev-list','--parents','-n','1',sha);a=p.stdout.decode().split()
 if p.returncode or len(a)!=2:return ''
 p=git(repo,'diff','--no-ext-diff','--no-textconv','--no-renames','--binary',a[1],sha,'--')
 if p.returncode or not p.stdout or b'GIT binary patch' in p.stdout or b'Binary files ' in p.stdout:return ''
 p=git(repo,'patch-id','--stable',input=p.stdout);return p.stdout.decode().split()[0] if p.returncode==0 and p.stdout.strip() else ''
assert re.findall(r'(?<![A-Za-z0-9])[A-Z][A-Z0-9]{1,24}-\d+(?![A-Za-z0-9])', 'RESTEASY-2843 SLING-7041') == ['RESTEASY-2843','SLING-7041']
out=[]
for aid,url,sha in keys:
 repo=Path('workspace/repos')/(canon.url(url).removeprefix('https://').rstrip('/')+'.git'); msg=git(repo,'show','-s','--format=%B',sha); assert msg.returncode==0; message=msg.stdout.decode(errors='replace'); trackers=sorted(set(re.findall(r'(?<![A-Za-z0-9])(?!CVE-)[A-Z][A-Z0-9]{1,24}-\d{3,}(?![A-Za-z0-9])',message))); matches=set(); siblings=set(); equal=set(); tag_commits=sorted({x['tag_commit'] for x in groups[(aid,url,sha)]}); selected_patch=patch(repo,sha)
 for tip in tag_commits:
  for s in priority:
   if s['advisory_id']==aid and canon.url(s['repo']).lower().rstrip('/')==canon.url(url).lower().rstrip('/') and s['commit']!=sha and git(repo,'merge-base','--is-ancestor',s['commit'],tip).returncode==0:siblings.add(s['commit'])
  if trackers:
   p=git(repo,'log','--format=%H%x00%B%x00','-i',*[f'--grep={t}' for t in trackers],tip)
   if p.returncode==0:
    parts=p.stdout.decode(errors='replace').split('\x00')
    for i in range(0,len(parts)-1,2):
     h=parts[i].strip();m=parts[i+1]
     if re.fullmatch('[0-9a-f]{40}',h) and any(re.search(r'(?<![A-Za-z0-9])'+re.escape(t)+r'(?![A-Za-z0-9])',m,re.I) for t in trackers):matches.add(h)
 for h in sorted(matches)[:20]:
  p=patch(repo,h)
  if p and selected_patch and p==selected_patch:equal.add(h)
 out.append(dict(advisory_id=aid,repo=url,commit=sha,tag_commits=';'.join(tag_commits),tracker_ids=';'.join(trackers),sibling_reaches=';'.join(sorted(siblings)),reachable_tracker_commits=';'.join(sorted(matches)),selected_patch_id=selected_patch,equal_patch_commits=';'.join(sorted(equal)),limitations='patch comparisons limited to first 20 sorted tracker commits; timeout 3 seconds; absent results may be unchecked; negative ancestry may reflect incomplete history'))
p=Path('workspace/runs/comparison/validation/ghsa/supplement.csv')
with p.open('w',newline='') as f:w=csv.DictWriter(f,fieldnames=out[0].keys());w.writeheader();w.writerows(out)
print('rows',len(out),'tracker',sum(bool(x['tracker_ids']) for x in out),'sibling',sum(bool(x['sibling_reaches']) for x in out),'reachable',sum(bool(x['reachable_tracker_commits']) for x in out),'equal',sum(bool(x['equal_patch_commits']) for x in out))
