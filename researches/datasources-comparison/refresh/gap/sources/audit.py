import csv,json,re,hashlib,os,subprocess,functools,shutil
from collections import defaultdict,Counter
from pathlib import Path
from osvtool.repositories.canon import Canon,key
root=Path('workspace/runs/comparison/refresh/gap'); inp=Path('researches/datasources-comparison/refresh/gap/cohort.csv'); out=root/'sources';out.mkdir(parents=True,exist_ok=True)
canon=Canon.load(Path('workspace/dataset/Maven/_repo_canon.json'))
def norm(u):return key(canon.url(key(u).removesuffix('.git').replace('http://github.com/','https://github.com/')))
files={
 'ghsa':[Path('workspace/runs/comparison/refresh/sources/ghsa/matches.csv'),Path('workspace/runs/comparison/20261230T231929Z/ghsa/matches.csv')],
 'osv':[Path('workspace/runs/comparison/refresh/sources/osv')/n for n in ('matches.csv','review.csv','candidates.csv')],
 'sap':[Path('workspace/runs/comparison/refresh/sources/sap/matches.csv'),Path('workspace/runs/comparison/20261230T231821Z/sap-project-kb/short_hashes.csv')],
 'cvefixes':[Path('workspace/runs/comparison/refresh/sources/cvefixes/matches.csv')],
 'morefixes':[Path('workspace/runs/comparison/refresh/inclusive.csv')],
 'reposvul':[Path('workspace/runs/comparison/refresh/sources/reposvul/matches.csv')],
}
cohort=list(csv.DictReader(inp.open()));assert len(cohort)==2072 and len({r['patch_id'] for r in cohort})==1682 and len({(r['patch_id'],r['advisory_id'],r['repo'],r['commit']) for r in cohort})==len(cohort)
full=defaultdict(set); short=defaultdict(set); skipped=Counter()
for source,paths in files.items():
 for path in paths:
  if not path.exists():skipped[str(path)]+=1;continue
  with path.open() as f:
   for r in csv.DictReader(f):
    sha=(r.get('commit') or r.get('short') or '').lower();repo=r.get('repo') or '';typ=(r.get('evidence_type') or '').lower().replace(' ','_')
    if typ=='local_fix' or not repo or not re.fullmatch('[a-f0-9]{7,40}',sha):continue
    entry=(source,norm(repo),r.get('advisory_id',''),r.get('source_id',''),r.get('url',''),str(path),r.get('outcome',''),typ)
    (full if len(sha)==40 else short)[sha].add(entry)
os.environ.update(GIT_NO_LAZY_FETCH='1',GIT_NO_REPLACE_OBJECTS='1',GIT_TERMINAL_PROMPT='0',GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL='/dev/null')
@functools.lru_cache(None)
def expand(repo,prefix):
 if not re.fullmatch(r'[0-9a-f]{7,39}',prefix): return ('invalid','')
 u=canon.url(repo)
 if not re.fullmatch(r'https://[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)+',u) or '..' in u.split('/'): return ('invalid_repo','')
 mirror=Path('workspace/repos')/(u.removeprefix('https://')+'.git')
 if not mirror.is_dir(): return ('mirror_unavailable','')
 def git(*args): return subprocess.run(['git','-C',str(mirror),*args],capture_output=True,timeout=15)
 try:
  p=git('rev-parse','--disambiguate='+prefix)
  objects=p.stdout.decode().split() if p.returncode==0 else []
  if p.returncode: return ('unknown','')
  if not objects: return ('object_unavailable','')
  if len(objects)!=1: return ('ambiguous','')
  obj=objects[0]; typ=git('cat-file','-t',obj)
  return ('verified_commit',obj) if typ.returncode==0 and typ.stdout.strip()==b'commit' else ('non_commit_or_unknown',obj)
 except subprocess.TimeoutExpired: return ('timeout','')
results=[]; evidence=[]; expansions=Counter()
for row in sorted(cohort,key=lambda x:(x['patch_id'],x['advisory_id'],x['repo'],x['commit'])):
 aid=row['advisory_id']; repo=norm(row['repo']);sha=row['commit'].lower(); matches=[]
 for h, entries in [(sha,full.get(sha,set()))]+[(sha[:n],short.get(sha[:n],set())) for n in range(7,40)]:
  for source,r,a,sid,url,path,old,typ in entries:
   if h==sha and r==repo: category='exact_same_advisory' if a==aid else 'exact_other_advisory'
   elif h!=sha and r==repo:
    state,obj=expand(row['repo'],h); expansions[state]+=1
    category=('verified_prefix_same_advisory' if a==aid else 'verified_prefix_other_advisory') if state=='verified_commit' and obj==sha else ('short_prefix_same_advisory' if a==aid else 'short_prefix_other_advisory')
    old=old+'; expansion='+state+(':'+obj if obj else '')
   elif h==sha: category='same_sha_other_repository'
   else: continue
   matches.append((source,category,a,sid,url,path,h,old,typ))
 categories={m[1] for m in matches};order=['exact_same_advisory','exact_other_advisory','verified_prefix_same_advisory','verified_prefix_other_advisory','short_prefix_same_advisory','short_prefix_other_advisory','same_sha_other_repository']; outcome=next((x for x in order if x in categories),'unresolved')
 results.append(dict(patch_id=row['patch_id'],advisory_id=aid,repo=row['repo'],commit=row['commit'],outcome=outcome,source_count=len({m[0] for m in matches}),evidence_count=len(matches)))
 for source,category,a,sid,url,path,h,old,typ in sorted(matches):
  evidence.append(dict(patch_id=row['patch_id'],advisory_id=aid,repo=row['repo'],commit=row['commit'],source=source,locator=url or path,reason=category,source_advisory_id=a,source_record_id=sid,source_hash=h,source_outcome=old,source_type=typ,retained_table=path))
 if not matches:evidence.append(dict(patch_id=row['patch_id'],advisory_id=aid,repo=row['repo'],commit=row['commit'],source='',locator='',reason='no matching retained link metadata',source_advisory_id='',source_record_id='',source_hash='',source_outcome='',source_type='',retained_table=''))
for name,rows in [('results.csv',results),('evidence.csv',evidence)]:
 with (out/name).open('w',newline='') as f:w=csv.DictWriter(f,fieldnames=rows[0],lineterminator="\n");w.writeheader();w.writerows(rows)
shutil.copyfile(out/'results.csv',Path('researches/datasources-comparison/refresh/gap/sources/results.csv'))
print('expansions',dict(expansions))
print('cohort_sha256',hashlib.sha256(inp.read_bytes()).hexdigest(),'outcomes',dict(Counter(r['outcome'] for r in results)),'evidence',len(evidence),'missing_tables',dict(skipped))
