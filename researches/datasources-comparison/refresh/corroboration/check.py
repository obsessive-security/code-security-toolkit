import csv,json,os,re,subprocess,sys
from pathlib import Path
from urllib.parse import urlparse
sample=Path('researches/datasources-comparison/refresh/sample.csv'); baseline=Path('workspace/runs/comparison/refresh/baseline.jsonl');out=Path(sys.argv[1]);out.mkdir(parents=True,exist_ok=True)
with sample.open() as f: rows=list(csv.DictReader(f))
keys={(r['advisory_id'],r['repo'],r['commit']) for r in rows};assert len(rows)==len(keys)==300
base={}
for line in baseline.open():
 r=json.loads(line); k=(r['advisory_id'],r['repo'],r['commit'])
 if k in keys:base.setdefault(k,[]).append(r)
assert set(base)==keys and all(len(v)==1 for v in base.values())
env=os.environ.copy();env.update(GIT_NO_LAZY_FETCH='1',GIT_NO_REPLACE_OBJECTS='1',GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL='/dev/null',GIT_TERMINAL_PROMPT='0')
def git(path,*args):
 return subprocess.run(['git','-C',str(path),*args],capture_output=True,text=True,env=env)
results=[]; evidence=[]
for row in sorted(rows,key=lambda x:(x['advisory_id'],x['repo'],x['commit'])):
 aid,repo,commit=(row[x] for x in ('advisory_id','repo','commit'));url=urlparse(repo); mirror=Path('workspace/repos',url.netloc,url.path.strip('/')+'.git'); obj=Path('workspace/dataset/Maven',aid,'osv.json'); v=json.loads(obj.read_text()) if obj.exists() else {}
 def add(check,observed,outcome,locator,dependency): evidence.append(dict(advisory_id=aid,repo=repo,commit=commit,check=check,observed=observed,outcome=outcome,locator=locator,selection_dependency=dependency))
 show=git(mirror,'show','-s','--format=%B',commit) if mirror.exists() else None
 msg=show.stdout if show and show.returncode==0 else None
 ids=[aid]+v.get('aliases',[]); matched=[x for x in ids if msg and re.search(r'(?<![A-Za-z0-9-])'+re.escape(x)+r'(?![A-Za-z0-9-])',msg,re.I)]
 add('advisory_identifier',';'.join(matched),'match' if matched else 'empty_message' if msg is not None and not msg.strip() else 'absent' if msg is not None else 'unavailable',repo+'/commit/'+commit,'possible: resolver could use commit text')
 pattern=r'(?i)(?<![A-Z0-9-])(?:SECURITY|LPS|LPE|[A-Z][A-Z0-9]{1,14})-[0-9]+(?![A-Z0-9-])'; tokens={x.upper() for x in re.findall(pattern,msg or '')}
 for ref in v.get('references',[]):
  u=ref.get('url','');host=urlparse(u).netloc.lower()
  for token in re.findall(pattern,u):
   t=token.upper();owner=url.path.strip('/').split('/')[0].lower()
   trusted=(t.startswith('SECURITY-') and owner=='jenkinsci' and host in ('issues.jenkins.io','jenkins.atlassian.net','jenkins.io','www.jenkins.io')) or (t.startswith(('LPS-','LPE-')) and owner=='liferay' and (host=='liferay.com' or host.endswith('.liferay.com'))) or (t.startswith('XWIKI-') and owner=='xwiki' and host=='jira.xwiki.org') or (t.startswith('RESTEASY-') and owner=='resteasy' and host=='issues.redhat.com') or (host=='issues.jboss.org' and ((url.path.lower().rstrip('/')=='/picketlink/picketlink-bindings' and t.startswith('PLINK-')) or (url.path.lower().rstrip('/')=='/undertow-io/undertow' and t.startswith('UNDERTOW-')))) or (owner=='apache' and host=='issues.apache.org') or (owner=='opendaylight' and host=='jira.opendaylight.org')
   add('tracker',t,'match' if trusted and t in tokens else 'unverified_namespace' if not trusted else 'no_match',u,'possible: OSV reference and commit text are resolver inputs')
  m=re.match(re.escape(repo.rstrip('/'))+r'/pull/(\d+)(?:[/?#]|$)',u,re.I)
  if m: add('pull_request',m.group(1),'match' if msg and re.search(r'(?<![A-Za-z0-9])#'+m.group(1)+r'(?![0-9])',msg) else 'no_match',u,'possible: OSV reference and commit text are resolver inputs')
 versions=sorted({e['fixed'] for a in v.get('affected',[]) for rg in a.get('ranges',[]) if rg.get('type') in ('ECOSYSTEM','SEMVER') for e in rg.get('events',[]) if 'fixed' in e})
 tags=git(mirror,'tag','--list') if mirror.exists() else None; taglist=tags.stdout.splitlines() if tags and tags.returncode==0 else []
 packages={a.get('package',{}).get('name') for a in v.get('affected',[]) if a.get('package',{}).get('name')}
 for version in versions:
  if len(packages)!=1:
   add('fixed_release',version,'unavailable',repo,'unknown: generic tag omitted for multiple or unknown packages');continue
  found=[t for t in taglist if t in (version,'v'+version)]
  if len(found)!=1: add('fixed_release',version,'ambiguous' if found else 'unavailable',repo,'unknown: release ancestry may have been used');continue
  tag=found[0];check=git(mirror,'merge-base','--is-ancestor',commit,'refs/tags/'+tag+'^{commit}')
  add('fixed_release',version,'ancestor' if check.returncode==0 else 'not_ancestor_or_unknown',repo+'/releases/tag/'+tag,'possible: release selection could use ancestry; exact generic tag is not package-qualified')
 checks=[x for x in evidence if x['advisory_id']==aid and x['repo']==repo and x['commit']==commit and x['outcome']=='match']; supported=bool(checks)
 results.append(dict(advisory_id=aid,repo=repo,commit=commit,stratum=row['stratum'],verdict='supported' if supported else 'inconclusive',basis='Matching published identifier or scoped tracker' if supported else 'No qualifying identifier or scoped tracker match',locator=checks[0]['locator'] if supported else repo+'/commit/'+commit,selection_dependency='possible; retained resolver inputs may overlap'))
for filename,data in [('results.csv',results),('evidence.csv',evidence)]:
 with (out/filename).open('w',newline='') as f:w=csv.DictWriter(f,fieldnames=data[0].keys());w.writeheader();w.writerows(data)
assert {(r['advisory_id'],r['repo'],r['commit']) for r in results}==keys
