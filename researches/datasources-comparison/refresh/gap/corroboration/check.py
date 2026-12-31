import csv,json,re,sys,hashlib
from pathlib import Path
from urllib.parse import urlparse
sample=Path('researches/datasources-comparison/refresh/gap/sample.csv');out=Path(sys.argv[1]);out.mkdir(parents=True,exist_ok=True)
with sample.open() as f: rows=list(csv.DictReader(f))
assert len(rows)==300 and len({r['patch_id'] for r in rows})==300
with Path('researches/datasources-comparison/refresh/gap/cohort.csv').open() as f: cohort=list(csv.DictReader(f))
assert len({r['patch_id'] for r in cohort})==1682
keys=lambda rs:{(r['patch_id'],r['advisory_id'],r['repo'],r['commit']) for r in rs}
assert keys(rows)<=keys(cohort)
if sys.argv[2:]==["--all"]:
 rows=cohort
assert len(keys(rows))==len(rows)
results=[];evidence=[]
with open('researches/datasources-comparison/validation/inputs.csv') as f: inputs={Path(r['local_input']).stem:r for r in csv.DictReader(f)}
def strings(x):
 if isinstance(x,str): yield x
 elif isinstance(x,dict):
  for v in x.values(): yield from strings(v)
 elif isinstance(x,list):
  for v in x: yield from strings(v)

for row in sorted(rows,key=lambda x:x['patch_id']):
 aid,repo,commit,patch=(row[x] for x in ('advisory_id','repo','commit','patch_id')); directory=Path('workspace/dataset/Maven',aid);osv=directory/'osv.json';candidates=directory/'candidates.json'
 obj=json.loads(osv.read_text()) if osv.exists() else None; cs=json.loads(candidates.read_text()).get('candidates',[]) if candidates.exists() else []
 selected=[c for c in cs if c.get('commit')==commit and (c.get('repo') or '').rstrip('/').lower()==repo.rstrip('/').lower()]
 row_start=len(evidence)
 matches=[]; supplemental=[]
 manifest_path=directory/'manifest.json'; manifest=json.loads(manifest_path.read_text()) if manifest_path.exists() else {}
 selected_ids={i for fix in manifest.get('fixes',[]) if fix.get('commit')==commit and (fix.get('repo') or '').rstrip('/').lower()==repo.rstrip('/').lower() for i in fix.get('candidate_ids',[])}
 for alias in (obj or {}).get('aliases',[]):
  inp=inputs.get(alias)
  if not inp: continue
  path=Path(inp['local_input'])
  if not path.exists() or hashlib.sha256(path.read_bytes()).hexdigest()!=inp['sha256']: continue
  for u in strings(json.loads(path.read_text())):
   p=urlparse(u);base=urlparse(repo)
   if p.netloc.lower()==base.netloc.lower() and re.fullmatch(re.escape(base.path.rstrip('/'))+r'/commits?/'+re.escape(commit)+r'/?',p.path,re.I):
    supplemental.append(u);evidence.append(dict(patch_id=patch,advisory_id=aid,repo=repo,commit=commit,source='retained_publisher',locator=inp['url'],reason='digest verified; exact repository and commit reference; selection dependency unknown'))
 extra=directory/'extra_refs.json'
 if extra.exists():
  for u in strings(json.loads(extra.read_text())):
   p=urlparse(u);base=urlparse(repo)
   if p.netloc.lower()==base.netloc.lower() and re.fullmatch(re.escape(base.path.rstrip('/'))+r'/commits?/'+re.escape(commit)+r'/?',p.path,re.I):
    matches.append(u);evidence.append(dict(patch_id=patch,advisory_id=aid,repo=repo,commit=commit,source='extra_refs',locator=u,reason='exact repository and commit in retained selection input'))
 if obj:
  for ref in obj.get('references',[]):
   u=ref.get('url',''); p=urlparse(u); base=urlparse(repo)
   if p.netloc.lower()==base.netloc.lower() and re.fullmatch(re.escape(base.path.rstrip('/'))+r'/commits?/'+re.escape(commit)+r'/?',p.path,re.I):
    matches.append(u)
    evidence.append(dict(patch_id=patch,advisory_id=aid,repo=repo,commit=commit,source='local_osv_reference',locator=u,reason='exact repository and full commit in original advisory input; possible selection reuse'))
 for c in selected:
  message=c.get('message') or ''
  for ref in (obj or {}).get('references',[]):
   u=ref.get('url','');p=urlparse(u);host=p.netloc.lower();owner=urlparse(repo).path.strip('/').split('/')[0].lower()
   for token in re.findall(r'(?i)(?<![A-Z0-9-])(?:SECURITY|XWIKI|RESTEASY|LPS|LPE)-[0-9]+(?![A-Z0-9-])',u):
    t=token.upper();valid=(t.startswith('SECURITY-') and owner=='jenkinsci' and host in ('jenkins.io','www.jenkins.io','issues.jenkins.io')) or (t.startswith('XWIKI-') and owner=='xwiki' and host=='jira.xwiki.org') or (t.startswith('RESTEASY-') and owner=='resteasy' and host=='issues.redhat.com') or (t.startswith(('LPS-','LPE-')) and owner=='liferay' and (host=='liferay.com' or host.endswith('.liferay.com')))
    if valid and re.search(r'(?<![A-Za-z0-9-])'+re.escape(t)+r'(?![A-Za-z0-9-])',message,re.I):
     matches.append(u);evidence.append(dict(patch_id=patch,advisory_id=aid,repo=repo,commit=commit,source='tracker_match',locator=u,reason='same scoped tracker token in retained candidate and original reference; possible reuse'))
   m=re.match(re.escape(repo.rstrip('/'))+r'/pull/(\d+)(?:[/?#]|$)',u,re.I)
   if m and re.search(r'(?<![A-Za-z0-9])#'+m.group(1)+r'(?![0-9])',message):
    matches.append(u);evidence.append(dict(patch_id=patch,advisory_id=aid,repo=repo,commit=commit,source='pr_match',locator=u,reason='same repository PR in candidate and original reference; possible reuse'))
  evidence.append(dict(patch_id=patch,advisory_id=aid,repo=repo,commit=commit,source='retained_candidate',locator=str(candidates)+'#'+str(c.get('id','')),reason='selected candidate' if c.get('id') in selected_ids else 'retained candidate; selection not established'))
 if not matches and not selected:
  evidence.append(dict(patch_id=patch,advisory_id=aid,repo=repo,commit=commit,source='local_inputs',locator=str(directory),reason='no exact direct reference or matching candidate observed; absence does not refute link'))
 mismatch=bool(obj and ((manifest and manifest.get('osv_modified')!=obj.get('modified')) or (candidates.exists() and json.loads(candidates.read_text()).get('osv_modified')!=obj.get('modified'))))
 results.append(dict(patch_id=patch,advisory_id=aid,repo=repo,commit=commit,verdict='reused' if matches else 'additional' if supplemental else 'inconclusive',basis='scoped tracker or PR reference' if any(e['patch_id']==patch and e['source'] in ('tracker_match','pr_match') for e in evidence[row_start:]) else 'exact original advisory reference' if matches else 'retained publisher exact reference' if supplemental else 'retained matching candidate' if selected else 'no exact direct reference or candidate',locator=matches[0] if matches else supplemental[0] if supplemental else str(candidates) if selected else str(directory),selection_dependency='unknown: local snapshot timestamps differ' if mismatch else 'possible: original advisory input' if matches else 'unknown: retained publisher may overlap selection' if supplemental else 'used: selected candidate' if selected_ids else 'unknown'))
for name,data in [('results.csv',results),('evidence.csv',evidence)]:
 with (out/name).open('w',newline='') as f:w=csv.DictWriter(f,fieldnames=data[0].keys(),lineterminator="\n");w.writeheader();w.writerows(data)
assert len(rows)==len(results) and keys(rows)==keys(results)
