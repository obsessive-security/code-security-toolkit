import csv,json,os,re,subprocess,sys
from pathlib import Path
from urllib.parse import urlparse
out=Path(sys.argv[1]);out.mkdir(parents=True,exist_ok=True)
with open('researches/datasources-comparison/audit/priority.csv') as f: priority=list(csv.DictReader(f))
keys={(r['advisory_id'],r['repo'],r['commit']) for r in priority};assert len(keys)==len(priority)==187 and len({k[0] for k in keys})==142
base={}
for line in open('workspace/runs/comparison/baseline.jsonl'):
 r=json.loads(line);k=(r['advisory_id'],r['repo'],r['commit'])
 if k in keys: base.setdefault(k,[]).append(r)
assert set(base)==keys and all(len(v)==1 and v[0]['direct_parent'] for v in base.values())
rows=[];evidence=[]
for k in sorted(keys):
 aid,repo,commit=k;r=base[k][0];fix=r['fix_id'];p=urlparse(repo);path=Path('workspace/repos',p.netloc,p.path.strip('/')+'.git'); env=os.environ.copy();env.update(GIT_NO_LAZY_FETCH='1',GIT_NO_REPLACE_OBJECTS='1',GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL='/dev/null')
 proc=subprocess.run(['git','-C',str(path),'show','-s','--format=%B',commit],capture_output=True,text=True,env=env) if path.exists() else None
 local=Path('workspace/dataset/Maven',aid,'osv.json');v=json.loads(local.read_text()) if local.exists() else {};ids={aid,*v.get('aliases',[])}
 msg=proc.stdout if proc and proc.returncode==0 else None
 mentions=sorted(set(re.findall(r'(?i)(?<![A-Za-z0-9-])(?:CVE-\d{4}-\d{4,}|GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4})(?![A-Za-z0-9-])',msg or '')),key=str.lower)
 matched=sorted(x for x in mentions if x.lower() in {i.lower() for i in ids});other=sorted(set(mentions)-set(matched))
 status='mixed' if msg is not None else 'unavailable';reason='commit identifiers checked; tracker and resolver tracing unchecked' if msg is not None else 'commit metadata unavailable; tracker and resolver tracing unchecked'
 rows.append(dict(advisory_id=aid,repo=repo,commit=commit,fix_id=fix,status=status,reason=reason,matching_ids=';'.join(matched),other_ids=';'.join(other),fix_source=r['fix_source']))
 evidence.append(dict(advisory_id=aid,repo=repo,commit=commit,fix_id=fix,source='local_git',locator=repo+'/commit/'+commit,check='identifier_tokens',observed=';'.join(mentions),outcome='matching' if matched else 'no_matching_id' if msg is not None else 'unavailable',reason='exact token comparison against local OSV ID and aliases',selection_dependency='possible: '+str(r['fix_source'])))
 candidate_path=Path('workspace/dataset/Maven',aid,'candidates.json')
 candidates=json.loads(candidate_path.read_text()).get('candidates',[]) if candidate_path.exists() else []
 selected=[c for c in candidates if c.get('commit')==commit and (c.get('repo') or '').rstrip('/').lower()==repo.rstrip('/').lower()]
 candidate_tokens=[]
 pattern=r'(?i)(?<![A-Z0-9-])(?:SECURITY|LPS|LPE|[A-Z][A-Z0-9]{1,14})-[0-9]+(?![A-Z0-9-])'
 commit_tokens={x.upper() for x in re.findall(pattern,msg or '')}
 refs=[]
 for ref in v.get('references',[]):
  url=ref.get('url',''); parsed=urlparse(url); namespace=parsed.netloc.lower()
  for token in re.findall(pattern,url): refs.append((token.upper(),url,namespace))
  match=re.match(re.escape(repo.rstrip('/'))+r'/pull/(\d+)(?:[/?#]|$)',url,re.I)
  if match and msg and re.search(r'(?<![A-Za-z0-9])#'+re.escape(match.group(1))+r'(?![0-9])',msg):
   refs.append(('#'+match.group(1),url,'same_repo_pr'))
 for token,url,namespace in refs:
  ismatch=token in commit_tokens or namespace=='same_repo_pr'
  trusted=(token.startswith('SECURITY-') and namespace in ('issues.jenkins.io','jenkins.atlassian.net')) or (token.startswith(('LPS-','LPE-')) and 'liferay.com' in namespace) or namespace in ('issues.apache.org','issues.jboss.org','jira.opendaylight.org') or namespace=='same_repo_pr'
  evidence.append(dict(advisory_id=aid,repo=repo,commit=commit,fix_id=fix,source='local_osv',locator=url,check='tracker_reference',observed=token,outcome='tracker_match' if ismatch and trusted else 'namespace_unverified' if ismatch else 'no_token_match',reason='exact token; tracker namespace checked' if trusted else 'namespace not established for tracker token',selection_dependency='possible: reference available to resolver'))
 evidence.append(dict(advisory_id=aid,repo=repo,commit=commit,fix_id=fix,source='resolver_candidates',locator=str(candidate_path),check='candidate_selection',observed=';'.join(str(c.get('id'))+':'+str(c.get('source')) for c in selected),outcome='candidate_found' if selected else 'unavailable',reason='matching repository and full commit in retained candidate list' if selected else 'matching candidate not found in retained list',selection_dependency='used: retained candidate' if selected else 'unknown'))
 rows[-1]['tracker_matches']=sum(1 for token,url,namespace in refs if (token in commit_tokens or namespace=='same_repo_pr') and ((token.startswith('SECURITY-') and namespace in ('issues.jenkins.io','jenkins.atlassian.net')) or (token.startswith(('LPS-','LPE-')) and 'liferay.com' in namespace) or namespace in ('issues.apache.org','issues.jboss.org','jira.opendaylight.org') or namespace=='same_repo_pr'))
 rows[-1]['candidate_found']=bool(selected)
 rows[-1]['reason']='commit IDs and retained candidate checked; tracker namespaces restricted to recognized URLs' if selected else 'commit IDs checked; retained candidate unavailable'
 rows[-1]['status']='observed' if msg is not None and selected else 'mixed'

for name,data in [('results.csv',rows),('evidence.csv',evidence)]:
 with (out/name).open('w',newline='') as f:
  w=csv.DictWriter(f,fieldnames=data[0].keys());w.writeheader();w.writerows(data)
print('triples',len(rows),'unavailable',sum(r['status']=='unavailable' for r in rows),'matching',sum(bool(r['matching_ids']) for r in rows),'other_ids',sum(bool(r['other_ids']) for r in rows))
