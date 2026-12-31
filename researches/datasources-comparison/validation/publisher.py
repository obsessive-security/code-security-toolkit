"""Match public record identifiers and bulletin metadata to offline Git messages."""
from collections import Counter
import csv
import hashlib
from html import unescape
import json
from pathlib import Path
import re
import subprocess
from urllib.parse import urlparse
from fetch import targets, ROOT, RUN
from osvtool.repositories.urls import classify

urls = targets()
records = {x['advisory_id']:x for x in csv.DictReader((ROOT.parent/'audit/advisories.csv').open())}
rows = []
token = re.compile(r'(?<![A-Z0-9-])(?:SECURITY|[A-Z][A-Z0-9]{1,14})-[0-9]+(?![A-Z0-9-])')
trackers = {
    'apache/tiles': ('TILES', {'issues.apache.org'}),
    'apache/commons-fileupload': ('FILEUPLOAD', {'issues.apache.org'}),
    'apache/sling-org-apache-sling-servlets-post': ('SLING', {'issues.apache.org'}),
    'apache/geode': ('GEODE', {'issues.apache.org'}),
    'jetty/jetty.project': ('JETTY', {'jira.codehaus.org'}),
    'xwiki/xwiki-platform': ('XWIKI', {'jira.xwiki.org'}),
    'keycloak/keycloak': ('KEYCLOAK', {'issues.jboss.org','issues.redhat.com'}),
    'resteasy/resteasy': ('RESTEASY', {'issues.jboss.org','issues.redhat.com'}),
}
bulletins = {}
for path in urls:
    if path.suffix != '.html':
        continue
    records_by_cve = {}
    html = path.read_text()
    for block in re.findall(r'<(?:strong|b)\b[^>]*>(.*?)</(?:strong|b)>',html,re.I|re.S):
        text = unescape(re.sub('<[^>]+>', ' ',block)).upper()
        ids = set(re.findall(r'\bSECURITY-\d+\b',text))
        if len(ids) == 1:
            for cv in re.findall(r'\bCVE-\d{4}-\d{4,}\b',text):
                records_by_cve.setdefault(cv,set()).update(ids)
    bulletins[path] = records_by_cve
assert bulletins[RUN/'jenkins/2023-04-12.html']['CVE-2023-30516']=={'SECURITY-2840'}
for r in csv.DictReader((ROOT.parent/'audit/priority.csv').open()):
    aid,repo,sha = r['advisory_id'],r['repo'],r['commit']
    cve = records[aid]['cve']
    path = RUN/'cna'/f'{cve}.json'
    doc = json.loads(path.read_bytes())
    meta = doc['cveMetadata']
    assert meta['cveId']==cve and meta['state']=='PUBLISHED'
    cna = doc['containers']['cna']
    refs = {x['url'] for x in cna.get('references',[])}
    mirror = Path('workspace/repos') / (repo.removeprefix('https://')+'.git')
    assert mirror.resolve().is_relative_to(Path('workspace/repos').resolve())
    raw = subprocess.check_output(['git','--no-lazy-fetch','--no-replace-objects','-C',mirror,'cat-file','commit',sha])
    message = raw.split(b'\n\n',1)[1].decode('utf8','replace').upper()
    tickets = set(token.findall(message))
    js = {urls[p]:sorted(index[cve]) for p,index in bulletins.items() if cve in index}
    jids = {i for ids in js.values() for i in ids}
    mapped = jids & tickets if repo.startswith('https://github.com/jenkinsci/') else set()
    osv=json.loads((Path('workspace/dataset/Maven')/aid/'osv.json').read_bytes())
    original={x['url'] for x in osv['references']}
    project, hosts = trackers.get(repo.removeprefix('https://github.com/').lower(), ('',set()))
    def tracker_matches(pool):
        return {u for u in pool if urlparse(u).hostname in hosts
                and any(t.startswith(project+'-') for t in tickets & set(token.findall(urlparse(u).path.upper())))}
    linked=tracker_matches(refs)
    old=tracker_matches(original)
    exposed={t for u in original for t in token.findall(u.upper())}
    new_ticket=bool((mapped | {t for u in linked for t in token.findall(urlparse(u).path.upper()) if t in tickets}) - exposed)
    rows.append(dict(advisory_id=aid,repo=repo,commit=sha,cve=cve,cve_published=meta.get('datePublished','')[:10],
                     provider=cna['providerMetadata'].get('shortName',''),record=urls[path],
                     direct_commit_urls=sum(classify(u).kind=='commit' for u in refs),
                     bulletin=' '.join(sorted(js)),security_ids=' '.join(sorted(jids)),
                     matching_security_ids=' '.join(sorted(mapped)),matching_tracker_urls=' '.join(sorted(linked)),osv_tracker_urls=' '.join(sorted(old)),
                     publisher_ticket_outside_osv_urls=new_ticket,
                     other_security_ids=' '.join(sorted({t for t in tickets if t.startswith('SECURITY-')}-jids)) if jids else ''))
assert len(rows)==187 and len({r['cve'] for r in rows})==142
with (ROOT/'publisher.csv').open('w',newline='') as stream:
    writer=csv.DictWriter(stream,fieldnames=rows[0],lineterminator='\n')
    writer.writeheader()
    writer.writerows(sorted(rows,key=lambda x: (x['advisory_id'],x['repo'],x['commit'])))
with (ROOT/'inputs.csv').open('w',newline='') as stream:
    writer=csv.writer(stream,lineterminator='\n')
    writer.writerow(['url','sha256','local_input'])
    for p,u in sorted(urls.items()):
        writer.writerow([u,hashlib.sha256(p.read_bytes()).hexdigest(),str(p)])
for k in ['bulletin','matching_security_ids','matching_tracker_urls','other_security_ids']:
    print(k,sum(bool(x[k]) for x in rows),len({x['cve'] for x in rows if x[k]}))
print('publication',Counter('early' if d<='2024-01-24' else 'later' for d in {r['cve']:r['cve_published'] for r in rows}.values()))
