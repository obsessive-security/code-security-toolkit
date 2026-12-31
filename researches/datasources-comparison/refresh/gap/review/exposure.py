"""Reconcile selected candidate IDs and their reference URLs against retained inputs."""
from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
from osvtool.repositories.canon import Canon, key
from osvtool.repositories.urls import classify

root = Path(__file__).parent
cohort = root.parent / 'cohort.csv'
sample = root.parent / 'sample.csv'
dataset = Path('workspace/dataset/Maven')
canon = Canon.load(dataset / '_repo_canon.json')
fields = ('patch_id', 'advisory_id', 'repo', 'commit')


def identity(row):
    return tuple(row[f] for f in fields)


def normalize(u):
    return key(canon.url(key(u).removesuffix('.git').replace('http://github.com/', 'https://github.com/')))


def utc_date(t):
    if not t:
        return ''
    d = datetime.fromisoformat(t)
    assert d.tzinfo
    return d.astimezone(timezone.utc).date().isoformat()


rows = list(csv.DictReader(cohort.open()))
sampled = list(csv.DictReader(sample.open()))
keys = {identity(x) for x in sampled}
assert len(rows) == len(set(map(identity, rows))) and len({x['patch_id'] for x in rows}) == 1682
assert len(sampled) == len({x['patch_id'] for x in sampled}) == 300 and keys <= set(map(identity, rows))
out = []
for r in sorted(rows, key=identity):
    pid, aid, repo, commit = identity(r)
    d = dataset / aid
    osv, manifest, candidates = [json.loads((d / f'{name}.json').read_bytes()) for name in ('osv', 'manifest', 'candidates')]
    assert aid == osv['id'] == manifest['id'] == candidates['osv_id']
    current = osv['modified'] == manifest['osv_modified'] == candidates['osv_modified']
    fix, = [f for f in manifest['fixes'] if (f['patch_id'], f['repo'], f['commit']) == (pid, repo, commit)]
    byid = {c['id']: c for c in candidates['candidates']}
    selected = [byid[i] for i in fix['candidate_ids']]
    assert selected and len(byid) == len(candidates['candidates'])
    selected_urls = {c['url'].rstrip('/') for c in selected if c.get('url')}
    refs = defaultdict(set)
    if current:
        for x in osv.get('references', []):
            refs[x['url'].rstrip('/')].add('osv')
    extra = d / 'extra_refs.json'
    if current and extra.exists():
        for x in json.loads(extra.read_bytes()):
            refs[x['url'].rstrip('/')].add(x.get('source') or 'extra')
    visible = selected_urls & refs.keys()
    exact, prefixes = set(), set()
    for u in refs:
        link = classify(u)
        if link.kind == 'commit' and link.repo and link.sha and normalize(link.repo) == normalize(repo):
            if commit == link.sha.lower():
                exact.add(u)
            elif commit.startswith(link.sha.lower()):
                prefixes.add(u)
    category = ('selected_full' if exact & visible else 'selected_prefix' if prefixes & visible else
                'selected_other_url' if visible else 'other_selected_locator' if selected_urls else 'no_selected_url')
    if not current:
        category = 'snapshot_mismatch'
    sources = {src for url in visible for src in refs[url]}
    out.append(dict(zip(fields, identity(r)), sample=identity(r) in keys,
                    source=' '.join(sorted(sources)) or 'resolver_metadata',
                    locator=str(d/'candidates.json')+'#'+','.join(sorted(fix['candidate_ids'])),
                    reason=category, input_full=bool(exact), input_prefix=bool(prefixes),
                    current=current, utc_commit=utc_date(fix['commit_date']),
                    utc_publication=utc_date(osv.get('published')) if current else ''))
result = root / 'exposure.csv'
all_rows = root / 'all.csv'
for target in (all_rows, result):
    with target.open('w', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=out[0], lineterminator='\n')
        writer.writeheader()
        writer.writerows(r for r in out if target == all_rows or r['sample'])
for scope in (out, [r for r in out if r['sample']]):
    print(len(scope), Counter(r['reason'] for r in scope), Counter((r['input_full'], r['input_prefix']) for r in scope))
    print('current', Counter(r['current'] for r in scope), 'sources', Counter(r['source'] for r in scope))
print('calendar difference', Counter((a['commit_date'] != b['utc_commit'], a['published'] != b['utc_publication']) for a,b in zip(sorted(rows,key=identity),out)))
for path in (cohort,sample,result,all_rows):
    print(path.name,sha256(path.read_bytes()).hexdigest())
