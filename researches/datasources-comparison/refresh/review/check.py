"""Second review from retained advisory references only."""
from collections import Counter, defaultdict
import csv
from hashlib import sha256
import json
from pathlib import Path
from osvtool.repositories.canon import Canon, key
from osvtool.repositories.urls import classify

root = Path(__file__).parent
sample = root.parent / 'sample.csv'
baseline = Path('workspace/runs/comparison/refresh/baseline.jsonl')
dataset = Path('workspace/dataset/Maven')
canon = Canon.load(dataset / '_repo_canon.json')
fields = ('advisory_id', 'repo', 'commit')


def triple(r):
    return tuple(r[k] for k in fields)


def canonical(url):
    return key(canon.url(key(url).removesuffix('.git').replace('http://github.com/', 'https://github.com/')))


def matching(url, repo, commit):
    link = classify(url)
    return (link.kind == 'commit' and link.repo and canonical(link.repo) == canonical(repo)
            and (link.sha or '').lower() == commit)


repo = 'https://github.com/example/project'
assert matching(repo + '/commit/' + 'a'*40, repo, 'a'*40)
assert not matching(repo + '/commit/aaaaaaaa', repo, 'a'*40)
assert not matching(repo + '/commit/' + 'a'*40, repo + '-fork', 'a'*40)
assert not matching(repo + '/pull/1', repo, 'a'*40)

aliases = defaultdict(set)
fixed = {}
for r in map(json.loads, baseline.open()):
    if r['status'] == 'fixed':
        fixed[triple(r)] = r
    for alias in r['aliases']:
        aliases[alias].add(r['advisory_id'])
inputs = {Path(r['local_input']).stem: r for r in csv.DictReader(
    (root.parents[1] / 'validation/inputs.csv').open()) if r['local_input'].endswith('.json')}
rows = sorted(csv.DictReader(sample.open()), key=triple)
assert len(rows) == len(set(map(triple, rows))) == 300
out = []
for r in rows:
    aid, repo, sha = triple(r)
    b = fixed[triple(r)]
    assert b['fix_source'] == r['fix_source']
    d = dataset / aid
    osv = json.loads((d/'osv.json').read_bytes())
    assert osv['id'] == aid
    current = b['modified'] == osv['modified'] and not osv.get('withdrawn')
    refs = defaultdict(set)
    if current:
        refs['osv'].update(x['url'] for x in osv.get('references', []))
    if (d/'extra_refs.json').exists():
        for x in json.loads((d/'extra_refs.json').read_bytes()):
            refs['extra_' + (x.get('source') or 'unknown')].add(x['url'])
    publishers = []
    for cve in sorted(set(b['aliases']) & inputs.keys()):
        if aliases[cve] != {aid}:
            continue
        meta = inputs[cve]
        raw = Path(meta['local_input']).read_bytes()
        assert sha256(raw).hexdigest() == meta['sha256']
        doc = json.loads(raw)
        assert doc['cveMetadata']['cveId'] == cve and doc['cveMetadata']['state'] == 'PUBLISHED'
        publishers.append(cve)
        refs['cna'].update(x['url'] for x in doc['containers']['cna'].get('references', []))
    hits = {src: sorted(u for u in urls if matching(u, repo, sha)) for src, urls in refs.items()}
    hits = {src: urls for src, urls in hits.items() if urls}
    has_commit = any(classify(u).kind == 'commit' for urls in refs.values() for u in urls)
    basis = 'exact_reference' if hits else 'other_or_short_commit' if has_commit else 'no_direct_commit'
    if not current:
        basis = 'snapshot_mismatch_or_withdrawn'
    locator = sorted({u for urls in hits.values() for u in urls}) or [str(d/'osv.json')]
    dependency = 'unknown'
    if hits:
        manifest = json.loads((d/'manifest.json').read_bytes())
        fix, = [f for f in manifest['fixes'] if (f['repo'], f['commit']) == (repo, sha)]
        candidates = json.loads((d/'candidates.json').read_bytes())
        assert candidates['osv_modified'] == b['modified']
        used = any(c.get('url') in locator for c in candidates['candidates'] if c['id'] in fix['candidate_ids'])
        dependency = 'used' if used else 'possible'
    out.append(dict(advisory_id=aid, repo=repo, commit=sha, stratum=r['stratum'],
                    verdict='supported' if hits and current else 'inconclusive', basis=basis,
                    locator=' '.join(locator), selection_dependency=dependency,
                    matching_sources=' '.join(sorted(hits)), publisher_records=' '.join(publishers)))
with (root/'results.csv').open('w', newline='') as stream:
    writer = csv.DictWriter(stream, fieldnames=out[0], lineterminator='\n')
    writer.writeheader()
    writer.writerows(out)
for col in ('basis', 'matching_sources', 'publisher_records'):
    print(col, Counter(bool(x[col]) if col=='publisher_records' else x[col] for x in out))
print(Counter((x['stratum'], x['verdict']) for x in out))
for p in (baseline, sample, root/'results.csv'):
    print(p, sha256(p.read_bytes()).hexdigest())
