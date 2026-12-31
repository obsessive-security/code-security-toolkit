import os
import csv, json, tarfile, sys
from collections import Counter, defaultdict
from pathlib import Path
from osvtool.repositories.urls import classify

archive = Path(sys.argv[1])
out = Path(sys.argv[2]); out.mkdir(parents=True, exist_ok=True)
local = defaultdict(list)
for line in Path(os.environ.get('COMPARISON_BASELINE', 'workspace/runs/comparison/baseline.jsonl')).open():
    row = json.loads(line); local[row['advisory_id']].append(row)
counts = Counter(); records = {}; expanded = 0; badpaths = 0
with tarfile.open(archive, 'r|gz') as tar:
    for member in tar:
        expanded += member.size
        if member.name.startswith('/') or '..' in Path(member.name).parts: badpaths += 1
        parts = member.name.split('/')
        if not member.isfile() or not member.name.endswith('.json') or len(parts) < 4 or parts[1] != 'advisories' or parts[2] not in ('github-reviewed', 'unreviewed', 'github-unreviewed'): continue
        counts['json_read'] += 1
        try: d = json.load(tar.extractfile(member))
        except (ValueError, UnicodeDecodeError): counts['rejected'] += 1; continue
        if not any(a.get('package', {}).get('ecosystem') == 'Maven' for a in d.get('affected', [])): continue
        group = parts[2]; counts[group + '_maven'] += 1
        if d.get('withdrawn'): counts[group + '_withdrawn'] += 1
        if group != 'github-reviewed' or d.get('withdrawn'): continue
        records[d['id']] = d
assert not badpaths
assert classify('https://github.com/x/y/pull/42').kind == 'pull'
assert classify('https://github.com/x/y/blob/abcdef0/a').kind == 'blob'
assert classify('https://github.com/x/y/commit/' + 'a'*40).kind == 'commit'
fields = ['advisory_id','source_id','repo','commit','evidence_type','url','outcome']
comparison = []; kinds = Counter(); status = Counter(); set_counts = Counter()
for ident, d in records.items():
    refs = []
    for ref in d.get('references', []):
        u = ref.get('url', ''); p = classify(u); kinds[p.kind] += 1
        if p.kind == 'commit' and p.repo and p.sha: refs.append((p.repo.lower().rstrip('/'), p.sha.lower(), u))
    if ident not in local: continue
    rows = local[ident]; status[rows[0]['status']] += 1
    lset = {(x['repo'].lower().rstrip('/'), x['commit'].lower()) for x in rows if x['repo'] and x['commit']}
    eset = {(r,s) for r,s,u in refs if len(s)==40}
    short = any(len(s)!=40 for r,s,u in refs)
    if rows[0]['status'] == 'fixed':
        if short: category = 'short_sha_unresolved'
        elif not eset: category = 'no_full_commit_reference'
        elif lset == eset: category = 'equal'
        elif lset & eset: category = 'partial_overlap'
        else: category = 'disjoint'
        set_counts[category] += 1
    for r,s,u in refs:
        outcome = 'short_sha_unresolved' if len(s)!=40 else ('exact_endpoint' if (r,s) in lset else 'external_reference_unresolved')
        comparison.append(dict(advisory_id=ident, source_id=ident, repo=r, commit=s, evidence_type='commit_reference', url=u, outcome=outcome))
    for r,s in lset - eset:
        comparison.append(dict(advisory_id=ident, source_id=ident, repo=r, commit=s, evidence_type='local_fix', url='', outcome='local_endpoint_unresolved'))
comparison.sort(key=lambda x: tuple(x[f] for f in fields))
for name, data in [('matches.csv', comparison), ('review.csv', [r for r in comparison if r['outcome'] != 'exact_endpoint'])]:
    with (out / name).open('w', newline='') as f:
        w=csv.DictWriter(f, fieldnames=fields); w.writeheader(); w.writerows(data)
print(json.dumps(dict(counts=counts, reference_kinds=kinds, common_status=status, fixed_sets=set_counts, rows=len(comparison), outcomes=Counter(r['outcome'] for r in comparison), expanded_bytes=expanded, bad_paths=badpaths), indent=2, sort_keys=True))
