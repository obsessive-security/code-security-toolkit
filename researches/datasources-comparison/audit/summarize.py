"""Reconcile the frozen advisory and link cohorts. Run after the source scripts."""
from collections import Counter, defaultdict
from pathlib import Path
import csv
import json

root = Path(__file__).parent
run = Path('workspace/runs/comparison')
scratch = run / 'audit'


def read(path):
    with path.open() as stream:
        return list(csv.DictReader(stream))


def write(name, rows):
    with (root / name).open('w', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=rows[0], lineterminator='\n')
        writer.writeheader()
        writer.writerows(rows)


def group(rows, keys):
    groups = defaultdict(list)
    for row in rows:
        groups[tuple(row[k] for k in keys)].append(row)
    return groups


def joined(rows, column):
    return ';'.join(sorted({x[column] for x in rows if x[column]}))


links = read(root.parent / 'links.csv')
expected = {r['advisory_id'] for r in map(json.loads, (run / 'baseline.jsonl').open())
            if r['status'] == 'fixed'} - {r['advisory_id'] for r in links}
by_id = ('advisory_id',)
osv = group(read(scratch / 'osv/results.csv'), by_id)
inventory = group(read(scratch / 'sap/results.csv'), by_id)
selected = group(read(scratch / 'provenance.csv'), by_id)
extra = group(read(scratch / 'excluded.csv'), by_id)
scores = group(read(scratch / 'morefixes/scores.csv'), ('advisory_id','record_id','repo','commit'))
assert len(expected) == 405 and set(osv) == set(inventory) == set(selected) == {(x,) for x in expected}
assert set(extra) <= set(osv) and len(scores) == 1803
advisories = []
for k in sorted(osv):
    o, = osv[k]
    inv, = inventory[k]
    p = selected[k]
    refs = [x for x in p if x['input_source']]
    matched = [x for x in extra[k] if x['relation'] in ('endpoint','interior')]
    score_hits = []
    for r in extra[k]:
        if r['source'] == 'morefixes':
            score, = scores[k[0],r['source_id'],r['raw_repo'],r['original']]
            value = int(score['score'])
            assert (value < 65) == ('outside_score_scope' in r['exclusion'])
            if value < 65 and r in matched:
                score_hits.append(value)
    date = o['published'][:10]
    window = ('unknown' if not date else 'through_2024-01-24' if date <= '2024-01-24'
              else '2024-01-25_to_2024-07-23' if date <= '2024-07-23' else 'after_2024-07-23')
    flags = {r['evidence'] for r in refs}
    if 'full_endpoint' in flags:
        bucket = 'input_full_sha'
    elif 'endpoint_prefix' in flags:
        bucket = 'input_prefix'
    elif refs:
        bucket = 'input_pr_or_svn'
    elif any('ambiguous_id' in r['exclusion'] for r in matched):
        bucket = 'ambiguous_alias'
    elif score_hits:
        bucket = 'below_threshold_overlap'
    elif matched:
        bucket = 'other_excluded_overlap'
    else:
        bucket = 'no_selected_url_or_excluded_match'
    advisories.append(dict(advisory_id=k[0], review_group=bucket, cve=o['cve'], published=date,
                           date_window=window, packages=o['packages'], fix_sources=o['fix_sources'],
                           fix_count=len({r['fix_id'] for r in p}), all_direct=all(r['direct_parent']=='True' for r in p),
                           selected_url_sources=joined(refs,'input_source'), selected_url_types=joined(refs,'evidence'),
                           excluded_sources=inv['sources_with_retained_rows'], matching_excluded_sources=joined(matched,'source'),
                           max_matching_subthreshold_score=max(score_hits,default=''),
                           ghsa_record=o['ghsa_record'], osv_record=o['osv_record'],
                           reference_classes=o['reference_classes']))
write('advisories.csv', advisories)
print('Advisories', Counter(x['review_group'] for x in advisories))
print('Dates',Counter(x['date_window'] for x in advisories))
print('Subthreshold',sum(x['max_matching_subthreshold_score']!='' for x in advisories))
print('Unattributed',Counter((x['date_window'],x['all_direct']) for x in advisories if x['review_group'].startswith('no_selected')))

triple = ('advisory_id','repo','commit')
unresolved = group([x for x in links if x['relation']=='unresolved'], triple)
other_hits = {x['advisory_id'] for x in links if x['relation']!='unresolved'}
git = group(read(scratch / 'ghsa/results.csv'), triple)
evidence = group(read(scratch / 'ghsa/evidence.csv'), triple)
assert len(unresolved) == 188 and set(unresolved) == set(git) == set(evidence)
assert sum(x['repository']=='present' for (x,) in git.values()) >= 169
out = []
for k in sorted(git):
    row, = git[k]
    original, = unresolved[k]
    assert set(row['sources'].split(';')) == set(original['sources'].split())
    checked = [x for x in evidence[k] if x['patch_result'] in ('equal','different')]
    equal = [x for x in checked if x['patch_result']=='equal']
    out.append(dict(**row, has_other_match=k[0] in other_hits,
                    patch_comparisons=len(checked), equal_patch_tips=joined(equal,'local_tip'),
                    patch_results=joined(evidence[k],'patch_result')))
write('discrepancies.csv', out)
print('Links',Counter(x['outcomes'] for x in out))
for name, subset in [('all',out),('patch checked',[x for x in out if x['patch_comparisons']]),
                     ('patch equal',[x for x in out if x['equal_patch_tips']])]:
    print(name,len(subset),len({x['advisory_id'] for x in subset}),Counter(x['has_other_match'] for x in subset))
