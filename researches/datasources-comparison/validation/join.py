"""Combine independent observations without voting on whether a mapping is correct."""
from collections import Counter, defaultdict
import csv
from pathlib import Path
import json
import re
from osvtool.repositories.canon import Canon, key

root = Path(__file__).parent
run = Path("workspace/runs/comparison")
data = run / "validation"
fields = ("advisory_id","repo","commit")


def read(path):
    with path.open() as stream:
        return list(csv.DictReader(stream))


def index(rows):
    grouped = defaultdict(list)
    for r in rows:
        grouped[tuple(r[k] for k in fields)].append(r)
    return grouped


def save(name, rows):
    with (root/name).open("w",newline="") as stream:
        w=csv.DictWriter(stream,fieldnames=rows[0],lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def labels(values):
    return ';'.join(sorted(set(values)))


priority = index(read(root.parent/'audit/priority.csv'))
pub = index(read(root/'publisher.csv'))
ids = index(read(data/'osv/results.csv'))
blobs = index(read(data/'reposvul/results.csv'))
tags = index(read(data/'ghsa/evidence.csv'))
structure = index(read(data/'structure/files.csv'))
assert len(priority)==187 and all(set(t)==set(priority) for t in (pub,ids,blobs,tags,structure))
provenance = defaultdict(set)
for x in read(run/'audit/provenance.csv'):
    provenance[x['fix_id']].add(x['candidate_id'])
canon = Canon.load(Path('workspace/dataset/Maven/_repo_canon.json'))
peers = defaultdict(set)
for x in read(root.parent/'links.csv'):
    peers[key(canon.url(x['repo'])),x['commit']].add(x['advisory_id'])
aliases = defaultdict(set)
for x in map(json.loads,(run/'baseline.jsonl').open()):
    for a in x['aliases']:
        aliases[a].add(x['advisory_id'])
results = []
for k in sorted(priority):
    aid,repo,sha=k
    p, = pub[k]
    m, = ids[k]
    b, = blobs[k]
    assert aliases[p['cve']]=={aid} and m['fix_id']==b['fix_id'] and provenance[m['fix_id']]
    assert p['cve_published'] and p['cve_published']<='2024-01-24'
    files=structure[k]
    assert int(b['files'])==len(files)
    clean=all(f['hunk_errors']==f['method_errors']=='0' and
              f['rebuilt_equal']==f['reverse_links']==f['signature_coverage']=='True' for f in files)
    checks=tags[k]
    fixed={(x['package'],x['observed']) for x in checks if x['check']=='fixed' and x['outcome']=='contained'}
    negative={x['tag'] for x in checks if x['check']=='fixed' and x['outcome']=='not_contained_or_incomplete'}
    prior={(x['package'],x['check'].removeprefix('affected_branch_before_')) for x in checks
           if x['check'].startswith('affected_branch_before_') and x['outcome']=='not_contained_or_incomplete'}
    ticket=p['matching_security_ids'] or p['matching_tracker_urls'] or p['osv_tracker_urls']
    conflicts=bool(p['other_security_ids'] and not p['matching_security_ids'])
    signal='identifier' if m['matching_ids'] else 'tracker' if ticket else 'none'
    metadata=Path("workspace/dataset/Maven")/aid
    inputs=' '.join((metadata/f).read_text().upper() for f in ('osv.json','extra_refs.json') if (metadata/f).exists())
    additional={t for t in p['matching_security_ids'].split() if not re.search(r'(?<![A-Z0-9-])'+re.escape(t)+r'(?![A-Z0-9-])',inputs)}
    results.append(dict(advisory_id=aid,repo=repo,commit=sha,cve=p['cve'],fix_id=m['fix_id'],
                        fix_source=m['fix_source'],selected_candidates=labels(provenance[m['fix_id']]),
                        signal=signal,matching_ids=m['matching_ids'],other_ids=m['other_ids'],
                        matching_security_ids=p['matching_security_ids'],new_bulletin_ids=labels(additional),
                        ticket_review=conflicts,tag_status=('mixed' if negative else 'positive') if fixed else 'negative' if negative else 'unknown',
                        contained_fixed_tags=labels(x['tag'] for x in checks if x['check']=='fixed' and x['outcome']=='contained'),
                        other_fixed_tags=labels(negative),paired_checks=len(fixed & prior),
                        other_matrix_ids=labels(peers[key(canon.url(repo)),sha]-{aid}),
                        file_count=len(files),hunk_count=sum(int(f['hunks']) for f in files),
                        method_count=sum(int(f['methods']) for f in files),
                        structure_ok=clean,blob_sides_ok=int(b['matched_sides'])==len(files)*2))
assert all(x['structure_ok'] and x['blob_sides_ok'] for x in results)
save("results.csv",results)
save("release-evidence.csv",sorted((r for rows in tags.values() for r in rows),
     key=lambda r: tuple(r[x] for x in (*fields,'package','check','observed'))))
print(Counter((r['signal'],r['tag_status']) for r in results))
for label,fn in {
    "identifier or ticket":lambda x:x['signal']!='none',
    "fixed":lambda x:x['contained_fixed_tags'],
    "paired":lambda x:x['paired_checks'],
    "both":lambda x:x['signal']!='none' and x['contained_fixed_tags'],
    "paired+signal":lambda x:x['signal']!='none' and x['paired_checks'],
    "neither":lambda x:x['signal']=='none' and not x['contained_fixed_tags'],
    "new":lambda x:x['new_bulletin_ids']}.items():
    selected=[r for r in results if fn(r)]
    print(label,len(selected),len({r['advisory_id'] for r in selected}))
print('no positive signal at ID level',142-len({r['advisory_id'] for r in results if r['signal']!='none' or r['contained_fixed_tags']}))
