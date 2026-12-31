"""Reconcile evidence omitted by the original full-SHA and source eligibility filters."""
import csv
import json
import re
import subprocess
import sys
from pathlib import Path
from collections import Counter, defaultdict

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from overlap import normalize, relation

run = Path("workspace/runs/comparison")
scratch = run / "audit"


def read(path):
    with path.open() as stream:
        return list(csv.DictReader(stream))


def expand(mirror, short):
    if not re.fullmatch('[a-f0-9]{4,39}', short):
        return '', 'invalid_prefix'
    if not mirror or not mirror.is_dir():
        return '', 'missing_mirror'
    args = ['git', '--no-lazy-fetch', '--no-replace-objects', '-C', mirror]
    objects = subprocess.check_output(args + ['rev-parse', '--disambiguate=' + short], text=True).split()
    if len(objects) != 1:
        return '', 'ambiguous' if objects else 'absent'
    if subprocess.check_output(args + ['cat-file', '-t', objects[0]], text=True).strip() != 'commit':
        return '', 'non_commit'
    return objects[0], 'expanded'


def main():
    local = defaultdict(list)
    aliases = defaultdict(set)
    mirrors = {}
    for r in map(json.loads, (run / 'baseline.jsonl').open()):
        for alias in r['aliases']:
            aliases[alias].add(r['advisory_id'])
        if r['repo']:
            repo = normalize(r['repo'])
            local[r['advisory_id'], repo].append(r)
            mirrors[repo] = Path('workspace/repos') / (r['repo'].removeprefix('https://') + '.git')
    scoped = {(r['advisory_id'], r['source_id'], r['repo'], r['commit'])
              for r in read(run / '20261230T2322Z/morefixes/scoped.csv')}
    results = []
    for r in read(scratch / 'sap/evidence.csv'):
        aid, src, rid, url, sha = (r[k] for k in ('advisory_id','source','record_id','repo','commit'))
        repo = normalize(url)
        group = local[aid, repo]
        why = []
        if rid != aid and aliases[rid] != {aid}:
            why.append('ambiguous_id')
        if src == 'morefixes' and (aid, rid, url, sha) not in scoped:
            why.append('outside_score_scope')
        if src == 'reposvul' and r['classification'] == 'local_language_not_java':
            why.append('language')
        full = sha
        if not re.fullmatch('[a-f0-9]{40}', sha):
            full, status = expand(mirrors.get(repo), sha)
            why.append('prefix_' + status)
        assert why, r
        result = relation(group, full) if full and group else 'no_same_repo' if not group else 'unresolved'
        results.append(dict(advisory_id=aid, source=src, source_id=rid, raw_repo=url, repo=repo, original=sha,
                            resolved=full, exclusion=' '.join(why), relation=result))
    assert len(results) == 1825
    with (scratch / 'excluded.csv').open('w',newline='') as stream:
        w=csv.DictWriter(stream,fieldnames=results[0],lineterminator='\n')
        w.writeheader()
        w.writerows(results)
    print(Counter((r['source'], r['exclusion'], r['relation']) for r in results))


if __name__ == '__main__':
    main()
