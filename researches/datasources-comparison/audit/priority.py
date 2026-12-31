"""Prioritize historical, direct-parent candidates using exact IDs in Git metadata."""
import csv
import json
from pathlib import Path
import re
import subprocess

root = Path(__file__).parent
cohort = {r['advisory_id']: r for r in csv.DictReader((root/'advisories.csv').open())
          if r['review_group'] == 'no_selected_url_or_excluded_match'
          and r['date_window'] == 'through_2024-01-24' and r['all_direct'] == 'True' and r['cve']}
pattern = re.compile(r'(?<![A-Z0-9-])(?:CVE-[0-9]{4}-[0-9]{4,}|GHSA-[A-Z0-9]{4}(?:-[A-Z0-9]{4}){2})(?![A-Z0-9-])')
assert pattern.findall('CVE-2020-12345, CVE-2020-1234A') == ['CVE-2020-12345']
rows = []
for r in map(json.loads, open('workspace/runs/comparison/baseline.jsonl')):
    aid = r['advisory_id']
    if aid not in cohort:
        continue
    mirror = Path('workspace/repos') / (r['repo'].removeprefix('https://') + '.git')
    assert mirror.resolve().is_relative_to(Path('workspace/repos').resolve())
    raw = subprocess.check_output(['git','--no-lazy-fetch','--no-replace-objects','-C',mirror,
                                   'cat-file','commit',r['commit']])
    message = raw.split(b'\n\n',1)[1].decode('utf-8','replace').upper()
    exact = {s.upper() for s in [aid,*r['aliases']]} & set(pattern.findall(message))
    rows.append(dict(advisory_id=aid, published=cohort[aid]['published'], repo=r['repo'],
                     commit=r['commit'], fix_source=r['fix_source'], mentioned_ids=';'.join(sorted(exact))))
assert len(cohort) == len({x['advisory_id'] for x in rows}) == 142
rows.sort(key=lambda x: (not x['mentioned_ids'], x['advisory_id'], x['commit']))
with (root/'priority.csv').open('w', newline='') as stream:
    writer = csv.DictWriter(stream, fieldnames=rows[0], lineterminator='\n')
    writer.writeheader()
    writer.writerows(rows)
hits = [x for x in rows if x['mentioned_ids']]
print(len(rows), 'fixes,', len(hits), 'mention an identifier for', len({x['advisory_id'] for x in hits}), 'IDs')
