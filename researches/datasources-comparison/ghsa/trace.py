import json
from collections import Counter
from pathlib import Path

rows = [json.loads(line) for line in Path('workspace/runs/comparison/baseline.jsonl').read_text().splitlines()]
advisories = {row['advisory_id']: row for row in rows}
counts = Counter(row['status'] for row in advisories.values())
print('advisories:', len(advisories), 'statuses:', dict(sorted(counts.items())))
fixed = [row for row in advisories.values() if row['status'] == 'fixed']
print('fixed CVE:', sum(any(a.startswith('CVE-') for a in row['aliases']) for row in fixed))
print('fixed Java:', sum('java' in row['languages'] for row in fixed), 'Kotlin:', sum('kotlin' in row['languages'] for row in fixed))
trace = [row for row in rows if row['advisory_id'] == 'GHSA-22wj-vf5f-wrvj']
assert len(trace) == 1 and trace[0]['commit'] == '581ed18ff9d6b3761d851620ed88a3994a351a0d'
print('trace:', json.dumps(trace[0], sort_keys=True))
