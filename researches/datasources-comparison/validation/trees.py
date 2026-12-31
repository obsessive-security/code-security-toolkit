"""Look for identical before/after trees in every negative-only fixed tag."""
import csv
from pathlib import Path
import subprocess

root = Path(__file__).parent
keys = ('advisory_id', 'repo', 'commit')
negative = {tuple(r[k] for k in keys) for r in csv.DictReader((root/'results.csv').open())
            if r['tag_status'] == 'negative'}
assert len(negative) == 9


def git(*args):
    return subprocess.check_output(['git', '--no-lazy-fetch', '--no-replace-objects',
                                    '-C', mirror, *args], text=True)


rows = []
for r in csv.DictReader((root/'release-evidence.csv').open()):
    key = tuple(r[k] for k in keys)
    if key not in negative or r['check'] != 'fixed' or r['outcome'] == 'unavailable':
        continue
    aid, repo, sha = key
    mirror = Path('workspace/repos') / (repo.removeprefix('https://') + '.git')
    assert mirror.resolve().is_relative_to(Path('workspace/repos').resolve())
    before, after = git('rev-parse', sha+'^1^{tree}', sha+'^{tree}').split()
    assert before != after
    twins = []
    for line in git('log', '--format=%T %H %P', r['tag_commit']).splitlines():
        tree, commit, *parents = line.split()
        if tree == after and len(parents) == 1 and git('rev-parse', parents[0]+'^{tree}').strip() == before:
            assert commit != sha
            twins.append(commit)
    rows.append({**{k:r[k] for k in (*keys,'package','tag','tag_commit')},
                 'before':before, 'after':after, 'equivalent_commits':';'.join(sorted(twins))})
assert {tuple(r[k] for k in keys) for r in rows} == negative
assert any('868a2cfc96fe0498b43f6a69a2141ad2cbf80594' in r['equivalent_commits'] for r in rows)
with (root/'trees.csv').open('w',newline='') as stream:
    writer = csv.DictWriter(stream, fieldnames=rows[0], lineterminator='\n')
    writer.writeheader()
    writer.writerows(rows)
print(len(rows), 'checks', sum(bool(r['equivalent_commits']) for r in rows), 'with equivalent trees')
