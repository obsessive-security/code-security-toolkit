import os
import csv, json, re, struct, sys, zlib
from collections import Counter, defaultdict
from urllib.parse import urlsplit
from pathlib import Path

root = Path(__file__).resolve().parents[3]
scratch = root / 'workspace/runs/comparison/20261230/cvefixes'
b = (scratch / 'cvefixes-head.bin').read_bytes()
offset = 1485686
h = struct.unpack_from('<4s5H3L2H', b, offset)
assert h[0] == b'PK\x03\x04'
start = offset + 30 + h[-2] + h[-1]
gz = zlib.decompressobj(-15).decompress(b[start:])
sql = zlib.decompressobj(31).decompress(gz)
end = sql.index(b'CREATE TABLE', 100)
part = sql[:end]
pattern = re.compile(rb"INSERT INTO fixes VALUES\('([^']+)','([^']+)','([^']+)'\);")
rows = [tuple(x.decode() for x in m) for m in pattern.findall(part)]
assert len(rows) == part.count(b'INSERT INTO fixes VALUES(') == 12923
assert pattern.fullmatch(b"INSERT INTO fixes VALUES('CVE-1','abc','https://github.com/x/y');")

def norm(url):
    p = urlsplit(url.rstrip('/'))
    path = p.path.removesuffix('.git').lower()
    return (p.netloc.lower() + path) if p.netloc else ''

bycve = defaultdict(set)
for cve, sha, repo in rows:
    bycve[cve].add((norm(repo), sha.lower(), repo))
base = [json.loads(line) for line in (root / os.environ.get('COMPARISON_BASELINE', 'workspace/runs/comparison/baseline.jsonl')).open()]
byid = defaultdict(list)
for row in base: byid[row['advisory_id']].append(row)
counts = Counter()
with (Path(os.environ.get('COMPARISON_OUTPUT',str(scratch))) / 'matches.csv').open('w', newline='') as f:
    out = csv.writer(f); out.writerow(['advisory_id','source_id','repo','commit','evidence_type','url','outcome'])
    for aid, group in sorted(byid.items()):
        x = group[0]; status = x['status']; counts['advisories_'+status] += 1
        aliases = {a for r in group for a in r['aliases'] if a.startswith('CVE-')}
        date = x.get('published') or ''
        bucket = 'unknown' if not date else ('after' if date[:10] > '2024-07-23' else 'through')
        counts[f'{status}_date_{bucket}'] += 1
        ext = {(repo,sha) for c in aliases for repo,sha,_ in bycve.get(c, set())}
        local = {(norm(r['repo']),r['commit'].lower()) for r in group if r.get('repo') and r.get('commit')}
        if ext: counts[status+'_common_advisories'] += 1
        if status == 'fixed' and ext:
            if local == ext: cat='full'
            elif local & ext: cat='partial'
            else: cat='disjoint'
            counts['fixed_'+cat] += 1
            counts['fixed_shared_links'] += len(local & ext)
            counts['fixed_local_only_links'] += len(local-ext)
            counts['fixed_external_only_links'] += len(ext-local)
        for c in sorted(aliases):
            for nr,sha,repo in sorted(bycve.get(c, set())):
                out.writerow([aid,c,repo,sha,'fixes table',repo.rstrip('/')+'/commit/'+sha,'shared' if (nr,sha) in local else 'external_only'])
        for repo,sha in sorted(local-ext): out.writerow([aid,'',repo,sha,'local fix','','local_only'])
print(json.dumps({'fix_rows':len(rows),'distinct_triples':len(set(rows)),'distinct_cves':len(bycve),'baseline_rows':len(base),'counts':dict(sorted(counts.items()))},indent=2))
