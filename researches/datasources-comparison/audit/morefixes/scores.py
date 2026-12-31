import csv, zipfile, collections, sys
src, dump, output = sys.argv[1:]
def norm(s): return s.rstrip('/').removesuffix('.git').lower()
with open(src, newline='') as f:
    rows = [r for r in csv.DictReader(f) if r['source'] == 'morefixes']
keys = {(r['advisory_id'], r['record_id'], r['repo'], r['commit']) for r in rows}
assert len(keys) == 1803
wanted = collections.defaultdict(list)
for key in keys: wanted[(key[1], norm(key[2]), key[3].lower())].append(key)
found = {}
with zipfile.ZipFile(dump) as z, z.open('dump_morefixes_27-03-2024_19_52_58.sql') as f:
    active = ended = False
    for line in f:
        if line.startswith(b'COPY public.fixes (cve_id, hash, repo_url, rel_type, score, extraction_status) FROM stdin;'):
            active = True; continue
        if active and line.rstrip(b'\r\n') == b'\\.': ended = True; break
        if active:
            v = line.rstrip(b'\r\n').decode().split('\t')
            assert len(v) == 6
            lookup = (v[0], norm(v[2]), v[1].lower())
            if lookup in wanted and v[4] != r'\N':
                score = int(v[4])
                for key in wanted[lookup]:
                    if key not in found or score > found[key][0]: found[key] = (score, {v[3]})
                    elif score == found[key][0]: found[key][1].add(v[3])
assert ended and set(found) == keys, (len(found), len(keys))
with open(output, 'w', newline='') as f:
    w = csv.writer(f); w.writerow(['advisory_id','record_id','repo','commit','score','rel_type'])
    for key in sorted(keys): w.writerow([*key, found[key][0], ';'.join(sorted(found[key][1]))])
print('keys',len(keys),'below65',sum(s < 65 for s, _ in found.values()),'at_least65',sum(s >= 65 for s, _ in found.values()),'tied_rel_types',sum(len(t)>1 for _,t in found.values()))
