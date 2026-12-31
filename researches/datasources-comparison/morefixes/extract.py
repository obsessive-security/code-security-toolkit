#!/usr/bin/env python3
"""Read MoreFixes PostgreSQL COPY rows as inert text; never execute the dump."""
import csv
import json
import sys
import zipfile
from collections import Counter, defaultdict


def copy_fields(line):
    # COPY escapes tabs and newlines; preserve escapes in fields not needed for matching.
    return line.rstrip('\r\n').split('\t')


def main(archive, baseline, output, minimum_score="0"):
    minimum_score = int(minimum_score)
    assert copy_fields('CVE-1\tabc\thttps://example.org/a\\tb\n') == ['CVE-1', 'abc', 'https://example.org/a\\tb']
    triples = set()
    rows = rejected = 0
    with zipfile.ZipFile(archive) as z:
        names = [n for n in z.namelist() if n.endswith('.sql') and not n.startswith('__MACOSX/')]
        assert len(names) == 1, names
        active = found = ended = False
        with z.open(names[0]) as src:
            for raw in src:
                if raw.startswith(b'COPY public.fixes '):
                    assert raw.startswith(b'COPY public.fixes (cve_id, hash, repo_url, rel_type, score, extraction_status) FROM stdin;')
                    active = found = True
                    continue
                if active and raw.rstrip(b'\r\n') == b'\\.':
                    ended = True
                    break
                if active:
                    rows += 1
                    fields = copy_fields(raw.decode('utf-8'))
                    if len(fields) != 6 or any(v == r'\N' for v in fields[:3]):
                        rejected += 1
                        continue
                    cve, sha, repo = fields[:3]
                    if fields[4] == r'\N' or int(fields[4]) < minimum_score:
                        continue
                    triples.add((cve, repo.rstrip('/').removesuffix('.git').lower(), sha.lower()))
        assert found and ended, 'fixes COPY table missing or incomplete'
    by_cve = defaultdict(set)
    for cve, repo, sha in triples:
        by_cve[cve].add((repo, sha))
    local = [json.loads(line) for line in open(baseline, encoding='utf8')]
    grouped = defaultdict(list)
    for row in local:
        grouped[row['advisory_id']].append(row)
    with open(output, 'w', newline='', encoding='utf8') as f:
        writer = csv.writer(f)
        writer.writerow(['advisory_id', 'source_id', 'repo', 'commit', 'evidence_type', 'url', 'outcome'])
        for advisory, items in grouped.items():
            cves = {alias for row in items for alias in row['aliases'] if alias in by_cve}
            local_links = {((r.get('repo') or '').rstrip('/').removesuffix('.git').lower(), (r.get('commit') or '').lower()) for r in items if r.get('commit')}
            for cve in sorted(cves):
                for repo, sha in sorted(by_cve[cve]):
                    writer.writerow([advisory, cve, repo, sha, 'fixes_table', 'https://zenodo.org/records/11199120', 'same_link' if (repo, sha) in local_links else 'external_only'])
    print(json.dumps({'copy_rows': rows, 'rejected': rejected, 'distinct_triples': len(triples), 'duplicate_rows': None, 'minimum_score': minimum_score, 'cves': len(by_cve), 'cves_multiple_repositories': sum(len({r for r, _ in links}) > 1 for links in by_cve.values()), 'cves_multiple_commits': sum(len(links) > 1 for links in by_cve.values()), 'matched_local_advisories': len({r['advisory_id'] for r in local if any(a in by_cve for a in r['aliases'])})}, indent=2))

if __name__ == '__main__':
    main(*sys.argv[1:])
