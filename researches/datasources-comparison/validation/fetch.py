"""Fetch only published record identifiers and dated Jenkins bulletins for this cohort."""
from concurrent.futures import ThreadPoolExecutor
import csv
import json
from pathlib import Path
import re
import subprocess
import time

ROOT = Path(__file__).parent
RUN = Path('workspace/runs/comparison/validation')
REV = '73d6e59ded645cac9dd2f33bc21c15e39cd521ce'


def targets():
    ids = {x['advisory_id'] for x in csv.DictReader((ROOT.parent/'audit/priority.csv').open())}
    urls = {}
    for r in csv.DictReader((ROOT.parent/'audit/advisories.csv').open()):
        aid = r['advisory_id']
        if aid not in ids:
            continue
        cve = r['cve']
        year, num = re.fullmatch(r'CVE-([0-9]{4})-([0-9]{4,})', cve).groups()
        urls[RUN/'cna'/f'{cve}.json'] = f'https://raw.githubusercontent.com/CVEProject/cvelistV5/{REV}/cves/{year}/{num[:-3]}xxx/{cve}.json'
        for ref in json.loads((Path('workspace/dataset/Maven')/aid/'osv.json').read_bytes())['references']:
            m = re.fullmatch(r'https?://(?:www\.)?jenkins\.io/security/advisory/(\d{4}-\d{2}-\d{2})/?(?:#.*)?',ref['url'])
            if m:
                date = m[1]
                urls[RUN/'jenkins'/f'{date}.html'] = f'https://www.jenkins.io/security/advisory/{date}/'
    assert len(ids)==142
    return urls


def fetch(item):
    path, url = item
    if path.exists():
        return
    path.parent.mkdir(parents=True,exist_ok=True)
    time.sleep(.25)
    p = subprocess.run(['curl','-fsS','--max-time','25','--max-filesize','3000000',url],capture_output=True)
    if p.returncode:
        print(path.name,p.stderr.decode()[:110],flush=True)
        return
    if path.suffix=='.json':
        assert json.loads(p.stdout)['cveMetadata']['cveId']==path.stem
    else:
        assert b'Jenkins Security Advisory' in p.stdout
    path.write_bytes(p.stdout)


if __name__ == '__main__':
    items = targets()
    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(fetch, items.items()))
    print('available',sum(p.exists() for p in items),'of',len(items))
