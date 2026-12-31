"""Read local manifest metadata only. Keep the v0.1 comparison independent."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from baseline import base_relationship

out = Path("workspace/runs/comparison/refresh")
root = Path("workspace/dataset/Maven")
out.mkdir(parents=True, exist_ok=True)
rows = []
counts = Counter()
for path in sorted(root.glob("*/osv.json")):
    aid = path.parent.name
    osv = json.loads(path.read_bytes())
    mp = path.with_name("manifest.json")
    m = json.loads(mp.read_bytes()) if mp.exists() else {}
    assert osv["id"] == aid == m.get("id", aid)
    status = m.get("status", "pending")
    counts[status] += 1
    modified = m.get("osv_modified", osv.get("modified"))
    packages = m.get("packages") if m else sorted({a["package"]["name"] for a in osv.get("affected", [])
                                                   if a.get("package", {}).get("name")})
    row = dict(advisory_id=aid, modified=modified,
               published=osv.get("published") if modified and modified == osv.get("modified") else None,
               aliases=(m or osv).get("aliases") or [], status=status,
               languages=m.get("languages") or [], packages=packages or [])
    fixes = m.get("fixes") or []
    assert bool(fixes) == (status == "fixed")
    for f in fixes or [{}]:
        rows.append(dict(row, repo=f.get("repo"), fix_id=aid+":"+f["dir"] if f else None,
                         **{k:f.get(k) for k in ("commit","parent","range_commit","fix_source")}))

def relation(row):
    return base_relationship(row["repo"],row["commit"],row["parent"]) if row["commit"] else None

print(counts, len(rows), flush=True)
with ThreadPoolExecutor(6) as pool:
    relations = list(pool.map(relation, rows))
for x,rel in zip(rows, relations):
    x["direct_parent"] = None if rel is None else rel == "direct"
raw = ''.join(json.dumps(x)+'\n' for x in rows).encode()
target = out/'baseline.jsonl'
if target.exists() and target.read_bytes() != raw:
    raise SystemExit("Local snapshot changed. Preserve the existing baseline and use a separate run.")
target.write_bytes(raw)
print(Counter(relations),sha256(raw).hexdigest())
