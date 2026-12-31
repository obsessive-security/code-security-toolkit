"""Draw distinct links by deterministic random rank within each selection method."""
import csv
import json
from collections import defaultdict
from hashlib import sha256
from pathlib import Path

here = Path(__file__).parent
base = Path("workspace/runs/comparison/refresh/baseline.jsonl").read_bytes()
assert sha256(base).hexdigest() == "9bbd3ba82b37d694cfe16d10fd5d7e953e452c59db46a27032dea04034404370"
seed = "maven-20261231-refresh-1"
allocation = dict(commit_ref=120, tag_log=52, log_grep=50, tag_diff=36, pr=18, svn=11, vhash=10, compare=3)
strata = defaultdict(list)
seen = set()
for row in map(json.loads, base.splitlines()):
    if row["status"] != "fixed":
        continue
    key = tuple(row[k] for k in ("advisory_id","repo","commit"))
    assert key not in seen and all(key)
    seen.add(key)
    rank = sha256("\t".join((seed,*key)).encode()).digest()
    strata[row["fix_source"]].append((rank,key," ".join(row["aliases"])))
assert len(seen)==5440 and set(strata)==set(allocation) and sum(allocation.values())==300
with (here/"sample.csv").open("w",newline="") as stream:
    writer = csv.writer(stream,lineterminator="\n")
    writer.writerow(["advisory_id","repo","commit","fix_source","aliases","stratum","population","sample_size","inclusion_probability"])
    for method,n in allocation.items():
        size = len(strata[method])
        assert n <= size
        for _,key,aliases in sorted(strata[method])[:n]:
            writer.writerow([*key,method,aliases,method,size,n,n/size])
print(sha256((here/"sample.csv").read_bytes()).hexdigest())
