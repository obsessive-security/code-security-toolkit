"""Reapply exported hunk bodies and check method spans against both exported file sides."""
import csv
import gzip
import json
from collections import Counter, defaultdict
from pathlib import Path
from osvtool.extraction.diffs import parse, split_lines, hunk_hash
from osvtool.extraction.methods import extract

ROOT = Path(__file__).parent
OUT = Path("workspace/runs/comparison/validation/structure")
keys = ("advisory_id","repo","commit")
priority = {tuple(r[k] for k in keys) for r in csv.DictReader((ROOT.parent/"audit/priority.csv").open())}


def table(name):
    for p in Path("workspace/export/hf-v0.1/data",name).glob("*.jsonl.gz"):
        with gzip.open(p) as stream:
            for r in map(json.loads, stream):
                if tuple(r[k] for k in keys) in priority:
                    yield r


def sides(text):
    old, new = [], []
    changes = [set(), set()]
    previous = ""
    for line in split_lines(text)[1:]:
        op = line[0]
        if op == "\\":
            for part, sign in ((old,"-"),(new,"+")):
                if previous in (sign," "):
                    part[-1] = part[-1].removesuffix("\n")
            continue
        assert op in (" ", "-", "+")
        if op == "-":
            changes[0].add(len(old))
        if op == "+":
            changes[1].add(len(new))
        if op != "+":
            old.append(line[1:])
        if op != "-":
            new.append(line[1:])
        previous = op
    return old, new, changes


assert sides("@@\n-a\n+b\n\\ No newline at end of file\n")[:2] == (["a\n"],["b"])
files = {(r["fix_id"],r["path"]):r for r in table("files")}
hunks, methods = defaultdict(list), defaultdict(list)
for h in table("hunks"):
    hunks[h["fix_id"],h["path"]].append(h)
for m in table("methods"):
    methods[m["fix_id"],m["file"]].append(m)
assert set(methods) <= set(files) and set(hunks) <= set(files)
assert len(files)==576 and sum(map(len,hunks.values()))==1534 and sum(map(len,methods.values()))==1504
evidence = []
for k,f in sorted(files.items()):
    old,new = (f[side+"_code"] or "" for side in ("vulnerable","fixed"))
    before = split_lines(old)
    after = split_lines(new)
    rebuilt = []
    pos = 0
    changed = {}
    bad = Counter()
    assert len(hunks[k])==f["hunk_count"]
    for i,r in enumerate(sorted(hunks[k],key=lambda h:h["hunk_index"]),1):
        diff, = parse(r["hunk_text"].encode())
        h, = diff.hunks
        a,b,changes = sides(h.text)
        x = h.old_start - bool(h.old_len)
        y = h.new_start - bool(h.new_len)
        metadata = (i == r["hunk_index"] and h.header.rstrip("\n")==r["header"]
                    and hunk_hash(h)==r["hunk_hash"]
                    and all(getattr(h,z)==r[z] for z in ("old_start","old_len","new_start","new_len")))
        rebuilt.extend(before[pos:x])
        if not (metadata and (len(a),len(b))==(h.old_len,h.new_len) and pos<=x
                and before[x:x+len(a)]==a and after[y:y+len(b)]==b and len(rebuilt)==y):
            bad["hunk"]+=1
        rebuilt.extend(b)
        pos=x+len(a)
        changed[i]=({x+1+n for n in changes[0]}, {y+1+n for n in changes[1]})
    rebuilt.extend(before[pos:])
    spans = {}
    if f["language"] in ("java","kotlin") and hunks[k]:
        for side,code in (("vulnerable",old),("fixed",new)):
            filename = (f["old_path"] or f["path"]) if side=="vulnerable" else f["path"]
            for method in extract(code.encode(),f["language"],filename):
                spans.setdefault((side,method.signature),method)
    expected = defaultdict(set)
    for (side,sig),m in spans.items():
        for idx,c in changed.items():
            if any(m.start_line<=line<=m.end_line for line in c[side=="fixed"]):
                expected[sig].add(idx)
    for m in methods[k]:
        sig = m["signature"]
        ok = set(m["hunk_indices"]) == expected.get(sig,set()) and bool(m["hunk_indices"])
        for side in ("vulnerable","fixed"):
            span = spans.get((side,sig))
            actual = tuple(m[side+"_"+field] for field in ("start_line","end_line","code"))
            ok &= actual == ((span.start_line,span.end_line,span.text) if span else (None,None,None))
        if not ok:
            bad["method"]+=1
    reverse = all(set(h["methods"])=={sig for sig,nums in expected.items() if h["hunk_index"] in nums} for h in hunks[k])
    coverage = set(expected)=={m["signature"] for m in methods[k]} and len(expected)==len(methods[k])
    evidence.append(dict(advisory_id=f["advisory_id"],repo=f["repo"],commit=f["commit"],fix_id=k[0],
                         path=k[1],hunks=len(hunks[k]),methods=len(methods[k]),hunk_errors=bad["hunk"],
                         method_errors=bad["method"],rebuilt_equal="".join(rebuilt)==new,
                         reverse_links=reverse,signature_coverage=coverage))
assert {tuple(r[key] for key in keys) for r in evidence}==priority
OUT.mkdir(exist_ok=True,parents=True)
with (OUT/"files.csv").open("w",newline="") as stream:
    writer=csv.DictWriter(stream,fieldnames=evidence[0],lineterminator="\n")
    writer.writeheader()
    writer.writerows(evidence)
for field in ("hunk_errors","method_errors","rebuilt_equal","reverse_links","signature_coverage"):
    print(field,Counter(r[field] for r in evidence))
