"""`osvtool judge-report`: aggregate judge attempt logs and manifests to improve the flow.

Reads workspace/runs/judges/<id>/NN-<judge>.json and <dataset>/<id>/manifest.json. With --compare-judges it
runs every judge on the given advisories (no rotation, no materialize) and reports agreement.
"""
from __future__ import annotations

import json
import os
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from osvtool import paths
from osvtool.review.decision import validate
from osvtool.repositories.gitrepo import RepoCache
from osvtool.jsonio import read_json


def _attempts(runs_dir: Path) -> list[dict]:
    out = []
    root = Path(runs_dir) / "judges"
    if not root.is_dir():
        return out
    for d in sorted(root.iterdir()):
        for f in sorted(d.glob("[0-9][0-9]-*.json")):
            rec = read_json(f)
            if isinstance(rec, dict) and rec.get("judge"):
                rec["id"] = d.name
                out.append(rec)
    return out


def _manifests(dataset: Path) -> dict[str, dict]:
    out = {}
    if not Path(dataset).is_dir():
        return out
    for d in sorted(Path(dataset).iterdir()):
        m = read_json(d / "manifest.json") if d.is_dir() else None
        if isinstance(m, dict):
            out[d.name] = m
    return out


def _stats(costs: list, durs: list) -> dict:
    c = [x for x in costs if isinstance(x, (int, float))]
    d = [x for x in durs if isinstance(x, (int, float))]
    return {"n": max(len(costs), len(durs)),
            "mean_cost_usd": round(statistics.fmean(c), 6) if c else None,
            "median_cost_usd": round(statistics.median(c), 6) if c else None,
            "mean_duration_s": round(statistics.fmean(d), 3) if d else None,
            "median_duration_s": round(statistics.median(d), 3) if d else None}


def _rate(table: dict) -> dict:
    return {j: {k: {"attempts": v[0], "refused": v[1], "rate": round(v[1] / v[0], 4) if v[0] else 0.0}
                for k, v in sorted(keys.items())} for j, keys in sorted(table.items())}


def build_report(runs_dir: Path, dataset: Path) -> dict:
    attempts = _attempts(runs_dir)
    mans = _manifests(dataset)

    outcomes: dict[str, Counter] = defaultdict(Counter)
    by_class: dict = defaultdict(lambda: defaultdict(lambda: [0, 0]))
    by_cwe: dict = defaultdict(lambda: defaultdict(lambda: [0, 0]))
    costs, durs = defaultdict(list), defaultdict(list)
    adv_dur: dict[str, float] = defaultdict(float)
    for a in attempts:
        j, o = a["judge"], a.get("outcome", "?")
        outcomes[j][o] += 1
        m = mans.get(a["id"]) or {}
        vc = m.get("vuln_class") or "unknown"
        cwe = (m.get("cwe_ids") or ["unknown"])[0]
        for table, key in ((by_class, vc), (by_cwe, cwe)):
            table[j][key][0] += 1
            table[j][key][1] += o == "refused"
        costs[j].append(a.get("cost_usd"))
        durs[j].append(a.get("duration_s"))
        adv_dur[a["id"]] += a.get("duration_s") or 0

    src_cost, src_dur = defaultdict(list), defaultdict(list)
    for id_, m in mans.items():
        for src in {f.get("fix_source") for f in m.get("fixes") or [] if f.get("fix_source")}:
            src_cost[src].append(m.get("judge_cost_usd"))
            src_dur[src].append(adv_dur.get(id_))
    by_source = {}
    for src in sorted(src_cost):
        s = _stats(src_cost[src], src_dur[src])
        s["advisories"] = len(src_cost[src])
        by_source[src] = s

    rotated = sorted(id_ for id_, m in mans.items()
                     if len({a.get("judge") for a in m.get("judge_attempts") or []}) > 1)

    commits: dict[str, list[tuple[str, frozenset]]] = defaultdict(list)
    for id_, m in mans.items():
        for f in m.get("fixes") or []:
            sel = frozenset((x.get("path"), tuple(h.get("hunk_hash") for h in x.get("hunks") or []))
                            for x in f.get("files") or [])
            if f.get("commit"):
                commits[f["commit"]].append((id_, sel))
    shared = []
    for sha, rows in sorted(commits.items()):
        if len({r[0] for r in rows}) >= 2 and len({r[1] for r in rows}) > 1:
            shared.append({"commit": sha, "ids": sorted({r[0] for r in rows}),
                           "selections": {r[0]: sorted(p for p, _ in r[1]) for r in rows}})

    return {
        "attempts": len(attempts), "advisories": len(mans),
        "outcomes": {j: dict(c) for j, c in sorted(outcomes.items())},
        "refusal_rate": {"by_vuln_class": _rate(by_class), "by_cwe": _rate(by_cwe)},
        "cost": {"by_judge": {j: _stats(costs[j], durs[j]) for j in sorted(costs)}, "by_fix_source": by_source},
        "rotated": rotated,
        "status": dict(sorted(Counter(m.get("status") for m in mans.values()).items())),
        "shared_commit_disagreements": shared,
    }


def format_report(r: dict) -> str:
    L = [f"attempts: {r['attempts']}   advisories with manifest: {r['advisories']}", "", "## outcomes per judge"]
    for j, c in r["outcomes"].items():
        L.append(f"  {j:8s} " + ", ".join(f"{k}={v}" for k, v in sorted(c.items())))
    for title, key in (("refusal rate by vuln_class", "by_vuln_class"), ("refusal rate by first CWE", "by_cwe")):
        L += ["", f"## {title}"]
        for j, rows in r["refusal_rate"][key].items():
            for k, v in rows.items():
                if v["refused"]:
                    L.append(f"  {j:8s} {k:24s} {v['refused']}/{v['attempts']} = {v['rate']:.0%}")
    L += ["", "## cost / duration per judge"]
    for j, s in r["cost"]["by_judge"].items():
        L.append(f"  {j:8s} n={s['n']} mean ${s['mean_cost_usd']} median ${s['median_cost_usd']} "
                 f"mean {s['mean_duration_s']}s median {s['median_duration_s']}s")
    L += ["", "## cost / duration per fix_source"]
    for k, s in r["cost"]["by_fix_source"].items():
        L.append(f"  {k:10s} advisories={s['advisories']} mean ${s['mean_cost_usd']} mean {s['mean_duration_s']}s")
    L += ["", f"## needed rotation ({len(r['rotated'])})", "  " + (", ".join(r["rotated"][:50]) or "-")]
    L += ["", "## status", "  " + ", ".join(f"{k}={v}" for k, v in r["status"].items())]
    L += ["", f"## shared commits with different selections ({len(r['shared_commit_disagreements'])})"]
    for s in r["shared_commit_disagreements"][:50]:
        L.append(f"  {s['commit'][:12]} " + "; ".join(f"{i}: {','.join(p)}" for i, p in s["selections"].items()))
    return "\n".join(L) + "\n"


def compare_judges(dataset: Path, ids: list[str], judges: list[str], models: dict, prompt: str, timeout: int,
                   budget: float | None, runs_dir: Path, repos_dir: Path) -> dict:
    from osvtool.review.judges import run_judges
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    log_root = Path(runs_dir) / "compare" / stamp
    cache = RepoCache(Path(repos_dir))
    os.environ.setdefault("OSVTOOL_REPOS_DIR", str(Path(repos_dir).resolve()))
    rows = []
    for id_ in ids:
        d = (Path(dataset) / id_).resolve()
        cands = read_json(d / "candidates.json") or {"candidates": []}

        p = prompt + f"\n\nAdvisory directory: {d}\n"
        row = {"id": id_, "judges": {}}
        for j in judges:
            att = run_judges(d, [j], models, p, timeout, budget, set(), log_root,
                             lambda dec: validate(dec, cands, cache.existing))  # never clones
            last = att[-1]
            dec = last.decision if last.outcome == "accepted" else None
            row["judges"][j] = {
                "outcome": last.outcome, "status": dec.get("status") if dec else None,
                "candidate_ids": sorted({c for f in dec.get("fixes", []) for c in f["candidate_ids"]}) if dec else None,
                "paths": sorted({s["path"] for f in dec.get("fixes", []) for s in f["selected"]}) if dec else None,
                "cost_usd": last.cost_usd}
        acc = [v for v in row["judges"].values() if v["outcome"] == "accepted"]
        for key in ("status", "candidate_ids", "paths"):
            row[f"agree_{key}"] = len({json.dumps(v[key]) for v in acc}) <= 1 if acc else None
        rows.append(row)
    return {"log_root": str(log_root), "advisories": rows}


def _cmd(args) -> int:
    if args.compare_judges:
        if not args.ids:
            print("error: --compare-judges needs --ids")
            return 2
        prompt = Path(args.prompt).read_text(encoding="utf-8")
        os.environ["PATH"] = str(Path(sys.executable).parent) + os.pathsep + os.environ.get("PATH", "")
        rep = compare_judges(Path(args.dataset), args.ids, [j for j in args.judges.split(",") if j], {},
                             prompt, args.timeout, args.max_budget_usd, Path(args.runs_dir), Path(args.repos_dir))
        if args.json:
            print(json.dumps(rep, indent=1))
        else:
            for r in rep["advisories"]:
                print(f"{r['id']}: status agree={r['agree_status']} candidates agree={r['agree_candidate_ids']} "
                      f"paths agree={r['agree_paths']}")
                for j, v in r["judges"].items():
                    print(f"   {j:8s} {v['outcome']:16s} {v['status']} {v['candidate_ids']} {v['paths']}")
            print(f"logs: {rep['log_root']}")
        return 0
    r = build_report(Path(args.runs_dir), Path(args.dataset))
    print(json.dumps(r, indent=1) if args.json else format_report(r), end="" if not args.json else "\n")
    return 0


def add_cli(sub) -> None:
    from osvtool.runner import DEFAULT_JUDGES
    from osvtool.review import DEFAULT_PROMPT
    p = sub.add_parser("judge-report", help="aggregate judge logs and manifests")
    p.add_argument("--runs-dir", default=paths.RUNS)
    p.add_argument("--dataset", default=paths.MAVEN)
    p.add_argument("--repos-dir", default=paths.REPOS)
    p.add_argument("--json", action="store_true")
    p.add_argument("--compare-judges", action="store_true")
    p.add_argument("--ids", nargs="+", default=None)
    p.add_argument("--judges", default=DEFAULT_JUDGES)
    p.add_argument("--prompt", default=str(DEFAULT_PROMPT))
    p.add_argument("--timeout", type=int, default=900)
    p.add_argument("--max-budget-usd", type=float, default=1.0)
    p.set_defaults(func=_cmd)
