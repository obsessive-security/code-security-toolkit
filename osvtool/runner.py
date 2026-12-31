"""Stage 2 runner: resolve -> judge (with rotation) -> materialize, for every advisory directory.

Resumable and parallel. One advisory failing never stops the run; every advisory ends with a
manifest.json carrying its status. Logs: workspace/runs/<UTC timestamp>.jsonl (one line per judge attempt plus
one `final` line per advisory) and workspace/runs/judges/<id>/ (per-attempt logs, written by osvtool.review.judges).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import sys
import threading
import time
import traceback
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from osvtool import PIPELINE_VERSION, paths
from osvtool.repositories.canon import Canon, build as canon_build
from osvtool.resolution.clone_cmd import all_urls, clone_all
from osvtool.review import DEFAULT_PROMPT
from osvtool.review.decision import validate
from osvtool.resolution.candidates import BadArgs, by_id, range_commit, usable
from osvtool.repositories.gitrepo import EMPTY_TREE, GitError, RepoCache, check_sandbox
from osvtool.review.judges import BACKENDS, WorkspaceTamperedError, run_judges
from osvtool.jsonio import read_json, write_json_atomic
from osvtool.extraction.materialize import materialize, osv_fields, write_status_manifest
from osvtool.resolution.resolve import MAX_FILES, load_repo_map, resolve
from osvtool.repositories.urls import classify

FINAL = {"fixed", "no_fix_found", "not_code_fix", "ambiguous", "skipped_withdrawn", "skipped_malicious"}
RETRY_FLAG = {"judge_failed", "agent_budget_exceeded"}
DEFAULT_JUDGES = "claude,agy,codex"


# ---------------------------------------------------------------- selection

def advisory_dirs(dataset: Path) -> list[Path]:
    return sorted(d for d in Path(dataset).iterdir()
                  if d.is_dir() and not d.is_symlink() and not d.name.startswith((".", "_"))
                  and (d / "osv.json").exists())


def _tier(osv: dict) -> str:
    kinds = set()
    for r in osv.get("references") or []:
        if not isinstance(r, dict):
            continue
        lk = classify(r.get("url", ""))
        kinds.add(lk.kind)
        if lk.repo:
            kinds.add("repo")
    if "commit" in kinds:
        return "commit_url"
    if "pull" in kinds:
        return "pr_url"
    return "repo_only" if "repo" in kinds else "none"


def _skip(osv: dict, name: str) -> tuple[str, str] | None:
    """(status, reason) for advisories stage 2 never judges, else None."""
    if osv.get("withdrawn"):
        return "skipped_withdrawn", "withdrawn advisory"
    if str(osv.get("id", name)).startswith("MAL-"):
        return "skipped_malicious", "malicious package report"
    return None


def pilot_sample(osv_dirs: list[Path], n: int, seed: int) -> list[Path]:
    """Stratified by (fix-pointer tier, project family), round-robin over strata, deterministic."""
    strata: dict[tuple[str, str], list[Path]] = {}
    for d in sorted(osv_dirs, key=lambda p: p.name):
        osv = read_json(d / "osv.json")
        if not isinstance(osv, dict) or _skip(osv, d.name):
            continue
        key = (_tier(osv), osv_fields(osv)["project_family"])
        strata.setdefault(key, []).append(d)
    rng = random.Random(seed)
    queues = []
    for key in sorted(strata):
        items = list(strata[key])
        rng.shuffle(items)
        queues.append(items)
    out: list[Path] = []
    while len(out) < n and any(queues):
        for q in queues:
            if q and len(out) < n:
                out.append(q.pop(0))
    return out


def _select(args) -> list[Path]:
    dirs = advisory_dirs(Path(args.dataset))
    if args.ids:
        ids = list(args.ids)
        if len(ids) == 1 and Path(ids[0]).is_file():
            ids = [x.strip() for x in Path(ids[0]).read_text().splitlines() if x.strip()]
        wanted = set(ids)
        dirs = [d for d in dirs if d.name in wanted]
    if args.pilot:
        dirs = pilot_sample(dirs, args.pilot, args.seed)
    if args.limit:
        dirs = dirs[: args.limit]
    return dirs


# ---------------------------------------------------------------- per advisory

class Ctx:
    def __init__(self, args):
        self.args = args
        self.cache = RepoCache(Path(args.repos_dir), fetch_existing=not args.no_fetch)
        self.runs = Path(args.runs_dir)
        self.runs.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        self.log_path = self.runs / f"{stamp}.jsonl"
        self.lock = threading.Lock()
        self.canon = Canon.load(Path(args.dataset) / "_repo_canon.json")
        self.repo_map = load_repo_map(Path(args.repo_map) if args.repo_map else Path(args.dataset) / "_repo_map.json")
        self.prompt_bytes = b""
        if not (args.only_resolve or args.dry_run):
            self.prompt_bytes = Path(args.prompt).read_bytes()
        self.prompt_hash = hashlib.sha256(self.prompt_bytes).hexdigest()[:16]
        self.order = [j.strip() for j in args.judges.split(",") if j.strip()]
        self.models = {name: getattr(args, f"model_{name}") for name in BACKENDS}
        self.rotate_on = {x.strip() for x in (args.rotate_on or "").split(",") if x.strip()}
        self.halted = threading.Event()  # set on the first rate/usage limit: start no more advisories

    def log(self, rec: dict) -> None:
        with self.lock, self.log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def _needs_work(d: Path, osv: dict, args) -> tuple[bool, bool]:
    """(run at all, reuse candidates)."""
    m = read_json(d / "manifest.json")
    if args.force or not isinstance(m, dict) or m.get("osv_modified") != osv.get("modified"):
        return True, False
    st = m.get("status")
    if args.rejudge_older_than and m.get("judge") and st not in ("skipped_withdrawn", "skipped_malicious"):
        v = args.rejudge_older_than
        if m.get("prompt_hash") != v and m.get("pipeline_version") != v:
            return True, True
    if st in FINAL:
        return False, False
    if st in RETRY_FLAG:
        return bool(args.retry_failed), True
    return True, False  # resolve_error and anything unknown


MAX_NEEDS = 10


def hydrate_requests(needs: list[dict], cands: dict, cache: RepoCache) -> list[str]:
    """Download the blobs of commits a judge asked for (each inside a range candidate too big to
    download whole). Network git runs in the sandbox, as in resolve. One line per request."""
    known, out = by_id(cands), []
    for need in needs[:MAX_NEEDS]:
        cid, sha = need.get("candidate_id"), need.get("commit")
        try:
            c = known.get(cid)
            if c is None:
                raise BadArgs(f"unknown candidate {cid}")
            repo = cache.ensure(c["repo"])
            if not usable(c):
                raise BadArgs(f"candidate {cid} is not usable")
            full = range_commit(repo, c, sha)
            parent = repo.parent(full) or EMPTY_TREE
            changed = len(repo.changed_paths(parent, full))  # trees only: no download yet
            if changed > MAX_FILES:
                raise BadArgs(f"commit changes {changed} files (limit {MAX_FILES})")
            n = repo.hydrate(parent, full)
            out.append(f"{cid} {full}: downloaded ({n} new objects)")
        except (BadArgs, GitError) as e:
            out.append(f"{cid} {sha}: not downloaded: {str(e)[:300]}")
    out += [f"{n.get('candidate_id')} {n.get('commit')}: skipped (at most {MAX_NEEDS} per advisory)"
            for n in needs[MAX_NEEDS:]]
    return out


def _run_info(attempts, acc, ctx: Ctx) -> dict:
    costs = [a.cost_usd for a in attempts if a.cost_usd is not None]
    return {"judge": acc.judge if acc else None, "judge_model": acc.model if acc else None,
            "judge_attempts": [{"judge": a.judge, "outcome": a.outcome, "error": (a.error or "")[:500] or None,
                                "log": str(a.log_path)} for a in attempts],
            "judge_cost_usd": round(sum(costs), 6) if costs else None,
            "prompt_hash": ctx.prompt_hash}


def process(d: Path, ctx: Ctx) -> dict:
    args = ctx.args
    t0 = time.monotonic()
    rec = {"type": "final", "id": d.name, "status": None, "fix_sources": [], "cost_usd": None,
           "duration_s": None, "error": None}
    stage = "resolve"
    try:
        if ctx.halted.is_set():
            rec["status"] = "not_started"  # a judge hit its rate/usage limit; nothing written
            return rec
        osv = json.loads((d / "osv.json").read_bytes())
        run, reuse = _needs_work(d, osv, args)
        if not run:
            rec["status"] = "skipped_done"
            return rec
        skip = _skip(osv, d.name)
        if skip:
            rec["status"] = write_status_manifest(d, skip[0], {}, skip[1])["status"]
            return rec
        cands = read_json(d / "candidates.json") if reuse else None
        if not (isinstance(cands, dict) and cands.get("osv_modified") == osv.get("modified")
                and cands.get("status_hint") != "resolve_error"):
            cands = resolve(d, ctx.cache, ctx.repo_map, ctx.canon)
        if cands["status_hint"] == "resolve_error":
            rec["status"] = write_status_manifest(d, "resolve_error", {}, cands.get("reason") or "")["status"]
            return rec
        if args.only_resolve:
            rec["status"] = f"resolved:{cands['status_hint']}"
            return rec

        stage = "judge"
        if ctx.halted.is_set():  # another worker hit a limit while this one was resolving
            rec["status"] = "not_started"
            return rec
        prompt = ctx.prompt_bytes.decode("utf-8") + f"\n\nAdvisory directory: {d.resolve()}\n"
        check = lambda dec: validate(dec, cands, ctx.cache.ensure)  # noqa: E731
        attempts = run_judges(d.resolve(), ctx.order, ctx.models, prompt, args.timeout, args.max_budget_usd,
                              ctx.rotate_on, ctx.runs, check)
        acc = next((a for a in attempts if a.outcome == "accepted"), None)
        provisional = acc is not None and bool(acc.decision.get("needs_commits")) and not ctx.halted.is_set()
        if provisional:
            # second round: download the commits inside big ranges the judge asked for, then ask again
            note = hydrate_requests(acc.decision["needs_commits"], cands, ctx.cache)
            rec["hydrated"] = note
            again = prompt + ("\n\nYour previous answer asked for commits inside a range. Download result:\n"
                              + "\n".join(f"- {n}" for n in note)
                              + "\nRead their diffs now with `--commit SHA` and give your final answer, "
                              "with needs_commits empty.\n")
            first = len(attempts)
            attempts += run_judges(d.resolve(), [acc.judge], ctx.models, again, args.timeout,
                                   args.max_budget_usd, ctx.rotate_on, ctx.runs, check)
        for i, a in enumerate(attempts, start=1):
            ctx.log({"type": "attempt", "id": d.name, "attempt": i, "judge": a.judge, "model": a.model,
                     "outcome": a.outcome, "cost_usd": a.cost_usd, "duration_s": a.duration_s,
                     "error": (a.error or "")[:500] or None})
        # after a commit request only the follow-up answer counts: the first one was provisional
        final = attempts[first:] if provisional else attempts
        acc = next((a for a in final if a.outcome == "accepted"), None)
        if acc is not None and provisional and acc.decision.get("needs_commits"):
            acc.decision["needs_commits"] = []  # one download round per advisory; record it in notes
            acc.decision["notes"] = (acc.decision.get("notes") or "") + " [asked for more commits again; ignored]"
        info = _run_info(attempts, acc, ctx)
        rec["cost_usd"] = info["judge_cost_usd"]
        if any(a.outcome == "rate_limited" for a in attempts) or ctx.halted.is_set() and acc is None:
            ctx.halted.set()
            rec["status"] = "rate_limited"  # no manifest: the next run judges it again
            return rec
        if acc is None:
            last = attempts[-1].outcome if attempts else "error"
            # time and money caps are resource limits, not judge failures (spec, Step 2 "Model")
            status = "agent_budget_exceeded" if last in ("budget_exceeded", "timeout") else "judge_failed"
            rec["status"] = write_status_manifest(d, status, info, f"no accepted judge answer (last: {last})")["status"]
            return rec
        write_json_atomic(d / "decision.json", acc.decision)
        stage = "materialize"
        m = materialize(d, ctx.cache, info)
        rec["status"] = m["status"]
        rec["fix_sources"] = [f["fix_source"] for f in m["fixes"]]
        return rec
    except WorkspaceTamperedError as e:  # adv_dir root was replaced: do not read/write through it
        rec["error"] = f"{stage}: {e}"
        rec["status"] = "judge_failed"
        return rec
    except Exception as e:  # one advisory never stops the run
        rec["error"] = f"{stage}: {type(e).__name__}: {e}"
        rec["traceback"] = traceback.format_exc()[-4000:]
        status = "resolve_error" if stage == "resolve" else "judge_failed"
        try:
            write_status_manifest(d, status, {}, rec["error"][:1000])
        except Exception as e2:  # noqa: BLE001
            rec["error"] += f"; status manifest failed: {e2}"
        rec["status"] = status
        return rec
    finally:
        rec["duration_s"] = round(time.monotonic() - t0, 3)
        ctx.log(rec)


# ---------------------------------------------------------------- main

def build_parser(p: argparse.ArgumentParser | None = None) -> argparse.ArgumentParser:
    p = p or argparse.ArgumentParser(prog="osvtool run", description="Stage 2: extract fixes for advisories")
    p.add_argument("--dataset", default=paths.MAVEN)
    p.add_argument("--repos-dir", default=paths.REPOS)
    p.add_argument("--runs-dir", default=paths.RUNS)
    p.add_argument("--repo-map", default=None)
    p.add_argument("--git-sandbox", choices=("docker", "host"), default=None,
                   help="where network git runs: docker (default, $OSVTOOL_GIT_SANDBOX) or host")
    p.add_argument("--prompt", default=str(DEFAULT_PROMPT))
    p.add_argument("--workers", type=int, default=4)
    # claude first; agy and codex are refusal fallbacks (user decision 2026-12-13) although they
    # are not fully read-only: agy can write in the advisory dir (reverted after each attempt),
    # codex has network access in its read-only sandbox. See spec "Left to the builder".
    p.add_argument("--judges", default=DEFAULT_JUDGES)
    for name in BACKENDS:
        p.add_argument(f"--model-{name}", dest=f"model_{name}", default=None)
    p.add_argument("--rotate-on", default="", help="comma list: timeout,budget")
    p.add_argument("--max-budget-usd", type=float, default=1.0)
    p.add_argument("--timeout", type=int, default=900)
    p.add_argument("--ids", nargs="+", default=None, help="advisory ids, or one file with ids")
    p.add_argument("--limit", type=int, default=None)
    p.add_argument("--pilot", type=int, default=None)
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--only-resolve", action="store_true")
    p.add_argument("--only-clone", action="store_true",
                   help="only clone the repos the selected advisories need (no resolve, no judges)")
    p.add_argument("--no-canon", action="store_true",
                   help="with --only-clone: do not look up renames/forks with the GitHub API (gh)")
    p.add_argument("--no-fetch", action="store_true",
                   help="use existing clones as they are (e.g. right after --only-clone)")
    p.add_argument("--fetch", action="store_true",
                   help="with --only-clone: also fetch repos that are already cloned")
    p.add_argument("--force", action="store_true")
    p.add_argument("--retry-failed", action="store_true")
    p.add_argument("--rejudge-older-than", default=None)
    p.add_argument("--dry-run", action="store_true")
    return p


def _summary(results: list[dict], ctx: Ctx) -> None:
    by_status = Counter(r["status"] for r in results)
    by_source = Counter(s for r in results for s in r.get("fix_sources") or [])
    outcomes: Counter = Counter()
    for line in ctx.log_path.read_text().splitlines() if ctx.log_path.exists() else []:
        rec = json.loads(line)
        if rec.get("type") == "attempt":
            outcomes[f"{rec['judge']}:{rec['outcome']}"] += 1
    cost = sum(r["cost_usd"] or 0 for r in results)
    print(f"advisories: {len(results)}   run log: {ctx.log_path}")
    print("status:      " + ", ".join(f"{k}={v}" for k, v in sorted(by_status.items())))
    print("fix_source:  " + (", ".join(f"{k}={v}" for k, v in sorted(by_source.items())) or "-"))
    print("judges:      " + (", ".join(f"{k}={v}" for k, v in sorted(outcomes.items())) or "-"))
    print(f"cost_usd:    {cost:.4f}")
    errs = [r for r in results if r.get("error")]
    for r in errs[:10]:
        print(f"error {r['id']}: {r['error'][:200]}")


def run(args) -> int:
    dirs = _select(args)
    if args.dry_run:
        for d in dirs:
            print(d.name)
        print(f"{len(dirs)} advisories selected")
        return 0
    venv_bin = str(Path(sys.executable).parent)
    os.environ["PATH"] = venv_bin + os.pathsep + os.environ.get("PATH", "")
    os.environ["OSVTOOL_REPOS_DIR"] = str(Path(args.repos_dir).resolve())
    if args.git_sandbox:
        os.environ["OSVTOOL_GIT_SANDBOX"] = args.git_sandbox
    check_sandbox()  # fail once here, not as a resolve_error on every advisory
    if args.only_clone:
        repo_map = load_repo_map(Path(args.repo_map) if args.repo_map else Path(args.dataset) / "_repo_map.json")
        dirs = [d for d in dirs if not _skip(o if isinstance(o := read_json(d / "osv.json"), dict) else {}, d.name)]
        canon_path = Path(args.dataset) / "_repo_canon.json"
        if not args.no_canon:  # renames + fork roots via the GitHub API (gh), cached and resumable
            try:
                c = canon_build(all_urls(dirs, repo_map), canon_path)
                print(f"canon: {c}", file=sys.stderr)
            except RuntimeError as e:  # no gh: clone without rename/fork mapping
                print(f"canon skipped: {e}", file=sys.stderr)
        s = clone_all(dirs, repo_map, RepoCache(Path(args.repos_dir)), Path(args.runs_dir), args.workers,
                      fetch=args.fetch, canon=Canon.load(canon_path))
        print(f"advisories: {s['advisories']}  repos: {s['repos']}  ok: {s['ok']}  failed: {s['failed']}  "
              f"advisories without any repo: {s['advisories_without_repo']}\n"
              f"failures: {s['failures'] or '-'}  fork fetches: {s['fork_fetches']} "
              f"(failed: {s['fork_fetch_failed']})\nlog: {s['log']}")
        return 0 if s["failed"] == 0 else 1
    ctx = Ctx(args)
    ctx.log({"type": "run", "pipeline_version": PIPELINE_VERSION, "prompt_hash": ctx.prompt_hash,
             "argv": sys.argv[1:], "selected": len(dirs)})
    if args.workers <= 1:
        results = [process(d, ctx) for d in dirs]
    else:
        with ThreadPoolExecutor(max_workers=args.workers) as ex:
            results = list(ex.map(lambda d: process(d, ctx), dirs))
    _summary(results, ctx)
    if ctx.halted.is_set():
        left = sum(r["status"] in ("rate_limited", "not_started") for r in results)
        print(f"halted: a judge hit its rate/usage limit; {left} advisories left undecided (run again later)")
        return 3
    return 0


def main(argv=None) -> int:
    return run(build_parser().parse_args(argv))


def add_cli(sub) -> None:
    p = sub.add_parser("run", help="stage 2 runner")
    build_parser(p)
    p.set_defaults(func=run)
