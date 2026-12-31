"""Clone-only mode: download every repository stage 2 would need, and nothing else.

Lets the repo cache be built (and clone problems found) before any resolve or judge work. Works per
unique repo, in parallel, and is resumable: existing clones are skipped unless fetch=True.

Which repos, mirroring resolve: every repo of a commit, pull or compare link; every selected
apache/* repo when the advisory has svn links (svn revisions are looked up in all of them); and
the first selected repo that clones (resolve's "primary", used for vhash, log grep and tag diffs),
falling back to the next selected repo if one fails. With a Canon (see osvtool.repositories.canon), renamed repos
are cloned once at their current URL, and a commit or PR link into a fork needs only the fork
network's root: just that commit / PR head is fetched from the fork into the root's clone (the fork
itself is cloned only if that fails).
"""
from __future__ import annotations

import json
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from osvtool.repositories.canon import Canon
from osvtool.repositories.gitrepo import GitError, RepoCache
from osvtool.jsonio import read_json
from osvtool.repositories.canon import key as canon_key
from osvtool.resolution.resolve import _links, _pr_ref, prune_extra_refs, selected_repos, use_root, with_extra_refs


def needed(osv: dict, repo_map: dict, canon: Canon | None = None,
           have=lambda u: False) -> tuple[list[str], list[str], list]:
    """(repos the advisory needs for sure, ordered fallback chain for its primary repo,
    links into forks to fetch into their root's clone). A fork is served by its root only if
    `have(root)` (see resolve.use_root)."""
    canon = canon or Canon()
    sel = selected_repos(osv, repo_map, canon, have)
    all_links = _links(prune_extra_refs(osv, sel, canon), canon)
    links = [lk for lk in all_links if lk.repo]
    selected = [u for u, _ in sel]
    in_adv = {u.lower().rstrip("/") for u in selected}
    have_here = lambda u: u.lower().rstrip("/") in in_adv or have(u)  # noqa: E731
    must, forks = [], []
    for lk in links:
        root = use_root(canon, lk.repo, have_here) if lk.kind in ("commit", "pull") else None
        if root:
            must.append(root)
            forks.append(lk)
        elif lk.kind in ("commit", "pull", "compare") and not canon.unavailable(lk.repo):
            must.append(lk.repo)
    if any(lk.kind == "svn_rev" for lk in all_links):  # svn links carry no repo: use the mirrors
        must += [u for u in selected if u.lower().startswith("https://github.com/apache/")]
    return must, selected, forks


def _key(url: str) -> str:
    return url.lower().rstrip("/")


def failure_kind(err: str) -> str:
    """Coarse reason of a clone failure, for the log and summary."""
    e = err.lower()
    if "could not read username" in e or "repository not found" in e or ("not found" in e and "404" in e):
        return "gone_or_private"  # GitHub asks for credentials when a repo does not exist
    if "timed out" in e:
        return "timeout"
    if "could not resolve host" in e or "unable to access" in e or "connection" in e:
        return "network"
    if "not allowed" in e:
        return "blocked_protocol"
    return "other"


def _size_mb(path: Path) -> float:
    return round(sum(f.stat().st_size for f in path.rglob("*") if f.is_file()) / 2**20, 1)


class _Cloner:
    def __init__(self, cache: RepoCache, fetch: bool, log_path: Path):
        self.cache, self.fetch, self.log_path = cache, fetch, log_path
        self.status: dict[str, str | None] = {}  # key -> None ok / error text
        self.lock = threading.Lock()
        self.failures: dict[str | None, int] = {}
        self.done = 0
        self.total = 0

    def one(self, url: str) -> None:
        t0 = time.monotonic()
        existed = False
        try:
            existed = self.cache.path_for(url).exists()
            repo = self.cache.ensure(url, fetch=self.fetch)
            err, size = None, _size_mb(repo.path)
        except GitError as e:
            err, size = str(e)[-1000:], None
        except Exception as e:  # noqa: BLE001  one repo never stops the whole run
            err, size = f"{type(e).__name__}: {e}"[-1000:], None
        rec = {"url": url, "ok": err is None, "existed": existed, "size_mb": size,
               "seconds": round(time.monotonic() - t0, 1),
               "failure": failure_kind(err) if err else None, "error": err}
        with self.lock:
            self.status[_key(url)] = err
            self.done += 1
            with self.log_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            self.failures[rec["failure"]] = self.failures.get(rec["failure"], 0) + (err is not None)
            mark = "ok  " if err is None else "FAIL"
            tail = f"{size} MB" if err is None else f"{rec['failure']}: {err.strip().splitlines()[-1][:150]}"
            print(f"[{self.done}/{self.total}] {mark} {url} {rec['seconds']}s {tail}", file=sys.stderr, flush=True)

    def fork_fetch(self, root: str, lk) -> bool:
        """Fetch a fork's commit / PR head into the root's clone. Logged; False on failure."""
        t0 = time.monotonic()
        repo = self.cache.existing(root)
        err = None
        try:
            if repo is None:
                err = "root repo not cloned"
            elif lk.kind == "commit":
                if repo.expand_sha(lk.sha) is None and not repo.fetch_commit((lk.sha or "").lower(), remote=lk.repo):
                    err = "commit not found in fork (or not a full SHA)"
            else:
                ref = _pr_ref(lk)
                if ref is None or repo.fetch_ref(ref, remote=lk.repo) is None:
                    err = "PR ref not found in fork"
        except Exception as e:  # noqa: BLE001  GitError or unexpected: logged, run continues
            err = f"{type(e).__name__}: {e}"[-1000:]
        rec = {"url": lk.url, "fork_fetch_into": root, "ok": err is None,
               "seconds": round(time.monotonic() - t0, 1), "error": err}
        with self.lock:
            with self.log_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            print(f"fork {'ok  ' if err is None else 'FAIL'} {lk.url} -> {root} {rec['seconds']}s"
                  + (f" {err.strip().splitlines()[-1][:150]}" if err else ""), file=sys.stderr, flush=True)
        return err is None

    def batch(self, urls: list[str], workers: int) -> None:
        self.total += len(urls)
        with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
            list(ex.map(self.one, urls))


def all_urls(dirs: list[Path], repo_map: dict) -> list[str]:
    """Every repo URL the advisories mention, as written (input for canon.build)."""
    out = set()
    for d in dirs:
        osv = read_json(d / "osv.json")
        if isinstance(osv, dict):
            must, chain, _ = needed(with_extra_refs(osv, d), repo_map)
            out.update(must + chain)
    return sorted(out)


def clone_all(dirs: list[Path], repo_map: dict, cache: RepoCache, runs_dir: Path, workers: int,
              fetch: bool = False, canon: Canon | None = None) -> dict:
    canon = canon or Canon()
    osvs = [(d.name, with_extra_refs(osv, d)) for d in dirs if isinstance(osv := read_json(d / "osv.json"), dict)]
    # repos needed anyway (no fork redirection), not counting forks: fork roots among them, or
    # already cloned, serve their forks' commits
    base = {canon_key(u) for _, osv in osvs for must, chain, _ in [needed(osv, repo_map, canon)]
            for u in must + chain[:1] if not canon.fork_of(u)}
    have = lambda u: canon_key(u) in base or cache.existing(u) is not None  # noqa: E731
    plans = [(name, *needed(osv, repo_map, canon, have)) for name, osv in osvs]
    runs_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    cl = _Cloner(cache, fetch, runs_dir / f"clone-{stamp}.jsonl")
    first: dict[str, str] = {}
    for _, must, chain, _f in plans:
        for u in must + chain[:1]:
            first.setdefault(_key(u), u)
    cl.batch(list(first.values()), workers)
    # primary fallback: advisories whose selected repos all failed so far try the next one
    while True:
        nxt: dict[str, str] = {}
        for _, _, chain, _f in plans:
            tried = [u for u in chain if _key(u) in cl.status]
            if any(cl.status[_key(u)] is None for u in tried):
                continue
            rest = [u for u in chain if _key(u) not in cl.status]
            if rest:
                nxt.setdefault(_key(rest[0]), rest[0])
        if not nxt:
            break
        cl.batch(list(nxt.values()), workers)
    # fork links: fetch just the commit / PR head into the root's clone; clone the fork if that fails
    fork_links = {lk.url: (use_root(canon, lk.repo, lambda u: True), lk) for *_, forks in plans for lk in forks}
    by_root: dict[str, list] = {}  # fetches into one repo run one after another (ref/pack locks)
    for root, lk in fork_links.values():
        by_root.setdefault(_key(root or ""), []).append((root, lk))
    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        results = [r for rs in ex.map(lambda ts: [(lk, cl.fork_fetch(root, lk)) for root, lk in ts],
                                      by_root.values()) for r in rs]
    fallback = {_key(lk.repo): lk.repo for lk, ok_ in results if not ok_ and _key(lk.repo) not in cl.status}
    if fallback:
        cl.batch(list(fallback.values()), workers)
    ok = sum(1 for e in cl.status.values() if e is None)
    no_repo = [n for n, must, chain, _f in plans
               if not any(_key(u) in cl.status and cl.status[_key(u)] is None for u in must + chain)]
    return {"advisories": len(plans), "repos": len(cl.status), "ok": ok, "failed": len(cl.status) - ok,
            "advisories_without_repo": len(no_repo),
            "failures": {k: v for k, v in cl.failures.items() if k and v},
            "fork_fetches": len(results), "fork_fetch_failed": sum(1 for _, ok_ in results if not ok_),
            "log": str(cl.log_path)}
