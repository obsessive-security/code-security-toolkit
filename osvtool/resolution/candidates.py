"""Shared rules for candidates.json entries and judge groups of candidates.

A group is one or more candidates that together form one fix on one branch. Its diff runs from
the first member's `from` (the parent of a commit, or a range's `from`) to the last member's `to`.
resolve (hydration), inspect (judge views), decision (validation) and materialize (output) all use
these functions, so they agree on what a group is and on its endpoints.
"""
from __future__ import annotations

from osvtool.repositories.gitrepo import EMPTY_TREE, GitError, Repo


class BadArgs(Exception):
    """A group that cannot be used: unknown ids, mixed repos or an unusable candidate."""


def by_id(cands: dict) -> dict[str, dict]:
    return {c["id"]: c for c in cands.get("candidates", [])}


def fix_repo_url(fix: dict, cands: dict) -> str | None:
    """Repo URL of a decision fix (all members share it; see `members`)."""
    ids = fix.get("candidate_ids") or []
    return (by_id(cands).get(ids[0]) or {}).get("repo") if ids else None


def usable(c: dict) -> bool:
    return not c.get("error") and bool(c.get("commit") or c.get("range"))


def members(cands: dict, ids: list[str]) -> list[dict]:
    """The candidates of a group, checked: all exist, share one repo and are usable."""
    known = by_id(cands)
    if not ids or any(i not in known for i in ids):
        raise BadArgs(f"unknown candidate id in {ids}; known: {sorted(known)}")
    group = [known[i] for i in ids]
    if len({(c.get("repo") or "").lower() for c in group}) != 1:
        raise BadArgs(f"candidates {ids} come from different repos")
    for c in group:
        if not usable(c):
            raise BadArgs(f"candidate {c['id']} is not usable: {c.get('error')}")
    return group


def own_ends(c: dict) -> tuple[str, str]:
    """(from, to) of one candidate's own diff."""
    if c.get("commit"):
        return c.get("parent") or EMPTY_TREE, c["commit"]
    return c["range"]["from"], c["range"]["to"]


def can_follow(repo: Repo, a: dict, b: dict) -> bool:
    """True if b may come right after a in one group: a's end is a strict ancestor of b's start
    (a range may also end exactly where the next member starts)."""
    a_end = a.get("commit") or a["range"]["to"]
    b_start = b.get("commit") or b["range"]["from"]
    if a_end == b_start:
        return a.get("commit") is None
    try:
        return repo.is_ancestor(a_end, b_start)
    except GitError:
        return False


def group_endpoints(cands: dict, ids: list[str], repo: Repo) -> tuple[str, str]:
    """(from, to) of a group: from(first member) .. to(last member)."""
    group = members(cands, ids)
    first, last = group[0], group[-1]
    if first.get("commit"):
        frm = first.get("parent") or repo.parent(first["commit"]) or EMPTY_TREE
    else:
        frm = first["range"]["from"]
    return frm, own_ends(last)[1]


def range_commit(repo: Repo, c: dict, sha: str) -> str:
    """Full SHA of `sha`, a commit inside range candidate c: reachable from the range's `to` and
    not from its `from`. BadArgs otherwise."""
    if not c.get("range"):
        raise BadArgs(f"candidate {c['id']} is a single commit; --commit needs a range candidate")
    full = repo.expand_sha(sha or "")
    if not full:
        raise BadArgs(f"commit {sha!r} not found (give a hex SHA from `osvtool inspect log`)")
    frm, to = c["range"]["from"], c["range"]["to"]
    if not repo.is_ancestor(full, to) or (frm != EMPTY_TREE and repo.is_ancestor(full, frm)):
        raise BadArgs(f"commit {full[:12]} is not inside the range of {c['id']}")
    return full


def fix_endpoints(cands: dict, ids: list[str], repo: Repo, commit: str | None = None) -> tuple[str, str]:
    """(from, to) of a judge fix: the group's endpoints, or, with `commit`, that one commit inside
    the group's single range candidate (its first-parent diff)."""
    if not commit:
        return group_endpoints(cands, ids, repo)
    group = members(cands, ids)
    if len(group) != 1:
        raise BadArgs("a fix with a commit names exactly one (range) candidate")
    full = range_commit(repo, group[0], commit)
    return repo.parent(full) or EMPTY_TREE, full
