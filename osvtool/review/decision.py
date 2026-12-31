"""Judge decision schema and validation against candidates.json and the repo.

The JSON schema is written so that it also works as an OpenAI strict structured-output schema
(`codex exec --output-schema`): every property is required, optional values are nullable, and there
are no conditionals. Rules a strict schema cannot express (`fixed` needs fixes) are checked here.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Callable, Union

import jsonschema

from osvtool.resolution.candidates import BadArgs, by_id, can_follow, fix_endpoints, fix_repo_url, members, range_commit, usable
from osvtool.extraction.diffs import parse as parse_diff
from osvtool.repositories.gitrepo import GitError, Repo, RepoCache, repos_root
from osvtool.jsonio import read_json

DECISION_SCHEMA_PATH = Path(__file__).parents[1] / "schemas" / "decision.schema.json"


@lru_cache(maxsize=1)
def _validator() -> jsonschema.protocols.Validator:
    schema = json.loads(DECISION_SCHEMA_PATH.read_text())
    cls = jsonschema.validators.validator_for(schema)
    cls.check_schema(schema)
    return cls(schema)


def _schema_errors(decision) -> list[str]:
    out = []
    for e in sorted(_validator().iter_errors(decision), key=lambda e: list(e.absolute_path)):
        where = "/".join(str(p) for p in e.absolute_path) or "<root>"
        out.append(f"schema: {where}: {e.message}")
    return out


def group_files(cands: dict, ids: list[str], repo: Repo, commit: str | None = None) -> dict[str, int]:
    """{path: hunk count} of the group diff (or of one commit inside it), as numbered by
    `osvtool inspect diff`."""
    frm, to = fix_endpoints(cands, ids, repo, commit)
    out: dict[str, int] = {}
    for f in parse_diff(repo.diff(frm, to, lazy_fetch=False)):
        for p in {f.new_path, f.old_path} - {None}:
            out[p] = len(f.hunks)
    return out


def _group_errors(n: int, fix: dict, cands: dict, repo: Repo) -> list[str]:
    ids = fix["candidate_ids"]
    try:
        group = members(cands, ids)
    except BadArgs as e:
        return [f"fix {n}: {e}"]
    errs = [f"fix {n}: {ids[i]} -> {ids[i + 1]} is not one ancestry line in this order"
            for i in range(len(group) - 1) if not can_follow(repo, group[i], group[i + 1])]
    if errs:
        return errs
    commit = fix.get("commit")
    try:
        files = group_files(cands, ids, repo, commit)
    except BadArgs as e:
        return [f"fix {n}: {e}"]
    except GitError as e:
        hint = (f" (commit {commit} is not hydrated: list it in needs_commits instead and decide after "
                "it is downloaded)" if commit else "")
        return [f"fix {n}: cannot compute group diff: {e}{hint}"]
    for sel in fix["selected"]:
        path = sel["path"]
        if path not in files:
            errs.append(f"fix {n}: {path} is not in the diff of group {','.join(ids)}")
        elif sel["hunks"] != "all":
            errs += [f"fix {n}: {path} hunk {h} of {files[path]} does not exist"
                     for h in sel["hunks"] if h > files[path]]
    return errs


RepoSource = Union[Repo, Callable[[str], "Repo | None"], None]


def _repo_of(fix: dict, candidates: dict, repo: RepoSource) -> Repo | None:
    """The local repo for a fix: `repo` itself, or `repo(url)` of the fix's repo."""
    if repo is None or isinstance(repo, Repo):
        return repo
    url = fix_repo_url(fix, candidates)
    if not url:
        return None
    try:
        return repo(url)
    except GitError:
        return None


def normalize(decision):
    """Fill fields added after a decision was saved (pipeline 2026-12: fix `commit`,
    `needs_commits`) so older decision.json files still validate and materialize. In place."""
    if isinstance(decision, dict):
        decision.setdefault("needs_commits", [])
        for fix in decision.get("fixes") or []:
            if isinstance(fix, dict):
                fix.setdefault("commit", None)
    return decision


def validate(decision: dict, candidates: dict, repo: RepoSource) -> list[str]:
    """Schema + candidate checks; with a repo (or a url -> Repo resolver, needed when fixes live in
    different repositories) also ancestry, paths and hunk numbers per fix."""
    errs = _schema_errors(normalize(decision))
    if errs:
        return errs
    if decision["status"] == "fixed" and not decision["fixes"]:
        return ["status fixed needs at least one entry in fixes"]
    if decision["status"] != "fixed" and decision["fixes"]:
        return [f"status {decision['status']} must have empty fixes"]
    known = by_id(candidates)
    for n, fix in enumerate(decision["fixes"], start=1):
        unknown = [i for i in fix["candidate_ids"] if i not in known]
        if unknown:
            errs.append(f"fix {n}: unknown candidate id(s) {unknown}")
        if len(set(fix["candidate_ids"])) != len(fix["candidate_ids"]):
            errs.append(f"fix {n}: duplicate candidate ids")
    if errs or repo is None:
        return errs
    for n, fix in enumerate(decision["fixes"], start=1):
        frepo = _repo_of(fix, candidates, repo)
        if frepo is None:
            errs.append(f"fix {n}: repository of {fix['candidate_ids'][0]} is not available")
            continue
        errs += _group_errors(n, fix, candidates, frepo)
    if not errs:  # two entries for the same diff would share one output directory
        seen: dict[tuple, int] = {}
        for n, fix in enumerate(decision["fixes"], start=1):
            frepo = _repo_of(fix, candidates, repo)
            try:
                ends = (fix_repo_url(fix, candidates), *fix_endpoints(candidates, fix["candidate_ids"], frepo,
                                                                     fix.get("commit")))
            except (BadArgs, GitError):
                continue
            if ends in seen:
                errs.append(f"fix {n}: same diff as fix {seen[ends]}: merge them into one entry")
            seen.setdefault(ends, n)
    for n, need in enumerate(decision.get("needs_commits") or [], start=1):
        c = known.get(need["candidate_id"])
        if c is None or not usable(c):
            errs.append(f"needs_commits {n}: unknown or unusable candidate {need['candidate_id']}")
            continue
        frepo = _repo_of({"candidate_ids": [c["id"]]}, candidates, repo)
        if frepo is None:
            errs.append(f"needs_commits {n}: repository of {c['id']} is not available")
            continue
        try:
            range_commit(frepo, c, need["commit"])
        except BadArgs as e:
            errs.append(f"needs_commits {n}: {e}")
    return errs


def _cmd(args) -> int:
    adv = Path(args.adv_dir)
    decision = read_json(Path(args.file) if args.file else adv / "decision.json")
    candidates = read_json(adv / "candidates.json")
    if not isinstance(decision, dict) or not isinstance(candidates, dict):
        print("error: decision or candidates.json is missing or not a JSON object")
        return 1
    # each fix is checked in its own repo; existing clones only, never clones
    errs = validate(decision, candidates, RepoCache(repos_root(args.repos_dir)).existing)
    for e in errs:
        print(e)
    if not errs:
        print("ok")
    return 1 if errs else 0


def add_cli(sub) -> None:
    p = sub.add_parser("validate-decision", help="check a judge decision against the schema and repo")
    p.add_argument("adv_dir")
    p.add_argument("--file", default=None)
    p.add_argument("--repos-dir", default=None)
    p.set_defaults(func=_cmd)
