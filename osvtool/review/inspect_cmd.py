"""Read-only views of fix candidates for judge agents (`osvtool inspect ...`).

Never writes files and never fetches: every git call runs with GIT_NO_LAZY_FETCH=1, so content
that `resolve` did not hydrate is reported as "not available locally". The repo cache location
comes from --repos-dir, else $OSVTOOL_REPOS_DIR, else ./workspace/repos.
Exit codes: 0 ok, 1 content unavailable / git error, 2 bad arguments or candidate ids.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from osvtool.resolution.candidates import BadArgs, fix_endpoints, members
from osvtool.extraction.diffs import parse as parse_diff, split_lines
from osvtool.extraction.filekind import file_kind
from osvtool.repositories.gitrepo import EMPTY_TREE, GitError, Repo, RepoCache, repos_root
from osvtool.jsonio import read_json

PAGE_LINES = 400
FILE_LINES = 400
GREP_LINES = 200
GREP_MAX_FILES = 2000  # resolve's MAX_FILES: bigger ranges are not downloaded


def _read_adv_json(adv_dir, name: str):
    """Read `adv_dir/name`. When OSVTOOL_INSPECT_ADV_DIR is set, open `locked` directly with
    O_NOFOLLOW (without resolving symlinks) and open `name` via dir_fd with O_NOFOLLOW."""
    locked = os.environ.get("OSVTOOL_INSPECT_ADV_DIR")
    if not locked:
        return read_json(Path(adv_dir) / name)
    try:
        dir_fd = os.open(locked, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as e:
        raise BadArgs(f"locked advisory directory unreadable: {e}") from e
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
    except OSError as e:
        raise BadArgs(f"{name} cannot be opened safely in locked advisory directory: {e}") from e
    finally:
        os.close(dir_fd)
    with os.fdopen(fd, "rb") as f:
        try:
            return json.loads(f.read())
        except ValueError:
            return None


def _open(adv_dir, group: str, repos_dir: str | None, commit: str | None = None) -> tuple[Repo, str, str]:
    """(repo, from, to) of `--group` in adv_dir's candidates.json, or of one `--commit` inside its
    range; existing clones only."""
    path = Path(adv_dir) / "candidates.json"
    cands = _read_adv_json(adv_dir, "candidates.json")
    if not isinstance(cands, dict):
        raise BadArgs(f"{path} not found or unreadable (run osvtool resolve first)")
    ids = [i.strip() for i in (group or "").split(",") if i.strip()]
    if not ids:
        raise BadArgs("--group needs candidate ids, e.g. c1 or c1,c2")
    url = members(cands, ids)[0]["repo"]  # BadArgs on unknown ids or a bad group
    repo = RepoCache(repos_root(repos_dir)).existing(url)
    if repo is None:
        raise GitError(f"repository {url} not available locally")
    frm, to = fix_endpoints(cands, ids, repo, commit)
    return repo, frm, to


def _git(repo: Repo, *args: str) -> bytes:
    try:
        return repo.run(*args, lazy_fetch=False)
    except GitError as e:
        raise GitError(f"content not available locally (not hydrated) or git failed: {e}") from e


def _paginate(lines: list[str], page: int, size: int) -> str:
    pages = max(1, -(-len(lines) // size))
    if page < 1 or page > pages:
        raise BadArgs(f"page {page} out of range 1..{pages}")
    chunk = lines[(page - 1) * size: page * size]
    return "\n".join(chunk) + f"\n[page {page}/{pages}]\n"


def _not_hydrated(repo: Repo, frm: str, to: str, group: str, commit: str) -> str:
    """For a commit whose content was never downloaded: its file list (trees are local) and how
    to ask for it."""
    names = _git(repo, "diff", "--name-status", "--no-renames", frm, to).decode("utf-8", "replace")
    rows = names.splitlines()
    shown = rows[:100] + ([f"... {len(rows) - 100} more files"] if len(rows) > 100 else [])
    return (f"(content of commit {to[:12]} is not downloaded yet. Files it changes:)\n" + "\n".join(shown)
            + f"\n(to read its diff, add {{\"candidate_id\": \"{group}\", \"commit\": \"{to}\"}} to "
            "needs_commits in your answer; it is downloaded and you are asked again)\n")


def cmd_diff(adv_dir, group, file=None, page=1, repos_dir=None, commit=None, stat=False) -> str:
    repo, frm, to = _open(adv_dir, group, repos_dir, commit)
    if stat:
        # Trees-only file list: instant even on large commits with generated/test noise.
        raw = _git(repo, "diff", "--name-status", "--no-renames", frm, to).decode("utf-8", "surrogateescape")
        rows = []
        for ln in raw.splitlines():
            code, _, p = ln.partition("\t")
            if not p or (file and file != p):
                continue
            ch = {"A": "added", "D": "deleted", "M": "modified"}.get(code[:1], code)
            rows.append(f"{p} ({file_kind(p)}, {ch})")
        lines = [f"{len(rows)} files"] + rows if rows else ["(empty diff)"]
        return _paginate(lines, page, PAGE_LINES)
    # Whole group diff, filtered afterwards (Repo.diff explains why there is no pathspec).
    try:
        files = parse_diff(repo.diff(frm, to, lazy_fetch=False))
    except GitError as e:
        if commit:
            return _not_hydrated(repo, frm, to, group, commit)
        raise GitError(f"content not available locally (not hydrated) or git failed: {e}") from e
    if file:
        files = [f for f in files if file in (f.new_path, f.old_path)]
    lines: list[str] = []
    for f in files:
        lines.append(f"=== FILE {f.path} ({file_kind(f.path)}, {f.change}) ===")
        if f.old_path and f.new_path and f.old_path != f.new_path:
            lines.append(f"(renamed from {f.old_path})")
        if f.binary:
            lines.append("(binary file)")
        for h in f.hunks:
            lines.append(f"--- hunk {h.index} ---")
            lines.extend(ln.rstrip("\n") for ln in split_lines(h.text))
    if not lines:
        lines = ["(empty diff)"]
    return _paginate(lines, page, PAGE_LINES)


def cmd_file(adv_dir, group, path, side, lines_spec=None, repos_dir=None, commit=None) -> str:
    repo, frm, to = _open(adv_dir, group, repos_dir, commit)
    rev = frm if side == "before" else to
    if rev == EMPTY_TREE:
        return "(file does not exist on this side)\n"
    try:
        exists = repo.run("cat-file", "-e", f"{rev}:{path}", lazy_fetch=False) is not None
    except GitError:
        exists = False
    if not exists:
        # distinguish "no such path" from "blob not fetched": the tree is always local
        listed = _git(repo, "--literal-pathspecs", "ls-tree", "--name-only", rev, "--", path).decode(
            "utf-8", "surrogateescape").strip()
        if not listed:
            return "(file does not exist on this side)\n"
        raise GitError(f"{path} at {side}: content not available locally (not hydrated)")
    text = _git(repo, "cat-file", "blob", f"{rev}:{path}").decode("utf-8", "surrogateescape")
    all_lines = [ln.rstrip("\n") for ln in split_lines(text)]
    a, b = 1, FILE_LINES
    if lines_spec:
        try:
            sa, _, sb = lines_spec.partition(":")
            a = max(1, int(sa))
            b = int(sb) if sb else a + FILE_LINES - 1
        except ValueError as e:
            raise BadArgs(f"--lines must be A:B, got {lines_spec!r}") from e
    b = min(b, a + FILE_LINES - 1, len(all_lines))
    out = [f"{n:6d} | {all_lines[n - 1]}" for n in range(a, b + 1)]
    out.append(f"[lines {a}-{b} of {len(all_lines)}]")
    return "\n".join(out) + "\n"


def cmd_log(adv_dir, group, repos_dir=None, grep=None, path=None, page=1) -> str:
    """Commits inside the group's range, newest first, optionally only those whose message
    contains `grep` (case-insensitive, fixed string) or that touch a path containing `path`.
    Reads commits and trees only, so it works on ranges too big to download."""
    repo, frm, to = _open(adv_dir, group, repos_dir)
    rng = to if frm == EMPTY_TREE else f"{frm}..{to}"
    args = ["log", "--format=%H%x09%ad%x09%s", "--date=short"]
    if grep:
        args += ["-F", "-i", f"--grep={grep}"]
    args.append(rng)
    if path:
        if any(ch in path for ch in "*?[]:"):
            raise BadArgs("--path takes a plain substring of a file path, without wildcards")
        args += ["--", f":(icase,glob)**/*{path}*"]
    out = _git(repo, *args).decode("utf-8", "replace")
    rows = []
    for ln in out.splitlines():
        sha, _, rest = ln.partition("\t")
        date, _, subj = rest.partition("\t")
        rows.append(f"{sha[:12]} {date} {subj[:160]}")
    if not rows:
        return "(no commits)\n"
    return _paginate([f"{len(rows)} commits"] + rows, page, PAGE_LINES)


def cmd_osv(adv_dir, page=1) -> str:
    """The advisory (osv.json), indented, for judges without a file-read tool."""
    osv = _read_adv_json(adv_dir, "osv.json")
    if not isinstance(osv, dict):
        raise BadArgs(f"{Path(adv_dir) / 'osv.json'} not found or unreadable")
    return _paginate(json.dumps(osv, indent=1, ensure_ascii=False).splitlines(), page, PAGE_LINES)


def cmd_grep(adv_dir, group, pattern, repos_dir=None, commit=None) -> str:
    repo, frm, to = _open(adv_dir, group, repos_dir, commit)
    names = _git(repo, "diff", "--name-only", "-z", "--diff-filter=d", frm, to)
    paths = [p for p in names.decode("utf-8", "surrogateescape").split("\0") if p]
    if not paths:
        return "(no matches)\n"
    if len(paths) > GREP_MAX_FILES and not commit:
        raise BadArgs(f"{len(paths)} changed files: too many to search. Find commits with "
                      "`osvtool inspect log --grep TEXT` or `--path TEXT`, then use --commit SHA")
    if repo.missing_blobs(frm, to, new_only=True):  # offline git grep stalls on missing blobs instead of failing
        raise GitError("content not available locally (not hydrated)"
                       + (": ask for this commit in needs_commits" if commit else ""))
    try:
        out = repo.run("--literal-pathspecs", "grep", "-F", "-n", "-I", "-e", pattern, to, "--", *paths,
                       lazy_fetch=False)
    except GitError as e:
        if "failed (1)" in str(e):  # git grep exit 1 = no match
            return "(no matches)\n"
        raise
    lines = out.decode("utf-8", "replace").splitlines()
    prefix = f"{to}:"
    lines = [ln[len(prefix):] if ln.startswith(prefix) else ln for ln in lines]
    extra = f"\n[{len(lines) - GREP_LINES} more lines not shown]" if len(lines) > GREP_LINES else ""
    return "\n".join(lines[:GREP_LINES]) + extra + "\n"


CANDIDATE_FILES = 8


def cmd_candidates(adv_dir, page=1) -> str:
    """Compact list of every candidate (candidates.json can be megabytes): id, source, repo,
    commit or range, version line, subject, file counts and the first code files."""
    cands = _read_adv_json(adv_dir, "candidates.json")
    if not isinstance(cands, dict):
        raise BadArgs(f"{Path(adv_dir) / 'candidates.json'} not found or unreadable")
    lines = [f"status_hint: {cands.get('status_hint')}  reason: {cands.get('reason') or '-'}",
             "repos: " + ", ".join(f"{r.get('url')} ({r.get('source')}{', ERROR' if r.get('error') else ''})"
                                   for r in cands.get("repos") or [])]
    for c in cands.get("candidates") or []:
        rng = c.get("range") or {}
        where = (c.get("commit") or "")[:12] or f"{(rng.get('from') or '')[:12]}..{(rng.get('to') or '')[:12]}"
        subject = (c.get("message") or "").splitlines()[0][:120] if c.get("message") else ""
        files = c.get("files") or []
        code = [f for f in files if f.get("file_kind") in ("java", "kotlin", "view", "test")]
        tests = [f for f in code if f.get("is_test") or f.get("file_kind") == "test"]
        head = (f"{c.get('id')}  {c.get('source')}  {(c.get('repo') or '').split('://')[-1]}  {where}"
                f"  line={c.get('version_line') or '-'}")
        if c.get("error"):
            lines += [head, f"    ERROR: {c['error'][:200]}"]
            continue
        lines.append(head)
        if subject:
            lines.append(f"    {subject}")
        lines.append(f"    files={len(files)}{'+ (truncated)' if c.get('files_truncated') else ''}"
                     f" code={len(code)} tests={len(tests)}")
        prod = [f for f in code if f not in tests]
        prod.sort(key=lambda f: ("/generated/" in (f.get("path") or ""), f.get("path") or ""))
        shown = prod[:CANDIDATE_FILES]
        lines += [f"      {f.get('path')}" for f in shown]
        if len(code) - len(tests) > len(shown):
            lines.append(f"      ... {len(code) - len(tests) - len(shown)} more code files")
    return _paginate(lines, page, PAGE_LINES)


def _cmd(args) -> int:
    locked = os.environ.get("OSVTOOL_INSPECT_ADV_DIR")
    if locked:
        if Path(args.adv_dir).resolve() != Path(locked).resolve():
            print("error: adv_dir must match locked advisory directory")
            return 2
        if getattr(args, "repos_dir", None) is not None:
            print("error: --repos-dir is not allowed when advisory directory is locked")
            return 2
    try:
        if args.view == "candidates":
            text = cmd_candidates(args.adv_dir, args.page)
        elif args.view == "osv":
            text = cmd_osv(args.adv_dir, args.page)
        elif args.view == "diff":
            text = cmd_diff(args.adv_dir, args.group, args.file, args.page, args.repos_dir, args.commit, args.stat)
        elif args.view == "file":
            text = cmd_file(args.adv_dir, args.group, args.path, args.side, args.lines, args.repos_dir,
                            args.commit)
        elif args.view == "log":
            text = cmd_log(args.adv_dir, args.group, args.repos_dir, args.grep, args.path, args.page)
        else:
            text = cmd_grep(args.adv_dir, args.group, args.pattern, args.repos_dir, args.commit)
    except BadArgs as e:
        print(f"error: {e}")
        return 2
    except GitError as e:
        print(f"error: {e}")
        return 1
    print(text, end="")
    return 0


def add_cli(sub) -> None:
    p = sub.add_parser("inspect", help="read-only views of fix candidates (for judges)")
    views = p.add_subparsers(dest="view", required=True)

    def common(sp):
        sp.add_argument("adv_dir")
        sp.add_argument("--group", required=True, help="candidate ids, e.g. c1 or c1,c2")
        sp.add_argument("--repos-dir", default=None)
        sp.set_defaults(func=_cmd)

    def with_commit(sp):
        common(sp)
        sp.add_argument("--commit", default=None, help="one commit inside the group's range (from inspect log)")

    for name in ("candidates", "osv"):
        cl = views.add_parser(name)
        cl.add_argument("adv_dir")
        cl.add_argument("--page", type=int, default=1)
        cl.set_defaults(func=_cmd)
    d = views.add_parser("diff")
    with_commit(d)
    d.add_argument("--file", default=None)
    d.add_argument("--stat", action="store_true", help="list changed files (kind, change) without diff bodies")
    d.add_argument("--page", type=int, default=1)
    f = views.add_parser("file")
    with_commit(f)
    f.add_argument("path")
    f.add_argument("--side", choices=["before", "after"], required=True)
    f.add_argument("--lines", default=None)
    lg = views.add_parser("log")
    common(lg)
    lg.add_argument("--grep", default=None, help="only commits whose message contains this text")
    lg.add_argument("--path", default=None, help="only commits touching a path containing this text")
    lg.add_argument("--page", type=int, default=1)
    g = views.add_parser("grep")
    with_commit(g)
    g.add_argument("pattern")
