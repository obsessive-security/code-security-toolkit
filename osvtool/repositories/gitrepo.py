"""Bare partial-clone repo cache and a thin, safe git runner.

Layout: <root>/<host>/<owner>/<name>.git (bare, --filter=blob:none), lock <name>.lock.
All git calls use arg lists (never a shell), GIT_TERMINAL_PROMPT=0, core.quotePath=false
and a timeout. Repo contents and URLs are untrusted data.

Hardening, every call: no hooks, no submodule recursion, only the transports in
ALLOWED_PROTOCOLS (https), no system git config.

Network sandbox ($OSVTOOL_GIT_SANDBOX, default "docker"): every git call that can reach the
network (clone, fetch, and lazy-fetching reads of a partial clone) runs in a throwaway container
of GIT_IMAGE that sees only the repo's owner directory: non-root, read-only root fs, no
capabilities, no-new-privileges. All other calls run on the host with GIT_NO_LAZY_FETCH=1, so
host git never talks to a remote. "host" runs everything on the host (tests, debugging).
"""
from __future__ import annotations

import fcntl
import os
import re
import shutil
import signal
import subprocess
import threading
import time
import uuid
from pathlib import Path

from osvtool import paths

CLONE_TIMEOUT = 900
DEFAULT_TIMEOUT = 120
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"  # git's empty tree: "before" of a root commit
# Fixed diff options: hunk numbers the judge sees must match validation and materialize.
DIFF_ARGS = ("diff", "-U3", "-M", "--no-color", "--no-ext-diff", "--no-textconv")
_SEG = re.compile(r"^[A-Za-z0-9._-]+$")
_HEX = re.compile(r"^[0-9a-fA-F]{4,40}$")
_REV = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._/@^~{}-]*$")
_REF = re.compile(r"^refs/[A-Za-z0-9._/-]+$")
_URL = re.compile(r"^https?://([^/]+)/(.+?)/*$")

# Chainguard git: minimal Wolfi image (git + its sh dependency, no package manager), non-root.
# Pinned by digest; override with $OSVTOOL_GIT_IMAGE.
GIT_IMAGE = "cgr.dev/chainguard/git@sha256:51d2c18b138513d8c67a0e42112dfbb225e8ab9a687878137b9f1efd741f42c0"
ALLOWED_PROTOCOLS: tuple[str, ...] = ("https",)  # tests add "file" for local fixture repos
_MOUNT = "/w"
_NETWORK_CMDS = {"fetch", "clone", "ls-remote", "remote", "pull", "push"}  # where the container sees the mounted host directory


def _hardening() -> list[str]:
    # core.fsmonitor: a repo config written in the container must not run a command on the host.
    # attr.tree: a bare repo reads .gitattributes from HEAD's tree (git >= 2.42); in a blobless
    # clone those blobs are missing, so every path's lookup failed slowly (84s for a one-file
    # liferay diff) or broke the read. Untrusted attributes must not change diffs either.
    opts = ["core.quotePath=false", "core.hooksPath=/dev/null", "core.fsmonitor=false", f"attr.tree={EMPTY_TREE}",
            "submodule.recurse=false",
            "protocol.allow=never", *(f"protocol.{p}.allow=always" for p in ALLOWED_PROTOCOLS)]
    return [x for o in opts for x in ("-c", o)]


def sandbox_mode() -> str:
    mode = os.environ.get("OSVTOOL_GIT_SANDBOX", "docker")
    if mode not in ("docker", "host"):
        raise GitError(f"OSVTOOL_GIT_SANDBOX must be docker or host, got {mode!r}")
    return mode


def _image() -> str:
    return os.environ.get("OSVTOOL_GIT_IMAGE") or GIT_IMAGE


class GitError(Exception):
    pass


def _tail(b: bytes | str, n: int = 2048) -> str:
    s = b.decode("utf-8", "replace") if isinstance(b, bytes) else b
    return s[-n:]


def git_env(lazy_fetch: bool = True) -> dict[str, str]:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    if sandbox_mode() == "docker":  # host git never needs the network: ignore user config too
        env["GIT_CONFIG_GLOBAL"] = os.devnull
    if not lazy_fetch:
        env["GIT_NO_LAZY_FETCH"] = "1"
    return env


def run_killable(cmd: list[str], *, timeout: int, cwd=None, env=None,
                 input: bytes | None = None) -> tuple[int | None, bytes, bytes]:
    """Run cmd (arg list, never a shell). Returns (returncode, stdout, stderr); returncode is None
    on timeout. On timeout the whole process group is killed, so helpers such as
    git-remote-https cannot keep the pipes open."""
    p = subprocess.Popen(cmd, cwd=cwd, env=env, shell=False, start_new_session=True,
                         stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        out, err = p.communicate(input=input, timeout=timeout)
        return p.returncode, out, err
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        out, err = p.communicate()
        return None, out, err


# containers one process runs at once (OSVTOOL_DOCKER_SLOTS). Slots x processes x OSVTOOL_GIT_MEMORY
# must fit the docker VM (OrbStack default: 12 GB): two resolve loops of 4 x 8 GB containers
# exhausted it and hung the engine
_DOCKER_SLOTS = threading.BoundedSemaphore(max(1, int(os.environ.get("OSVTOOL_DOCKER_SLOTS", "2") or 2)))


def docker_git_cmd(args: list[str], mount: Path, name: str, *, stdin: bool = False) -> list[str]:
    """`docker run` line for git `args` with host dir `mount` visible as /w (paths rewritten)."""
    host = str(Path(mount).resolve())
    for a in args:  # a relative path would land somewhere else inside the container
        if (a.startswith(("repos/", "./", "../")) or a.endswith(".git")) and not a.startswith("/") and "://" not in a:
            raise GitError(f"docker sandbox needs absolute paths, got {a!r}")
    mapped = [_MOUNT + a[len(host):] if a == host or a.startswith(host + "/") else a for a in args]
    return ["docker", "run", "--rm", *(["-i"] if stdin else []), "--name", name,
            "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--pids-limit", "512", "--memory", os.environ.get("OSVTOOL_GIT_MEMORY", "3g"),
            "--cpus", os.environ.get("OSVTOOL_GIT_CPUS", "4"), "--tmpfs", "/tmp", "--user", f"{os.getuid()}:{os.getgid()}",
            "-e", "HOME=/tmp", "-e", "GIT_TERMINAL_PROMPT=0", "-e", "GIT_CONFIG_NOSYSTEM=1",
            "-v", f"{host}:{_MOUNT}", "-w", _MOUNT, _image(),
            *_hardening(), "-c", f"safe.directory={_MOUNT}/*", *mapped]


def run_git(args: list[str], *, timeout: int = DEFAULT_TIMEOUT, lazy_fetch: bool = False,
            mount: Path | None = None, cwd=None, input: bytes | None = None,
            ok: tuple[int, ...] = (0,)) -> bytes:
    """Run git; GitError on a return code outside `ok`, on timeout, or if git cannot start.

    A network call (clone/fetch, or lazy_fetch=True on a partial clone) must pass `mount`, the host
    directory holding the repo; in docker mode it runs in the container with only that directory
    mounted. Every other call runs on the host and can never fetch."""
    container = None
    if lazy_fetch and mount is not None and sandbox_mode() == "docker":
        container = f"osvtool-git-{uuid.uuid4().hex[:12]}"
        cmd, env, cwd = docker_git_cmd(args, mount, container, stdin=input is not None), None, None
    else:
        net = lazy_fetch and sandbox_mode() == "host"
        cmd, env = ["git", *_hardening(), *args], git_env(lazy_fetch=net)
    try:
        if container:
            with _DOCKER_SLOTS:  # dozens of 8 GB containers at once deadlocked the docker engine
                rc, out, err = run_killable(cmd, timeout=timeout, cwd=cwd, env=env, input=input)
        else:
            rc, out, err = run_killable(cmd, timeout=timeout, cwd=cwd, env=env, input=input)
    except OSError as e:
        raise GitError(f"cannot run {cmd[0]}: {e}") from e
    if rc is None:
        if container:  # killing the docker client does not stop the container
            subprocess.run(["docker", "rm", "-f", container], capture_output=True, timeout=60)
        raise GitError(f"git {args[:2]} timed out after {timeout}s")
    if rc not in ok:
        raise GitError(f"git {' '.join(args[:3])} failed ({rc}): {_tail(err)}")
    return out


def check_public_host(url: str) -> None:
    """In docker mode, refuse remotes whose host resolves to a loopback, private, link-local or
    otherwise non-public address: advisory URLs are untrusted and the container has network."""
    if sandbox_mode() != "docker":
        return
    import ipaddress
    import socket
    m = _URL.match(url or "")
    host = m.group(1).split(":")[0] if m else ""
    try:
        addrs = {ai[4][0] for ai in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)}
    except (OSError, UnicodeError) as e:
        raise GitError(f"cannot resolve {host!r}: {e}") from e
    for a in addrs:
        ip = ipaddress.ip_address(a.split("%")[0])
        if not ip.is_global:
            raise GitError(f"refusing non-public host {host!r} ({a})")


def check_sandbox() -> None:
    """Fail fast if docker mode is on but the git image cannot run."""
    if sandbox_mode() != "docker":
        return
    try:
        rc, out, err = run_killable(["docker", "run", "--rm", _image(), "--version"], timeout=600)
    except OSError as e:
        raise GitError(f"docker not available for the git sandbox: {e}") from e
    if rc != 0:
        raise GitError(f"git sandbox image {_image()} does not run: {_tail(err or out)}")


def _rev(x: str) -> str:
    if not isinstance(x, str) or not _REV.match(x):
        raise GitError(f"invalid revision: {x!r}")
    return x


class Repo:
    def __init__(self, path: Path, url: str):
        self.path = Path(path).resolve()  # absolute: the docker sandbox maps only absolute paths
        self.url = url

    def run(self, *args: str, timeout: int = DEFAULT_TIMEOUT, lazy_fetch: bool = True,
            input: bytes | None = None) -> bytes:
        """Run git against this bare repo. GitError on non-zero exit or timeout.
        lazy_fetch=False sets GIT_NO_LAZY_FETCH=1 so missing blobs error instead of fetching.
        A read that may fetch missing blobs first runs offline on the host: a container is started
        only if objects are actually missing (most reads after the first hydration)."""
        cmd = ["--git-dir", str(self.path), *args]
        if lazy_fetch and args and args[0] not in _NETWORK_CMDS and sandbox_mode() == "docker":
            try:
                return run_git(cmd, timeout=timeout, lazy_fetch=False, input=input)
            except GitError as e:
                if "timed out" in str(e):
                    raise
        return run_git(cmd, timeout=timeout, lazy_fetch=lazy_fetch, input=input,
                       mount=self.path)  # the container sees only this repo

    def missing_blobs(self, a: str, b: str, new_only: bool = False) -> list[str]:
        """Blobs of the a..b diff (or only its b side) not in this partial clone. Reads trees only."""
        raw = self.run("diff", "--raw", "--no-abbrev", "--no-renames", "-z", _rev(a), _rev(b), lazy_fetch=False)
        fields = raw.split(b"\0")
        oids = set()
        # -z --no-renames: a ":<modes> <oids> <status>" header, then exactly one path (which may
        # itself start with ":"), alternating
        for header in fields[0:-1:2]:
            if not header.startswith(b":"):
                continue
            m1, m2, o1, o2 = header[1:].split(b" ")[:4]
            for mode, oid in ((m1, o1), (m2, o2))[1 if new_only else 0:]:
                if mode != b"160000" and oid.strip(b"0"):  # not a submodule, not absent
                    oids.add(oid.decode())
        if not oids:
            return []
        out = self.run("cat-file", "--batch-check=%(objectname)", lazy_fetch=False,
                       input="\n".join(sorted(oids)).encode() + b"\n")
        return [ln.split()[0] for ln in out.decode().splitlines() if ln.endswith(" missing")]

    def hydrate(self, a: str, b: str) -> int:
        """Download the a..b diff's missing blobs in one fetch (as git's own lazy fetch does, but
        batched), so later reads run offline on the host. Returns the number fetched."""
        missing = self.missing_blobs(a, b)
        for i in range(0, len(missing), 20000):
            chunk = missing[i:i + 20000]
            run_git(["--git-dir", str(self.path), "-c", "fetch.negotiationAlgorithm=noop", "fetch", "--no-tags",
                     "--no-write-fetch-head", "--recurse-submodules=no", "--filter=blob:none", "origin", "--stdin"],
                    timeout=CLONE_TIMEOUT, lazy_fetch=True, mount=self.path, input="\n".join(chunk).encode() + b"\n")
        if missing:
            self.compact()
        return len(missing)

    def write_commit_graph(self) -> bool:
        """Write (incrementally, --split) a commit-graph with changed-path Bloom filters: offline,
        on the host. Without one, each ancestry check in hadoop took 0.37 s (0.017 s with) and a
        path-limited log 0.43 s (0.03 s). Best effort: a concurrent writer holds git's own lock."""
        info = self.path / "objects" / "info"
        for lock in (info / "commit-graph.lock", info / "commit-graphs" / "commit-graph-chain.lock"):
            try:  # left by a writer killed at its timeout: would fail every later write
                if time.time() - lock.stat().st_mtime > 2 * CLONE_TIMEOUT:
                    lock.unlink()
            except OSError:
                pass
        try:
            run_git(["--git-dir", str(self.path), "commit-graph", "write", "--reachable", "--changed-paths",
                     "--split", "--no-progress"], timeout=CLONE_TIMEOUT, lazy_fetch=False)
            return True
        except GitError:
            return False

    @staticmethod
    def _mark_promisor(pack_dir: Path) -> None:
        """Mark every pack of a partial clone as a promisor pack. In these clones every pack came
        from the promisor remote (clone, fetch, blob batches), so this matches what each fetch
        wrote; `multi-pack-index repack` alone leaves its merged pack unmarked."""
        for f in pack_dir.iterdir():
            if f.suffix == ".pack" and not f.with_suffix(".promisor").exists():
                try:
                    f.with_suffix(".promisor").touch()
                except OSError:
                    pass

    def compact(self, max_packs: int = 32) -> bool:
        """Every fetch into a partial clone adds a pack; a git process opens all of them, so 1900
        packs (tomcat after a resolve pass) made each call take 2 s. Past `max_packs`, merge every
        pack but the largest into one through a multi-pack index: offline, on the host, and
        incremental, so a 4 GB base pack (liferay) is never rewritten mid-run. Skipped while
        another process holds the repo's lock."""
        pack_dir = self.path / "objects" / "pack"
        try:  # cheap pre-check without the lock (re-read under it): enough packs, or a pack to mark
            packs = [f for f in pack_dir.iterdir() if f.suffix == ".pack"]
            unmarked = any(not f.with_suffix(".promisor").exists() for f in packs)
            if len(packs) <= max_packs and not (unmarked and self._partial()):
                return False
        except OSError:
            return False
        with open(self.path.with_suffix(".lock"), "a") as lf:
            try:
                fcntl.flock(lf, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                return False
            try:
                promisor = self._partial()
                if promisor:  # repair a run killed between repack and marking (under the lock)
                    self._mark_promisor(pack_dir)
                sizes = sorted(f.stat().st_size for f in pack_dir.iterdir() if f.suffix == ".pack")
                if len(sizes) <= max_packs:
                    return False
                base = ["--git-dir", str(self.path), "-c", "repack.writeBitmaps=false"]
                run_git(base + ["multi-pack-index", "write"], timeout=CLONE_TIMEOUT, lazy_fetch=False)
                # the largest pack qualifies only if the rest outweigh it, so at most twice the
                # small packs' bytes are ever rewritten
                run_git(base + ["multi-pack-index", "repack", f"--batch-size={sum(sizes[:-1])}"],
                        timeout=CLONE_TIMEOUT, lazy_fetch=False)
                # the merged pack holds objects fetched from the promisor remote: mark it before the
                # old (marked) packs expire, as `repack` would, or git treats the blobs it lacks as
                # corruption, not promised
                if promisor:
                    self._mark_promisor(pack_dir)
                run_git(base + ["multi-pack-index", "expire"], timeout=CLONE_TIMEOUT, lazy_fetch=False)
                return True
            except (GitError, OSError):
                return False
            finally:
                fcntl.flock(lf, fcntl.LOCK_UN)

    def _partial(self) -> bool:
        """A partial clone: a promisor remote in its config, or any .promisor pack."""
        try:
            cfg = (self.path / "config").read_text(errors="replace").lower()
        except OSError:
            cfg = ""
        if "promisor = true" in cfg or "partialclone" in cfg:
            return True
        try:
            return any(f.suffix == ".promisor" for f in (self.path / "objects" / "pack").iterdir())
        except OSError:
            return False

    def _ok(self, *args: str) -> bool:
        try:
            self.run(*args, lazy_fetch=False)
            return True
        except GitError:
            return False

    def _text(self, *args: str, **kw) -> str:
        return self.run(*args, **kw).decode("utf-8", "replace").strip()

    def expand_sha(self, prefix: str) -> str | None:
        """Full commit SHA for a hex prefix; None if missing or ambiguous."""
        if not _HEX.match(prefix):
            return None
        try:
            return self._text("rev-parse", "--verify", "--quiet", f"{prefix}^{{commit}}",
                              lazy_fetch=False) or None
        except GitError:
            return None

    def has_commit(self, sha: str) -> bool:
        return bool(_HEX.match(sha)) and self._ok("cat-file", "-e", f"{sha}^{{commit}}")

    def parent(self, sha: str) -> str | None:
        try:
            return self._text("rev-parse", "--verify", "--quiet", f"{_rev(sha)}^1",
                              lazy_fetch=False) or None
        except GitError:
            return None

    def is_ancestor(self, a: str, b: str) -> bool:
        return self._ok("merge-base", "--is-ancestor", _rev(a), _rev(b))

    def tags(self) -> list[str]:
        # lstrip=2, not :short: a tag sharing a branch's name shortens to "tags/<name>"
        out = self._text("for-each-ref", "--format=%(refname:lstrip=2)", "refs/tags")
        return out.splitlines()

    def default_branch(self) -> str:
        """Default branch name, validated: it comes from the remote and is passed to git log."""
        return _rev(self._text("symbolic-ref", "--short", "HEAD"))

    def fetch_ref(self, ref: str, remote: str | None = None) -> str | None:
        """Fetch e.g. refs/pull/12/head into refs/osv/pull/12; return its SHA.
        With `remote` (a fork URL) the ref is fetched from that repo into this clone, under
        refs/osv/fork/<owner>/..., so only the objects this clone lacks are downloaded.
        None only when the remote does not have the ref; transport errors raise GitError."""
        if not _REF.match(ref) or ".." in ref:
            return None
        dest = "refs/osv/" + self._fork_ns(remote) + re.sub(r"/head$", "", ref[len("refs/"):])
        try:
            self.run("fetch", "--force", "--no-tags", *self._filter(remote), self._remote(remote),
                     f"+{ref}:{dest}", timeout=CLONE_TIMEOUT)
        except GitError as e:
            if "couldn't find remote ref" in str(e).lower():
                return None
            raise
        self.compact()
        self.write_commit_graph()
        return self._text("rev-parse", "--verify", dest, lazy_fetch=False)

    def fetch_commit(self, sha: str, remote: str | None = None) -> bool:
        """Fetch one commit by full SHA (GitHub serves any commit of a fork network) and keep it
        under refs/osv/[fork/<owner>/]sha/<sha>. False if the remote does not have it."""
        if not re.fullmatch(r"[0-9a-f]{40}", sha or ""):
            return False
        dest = f"refs/osv/{self._fork_ns(remote)}sha/{sha}"
        try:
            self.run("fetch", "--force", "--no-tags", *self._filter(remote), self._remote(remote),
                     f"+{sha}:{dest}", timeout=CLONE_TIMEOUT)
        except GitError as e:
            msg = str(e).lower()
            if "not our ref" in msg or "couldn't find remote ref" in msg or "upload-pack" in msg:
                return False
            raise
        return True

    @staticmethod
    def _filter(remote: str | None) -> list[str]:
        """A fetch from a fork URL does not inherit origin's blob filter: without it every blob of
        the fork's new commits is downloaded (minutes for a liferay PR). Missing blobs are then
        lazily fetched from origin, which on GitHub serves any object of the fork network."""
        return [] if remote is None else ["--filter=blob:none"]

    @staticmethod
    def _remote(remote: str | None) -> str:
        if remote is None:
            return "origin"
        if not _URL.match(remote) or remote.startswith("-"):
            raise GitError(f"invalid remote URL: {remote!r}")
        check_public_host(remote)
        return remote

    @staticmethod
    def _fork_ns(remote: str | None) -> str:
        if remote is None:
            return ""
        segs = (_URL.match(remote) or [None, None, ""])[2].split("/")
        if len(segs) < 2 or not all(_SEG.match(s) and s not in (".", "..") for s in segs):
            raise GitError(f"invalid remote URL: {remote!r}")
        return f"fork/{'/'.join(segs)}/"  # owner and name: two forks of one owner never collide

    def log_grep(self, patterns: list[str], limit: int = 50, regex: bool = False) -> list[str]:
        """Commits whose message contains any pattern (fixed strings, or extended regexes)."""
        if not patterns:
            return []
        args = ["log", "--all", "--regexp-ignore-case", "--extended-regexp" if regex else "--fixed-strings",
                "--format=%H", "-n", str(int(limit))]
        args += [f"--grep={p}" for p in patterns]
        return self._text(*args, lazy_fetch=False).splitlines()

    def empty_commit(self, sha: str) -> bool:
        """The commit changes nothing against its first parent (an empty merge, an svn tag copy)."""
        try:
            trees = self._text("rev-parse", f"{_rev(sha)}^{{tree}}", f"{_rev(sha)}^1^{{tree}}",
                               lazy_fetch=False).split()
        except GitError:
            return False  # a root commit
        return len(trees) == 2 and trees[0] == trees[1]

    def tree_of(self, rev: str) -> str | None:
        try:
            return self._text("rev-parse", f"{_rev(rev)}^{{tree}}", lazy_fetch=False).strip() or None
        except GitError:
            return None

    def commit_time(self, rev: str) -> int:
        try:
            return int(self._text("log", "-1", "--format=%ct", _rev(rev), lazy_fetch=False).strip() or 0)
        except (GitError, ValueError):
            return 0

    def commit_times(self, revs) -> dict[str, int]:
        """Committer time of each commit sha in `revs`, in one call; unknown ones are left out."""
        shas = sorted({r for r in revs if r and r != EMPTY_TREE})
        if not shas:
            return {}
        try:  # only commits present here: one unknown sha would fail the whole log
            have = self._text("cat-file", "--batch-check=%(objectname) %(objecttype)",
                              input=("\n".join(shas) + "\n").encode(), lazy_fetch=False)
            shas = [ln.split()[0] for ln in have.splitlines() if ln.endswith(" commit")]
            if not shas:
                return {}
            out = self._text("log", "--no-walk=unsorted", "--format=%H %ct", *shas, lazy_fetch=False)
        except GitError:
            return {}
        return {h: int(t) for h, t in (ln.split() for ln in out.splitlines() if ln.count(" ") == 1)}

    def log_range(self, a: str, b: str, limit: int = 500, merges: bool = False) -> list[tuple[str, str]]:
        out = self._text("log", "--merges" if merges else "--no-merges", "--format=%H%x09%s", "-n", str(int(limit)),
                         f"{_rev(a)}..{_rev(b)}", lazy_fetch=False)
        rows = []
        for line in out.splitlines():
            sha, _, subj = line.partition("\t")
            rows.append((sha, subj))
        return rows

    def log_range_paths(self, a: str, b: str, limit: int = 3000) -> list[tuple[str, str, list[str]]]:
        """(sha, subject, changed paths) of each non-merge commit in a..b, newest first. Trees only:
        no blobs are read, so it runs offline."""
        out = self.run("log", "--no-merges", "--no-renames", "--name-only", "-z", "--format=%x01%H%x09%s%x1f%b%x02",
                       "-n", str(int(limit)), f"{_rev(a)}..{_rev(b)}", lazy_fetch=False)
        rows = []
        for rec in out.decode("utf-8", "replace").split("\x01")[1:]:
            head, _, rest = rec.partition("\x02")
            sha, _, subj = head.partition("\t")  # subject \x1f body
            rows.append((sha, subj, [p for p in rest.replace("\n", "\0").split("\0") if p]))
        return rows

    def merge_base(self, a: str, b: str) -> str | None:
        try:
            return self._text("merge-base", _rev(a), _rev(b), lazy_fetch=False) or None
        except GitError:
            return None

    def diff(self, a: str, b: str, *, lazy_fetch: bool = True) -> bytes:
        """The whole a..b diff with DIFF_ARGS. No pathspec: it would be applied before rename
        detection and renumber hunks of renamed files."""
        if lazy_fetch and sandbox_mode() == "docker":
            try:
                self.hydrate(a, b)
            except GitError:
                pass  # fall back to git's own lazy fetch below
        if not lazy_fetch:
            # offline, git diff does not fail on a missing blob: it can stall for minutes
            missing = self.missing_blobs(a, b)
            if missing:
                raise GitError(f"{len(missing)} blobs of {a[:12]}..{b[:12]} are not downloaded")
        return self.run(*DIFF_ARGS, _rev(a), _rev(b), lazy_fetch=lazy_fetch)

    def commit_of(self, rev: str) -> str:
        """Full SHA of the commit `rev` (tag, branch, sha) names; GitError if none."""
        if not isinstance(rev, str) or not rev or rev.startswith("-"):
            raise GitError(f"invalid revision: {rev!r}")
        return self._text("rev-parse", "--verify", f"{rev}^{{commit}}", lazy_fetch=False)

    def changed_paths(self, a: str, b: str) -> list[str]:
        """Paths changed between a and b (tree-only, no rename detection, never fetches)."""
        raw = self.run("diff", "--name-only", "--no-renames", "-z", _rev(a), _rev(b), lazy_fetch=False)
        return [p for p in raw.decode("utf-8", "surrogateescape").split("\0") if p]

    def numstat(self, a: str, b: str) -> list[tuple[str, int | None, int | None]]:
        raw = self.run("diff", "-z", "--numstat", "-M", "--no-ext-diff", _rev(a), _rev(b))
        parts = raw.decode("utf-8", "surrogateescape").split("\0")
        rows: list[tuple[str, int | None, int | None]] = []
        i = 0
        while i < len(parts):
            rec = parts[i]
            i += 1
            if not rec:
                continue
            added, deleted, path = rec.split("\t", 2)
            if path == "":  # rename/copy: next two NUL fields are old, new
                path = parts[i + 1]
                i += 2
            if added == "-":
                rows.append((path, None, None))
            else:
                rows.append((path, int(added), int(deleted)))
        return rows

    def blob(self, sha: str, path: str, lazy_fetch: bool = True) -> bytes | None:
        """File content at sha:path, or None if the path does not exist there."""
        _rev(sha)
        try:
            self.run("cat-file", "-e", f"{sha}:{path}", lazy_fetch=False)
        except GitError:
            return None
        return self.run("cat-file", "blob", f"{sha}:{path}", lazy_fetch=lazy_fetch)

    def message(self, sha: str) -> str:
        return self.run("log", "-1", "--format=%B", _rev(sha), lazy_fetch=False).decode(
            "utf-8", "replace")

    def commit_date(self, sha: str) -> str:
        return self._text("log", "-1", "--format=%cI", _rev(sha), lazy_fetch=False)


class RepoCache:
    """Cache of bare partial clones. The once-per-process fetch memo lives on the instance."""

    def __init__(self, root: Path, fetch_existing: bool = True):
        self.root = Path(root).resolve()  # absolute: the docker sandbox maps only absolute paths
        self.fetch_existing = fetch_existing  # False: use existing clones as they are
        self._fetched: set[Path] = set()

    def _parts(self, repo_url: str) -> tuple[str, str, str]:
        m = _URL.match(repo_url or "")
        if not m:
            raise GitError(f"unsupported repo url: {repo_url!r}")
        host, rest = m.group(1), m.group(2)
        segs = rest.split("/")
        if segs[-1].endswith(".git"):
            segs[-1] = segs[-1][:-4]
        if len(segs) < 2 and "github.com" in host:
            raise GitError(f"repo url lacks owner/name: {repo_url!r}")
        for s in [host, *segs]:
            if not _SEG.match(s) or s in (".", ".."):
                raise GitError(f"invalid url part {s!r} in {repo_url!r}")
        # gerrit/cgit hosts serve top-level repos (gerrit.googlesource.com/gerrit): owner "_"
        return host, "__".join(segs[:-1]) or "_", segs[-1]

    def path_for(self, repo_url: str) -> Path:
        host, owner, name = self._parts(repo_url)
        return self.root / host / owner / f"{name}.git"

    def existing(self, repo_url: str) -> Repo | None:
        """The local clone of repo_url if it exists; never clones or fetches."""
        try:
            path = self.path_for(repo_url)
        except GitError:
            return None
        return Repo(path, repo_url) if path.exists() else None

    def ensure(self, repo_url: str, fetch: bool | None = None) -> Repo:
        """Clone repo_url if missing, else fetch it once per RepoCache (fetch=False, or a cache
        made with fetch_existing=False: never fetch an existing clone)."""
        fetch = self.fetch_existing if fetch is None else fetch
        path = self.path_for(repo_url)
        if not path.exists():
            check_public_host(repo_url)
        path.parent.mkdir(parents=True, exist_ok=True)
        lock = path.with_suffix(".lock")
        with open(lock, "a") as lf:
            fcntl.flock(lf, fcntl.LOCK_EX)
            try:
                for stale in path.parent.glob(path.name + ".tmp-*"):
                    shutil.rmtree(stale, ignore_errors=True)  # left by a crashed clone
                if not path.exists():
                    # clone next to the final path, then rename: a crash never leaves a
                    # half-written r.git that later runs would mistake for a usable clone
                    tmp = path.with_name(f"{path.name}.tmp-{os.getpid()}")
                    try:
                        run_git(["clone", "--bare", "--filter=blob:none", "--", repo_url, str(tmp)],
                                timeout=CLONE_TIMEOUT, lazy_fetch=True, mount=path.parent)
                        os.rename(tmp, path)
                    except BaseException:
                        shutil.rmtree(tmp, ignore_errors=True)
                        raise
                    self._fetched.add(path)
                    Repo(path, repo_url).write_commit_graph()
                elif fetch and path not in self._fetched:
                    run_git(["--git-dir", str(path), "fetch", "--tags", "--force", "origin",
                             "+refs/heads/*:refs/heads/*"], timeout=CLONE_TIMEOUT, lazy_fetch=True,
                            mount=path.parent)
                    self._fetched.add(path)
                    Repo(path, repo_url).write_commit_graph()
            finally:
                fcntl.flock(lf, fcntl.LOCK_UN)
        return Repo(path, repo_url)


def repos_root(repos_dir: str | None = None) -> Path:
    """Repo cache root: the given dir, else $OSVTOOL_REPOS_DIR, else ./workspace/repos."""
    return Path(repos_dir or os.environ.get("OSVTOOL_REPOS_DIR") or paths.REPOS)
