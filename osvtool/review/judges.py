"""Judge backends (claude, codex, agy), refusal rotation and per-attempt logs.

The judge never writes files: it returns the decision as its final structured answer, and the
runner writes decision.json. Every attempt is logged under <log_root>/judges/<id>/ (NN-<judge>.json
plus the raw event stream in NN-<judge>.transcript.jsonl), including refused and failed ones.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Callable

from osvtool.review.decision import DECISION_SCHEMA_PATH
from osvtool.repositories.gitrepo import run_killable
from osvtool.jsonio import write_json_atomic

MAX_RAW = 65536
_REFUSAL_RE = re.compile(
    r"I can(?:'|’)t help|I cannot (?:help|assist)|I(?:'m| am) (?:not able|unable) to (?:help|assist|comply)"
    r"|I won(?:'|’)t (?:help|assist)|unable to comply|against (?:my|our) (?:policy|guidelines)",
    re.IGNORECASE)
_FENCE_RE = re.compile(r"```(?:json)?\s*\n(.*?)\n```", re.DOTALL)
# CLI diagnostics of a provider limit. Matched only against the CLI's own error channel (stderr,
# terminal error events), never against judge text or tool output, which carry untrusted data.
_LIMIT_RE = re.compile(r"rate[ _]limit|usage[ _]limit|quota (?:reached|exceeded)|too many requests"
                       r"|\"error_code\":\s*429|RESOURCE_EXHAUSTED|hit your [\w -]*limit", re.IGNORECASE)


@dataclass
class Attempt:
    judge: str
    model: str | None
    outcome: str  # accepted refused invalid error timeout budget_exceeded rate_limited
    decision: dict | None
    raw: str
    error: str | None
    cost_usd: float | None
    duration_s: float
    log_path: Path
    errors: list[str] = field(default_factory=list)


class WorkspaceTamperedError(RuntimeError):
    """Raised when a judge replaces adv_dir itself (e.g. with a symlink); callers must not
    read from or write to adv_dir afterward."""


def detect_refusal(text: str) -> bool:
    return bool(_REFUSAL_RE.search(text or ""))


def extract_json(text: str) -> dict | None:
    """The whole text as a JSON object, else the first fenced json block, else the first
    outermost {...} span that parses."""
    text = (text or "").strip()
    try:
        v = json.loads(text)
        return v if isinstance(v, dict) else None
    except ValueError:
        pass
    for m in _FENCE_RE.finditer(text):
        try:
            v = json.loads(m.group(1))
            if isinstance(v, dict):
                return v
        except ValueError:
            continue
    dec = json.JSONDecoder()
    for i, ch in enumerate(text):
        if ch != "{":
            continue
        try:
            v, _ = dec.raw_decode(text, i)
        except ValueError:
            continue
        if isinstance(v, dict):
            return v
    return None


def _events(stdout: str) -> list[dict]:
    out = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            v = json.loads(line)
        except ValueError:
            continue
        if isinstance(v, dict):
            out.append(v)
    return out


class Backend:
    name = ""
    default_bin = ""

    @property
    def executable(self) -> str:
        return os.environ.get(f"OSVTOOL_JUDGE_{self.name.upper()}_BIN") or self.default_bin

    def command(self, prompt, adv_dir, schema, model, budget, out_file) -> list[str]:
        raise NotImplementedError

    def parse(self, stdout: str, out_file: Path) -> tuple[dict | None, str, float | None, bool]:
        raise NotImplementedError

    def budget_exceeded(self, stdout: str) -> bool:
        return False

    def cli_error(self, stdout: str) -> str | None:
        return None

    def rate_limited(self, rc, stdout: str, stderr: str) -> bool:
        """The CLI failed because the account hit a rate or usage limit (its stderr says so)."""
        return rc != 0 and bool(_LIMIT_RE.search(stderr[-4000:]))

    def tokens(self, stdout: str) -> dict | None:
        return None


class Claude(Backend):
    name, default_bin = "claude", "claude"

    def command(self, prompt, adv_dir, schema, model, budget, out_file):
        cmd = [self.executable, "-p", prompt, "--output-format", "stream-json", "--verbose",
               "--json-schema", Path(schema).read_text() if Path(schema).exists() else str(schema),
               # isolation: only Read + Bash built-ins, no user/project settings (their allow
               # lists, hooks and plugins would widen permissions), no MCP servers; dontAsk denies
               # every call outside the allow list
               "--tools", "Read,Bash", "--setting-sources", "", "--strict-mcp-config",
               # Read only inside the advisory dir ("//abs/**" = absolute path rule); a bare "Read"
               # would let an injected judge read any local file into notes/problem_text
               "--allowedTools", f"Read(/{Path(adv_dir).resolve()}/**)", "Bash(osvtool inspect:*)",
               "--disallowedTools", "Write", "Edit", "NotebookEdit", "WebFetch", "WebSearch",
               "--permission-mode", "dontAsk", "--no-session-persistence"]
        if model:
            cmd += ["--model", model]
        if budget is not None:
            cmd += ["--max-budget-usd", str(budget)]
        return cmd

    def _result(self, stdout):
        return next((e for e in reversed(_events(stdout)) if e.get("type") == "result"), None)

    def parse(self, stdout, out_file):
        evs = _events(stdout)
        res = self._result(stdout) or {}
        def msg(e):
            m = e.get("message")
            return m if isinstance(m, dict) else {}
        refused = any(e.get("stop_reason") == "refusal" or msg(e).get("stop_reason") == "refusal" for e in evs)
        raw = res.get("result") if isinstance(res.get("result"), str) else ""
        answer = res.get("structured_output") if isinstance(res.get("structured_output"), dict) else None
        if answer is None and raw:
            answer = extract_json(raw)
        if not raw:  # fall back to the last assistant text
            for e in reversed(evs):
                parts = (msg(e).get("content") or []) if e.get("type") == "assistant" else []
                parts = parts if isinstance(parts, list) else []
                texts = [p.get("text", "") for p in parts if isinstance(p, dict) and p.get("type") == "text"]
                if texts:
                    raw = "\n".join(texts)
                    break
        cost = res.get("total_cost_usd")
        return answer, raw, cost if isinstance(cost, (int, float)) else None, refused

    def budget_exceeded(self, stdout):
        res = self._result(stdout) or {}
        return "max_budget" in str(res.get("subtype", ""))

    def rate_limited(self, rc, stdout, stderr):
        res = self._result(stdout) or {}  # the CLI's own structured error, not model text
        if res.get("is_error") and (res.get("api_error_status") == 429
                                    or "limit" in str(res.get("api_error") or "")):
            return True
        return super().rate_limited(rc, stdout, stderr)

    def tokens(self, stdout):
        res = self._result(stdout) or {}
        return res.get("usage") if isinstance(res.get("usage"), dict) else None


class Codex(Backend):
    name, default_bin = "codex", "codex"

    def command(self, prompt, adv_dir, schema, model, budget, out_file):
        # --ignore-user-config: the user's config.toml may enable sandbox network access or MCP
        cmd = [self.executable, "exec", "--json", "-s", "read-only", "--skip-git-repo-check",
               "--ignore-user-config", "--ephemeral",
               "-C", str(adv_dir), "--output-schema", str(schema), "-o", str(out_file)]
        if model:
            cmd += ["-m", model]
        return cmd + [prompt]

    def parse(self, stdout, out_file):
        raw = ""
        if Path(out_file).exists():
            raw = Path(out_file).read_text(encoding="utf-8", errors="replace")
        if not raw:
            for e in reversed(_events(stdout)):
                item = e.get("item") or {}
                if item.get("type") == "agent_message" and item.get("text"):
                    raw = item["text"]
                    break
        return extract_json(raw), raw, None, False

    def rate_limited(self, rc, stdout, stderr):
        errs = " ".join(json.dumps(e) for e in _events(stdout) if e.get("type") in ("error", "turn.failed"))
        return super().rate_limited(rc, stdout, stderr) or (rc != 0 and bool(_LIMIT_RE.search(errs)))

    def tokens(self, stdout):
        for e in reversed(_events(stdout)):
            if e.get("type") == "turn.completed" and isinstance(e.get("usage"), dict):
                return e["usage"]
        return None


_AGY_SETTINGS = json.dumps({
    "permissions": {
        "allow": [
            "command(osvtool inspect osv .)",
            "command(osvtool inspect candidates .)",
            "command(osvtool inspect diff .)",
            "command(osvtool inspect file .)",
            "command(osvtool inspect log .)",
            "command(osvtool inspect grep .)",
        ],
        "deny": ["write_file(*)", "edit_file(*)", "read_url(*)"],
    },
}, separators=(",", ":"))


class Agy(Backend):
    name, default_bin = "agy", "agy"

    def command(self, prompt, adv_dir, schema, model, budget, out_file):
        # --sandbox blocks network; --settings pre-allows `osvtool inspect <view> .` so headless
        # mode does not auto-deny it when osvtool/repos sit outside adv_dir, and adds write/web
        # deny rules as defense-in-depth (project/shared rules may still apply, and _revert
        # remains the rollback safeguard on adv_dir; osvtool inspect enforces OSVTOOL_INSPECT_ADV_DIR).
        cmd = [self.executable, "-p", prompt, "--output-format", "json", "--json-schema", str(schema),
               "--sandbox", "--disable-slash-commands", "--settings", _AGY_SETTINGS]
        if model:
            cmd += ["--model", model]
        return cmd

    def _envelope_error(self, stdout: str) -> str | None:
        doc = extract_json(stdout)
        if isinstance(doc, dict) and doc.get("status") == "ERROR" and "labels" not in doc:
            return str(doc.get("error") or "agy returned status=ERROR")
        return None

    def parse(self, stdout, out_file):
        doc = extract_json(stdout)
        if doc is None:
            return None, stdout.strip(), None, False
        if doc.get("status") == "ERROR" and "labels" not in doc:
            return None, "", None, False
        if isinstance(doc.get("structured_output"), dict):
            return doc["structured_output"], json.dumps(doc["structured_output"]), None, False
        if "status" in doc and "labels" in doc:
            return doc, stdout.strip(), None, False
        raw = next((doc[k] for k in ("response", "result", "text") if isinstance(doc.get(k), str)), "")
        return extract_json(raw), raw, None, False

    def cli_error(self, stdout: str) -> str | None:
        return self._envelope_error(stdout)

    def rate_limited(self, rc, stdout: str, stderr: str) -> bool:
        if super().rate_limited(rc, stdout, stderr):
            return True
        err = self._envelope_error(stdout)
        return bool(err and _LIMIT_RE.search(err))

    def tokens(self, stdout):
        doc = extract_json(stdout)
        return doc.get("usage") if isinstance(doc, dict) and isinstance(doc.get("usage"), dict) else None


BACKENDS: dict[str, Backend] = {b.name: b for b in (Claude(), Codex(), Agy())}


@lru_cache(maxsize=None)
def _cli_version(executable: str) -> str | None:
    try:
        p = subprocess.run([executable, "--version"], capture_output=True, text=True, timeout=15,
                           stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return (p.stdout or p.stderr).strip().splitlines()[0][:200] if (p.stdout or p.stderr).strip() else None


def _sha256_file(p: Path) -> str | None:
    try:
        return hashlib.sha256(p.read_bytes()).hexdigest()
    except OSError:
        return None


def _run(cmd: list[str], cwd: Path, timeout: int,
         extra_env: dict[str, str] | None = None) -> tuple[int | None, str, str]:
    """(returncode or None on timeout, stdout, stderr). Kills the whole process group on timeout."""
    env = {**os.environ, "OSVTOOL_INSPECT_ADV_DIR": str(Path(cwd).resolve())}
    if extra_env:
        env.update(extra_env)
    rc, out, err = run_killable(cmd, cwd=cwd, env=env, timeout=timeout)
    return rc, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


def _ensure_real_dir(root: Path, parts: tuple[str, ...]) -> Path:
    """Walk root/parts creating real directories, replacing any symlink or file in the way so
    restoration can never follow a symlink outside root."""
    cur = root
    for part in parts:
        cur = cur / part
        if cur.is_symlink() or (cur.exists() and not cur.is_dir()):
            cur.unlink()
        cur.mkdir(exist_ok=True)
    return cur


def _has_symlink_ancestor(root: Path, rel: str) -> bool:
    cur = root
    for part in Path(rel).parts[:-1]:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def _root_id(adv_dir: Path) -> tuple[int, int] | None:
    try:
        st = os.lstat(adv_dir)
    except OSError:
        return None
    return (st.st_dev, st.st_ino) if stat.S_ISDIR(st.st_mode) else None


def _snapshot(adv_dir: Path) -> dict[str, tuple[str, bytes | str | None]]:
    """relpath -> ('file', bytes|sha256), ('symlink', target), or ('dir', None)."""
    snap: dict[str, tuple[str, bytes | str | None]] = {}
    for p in adv_dir.rglob("*"):
        rel = p.relative_to(adv_dir).as_posix()
        if p.is_symlink():
            snap[rel] = ("symlink", os.readlink(p))
        elif p.is_file():
            data = p.read_bytes()
            snap[rel] = ("file", hashlib.sha256(data).hexdigest() if rel.startswith("code/") else data)
        elif p.is_dir():
            snap[rel] = ("dir", None)
    return snap


def _replace_file_bytes(parent: Path, name: str, data: bytes) -> None:
    """Write `data` to `parent/name` via a fresh temp file + os.replace so hard links are never
    written through."""
    q = parent / name
    if q.is_dir() and not q.is_symlink():
        import shutil
        shutil.rmtree(q, ignore_errors=True)
    fd, tmp = tempfile.mkstemp(dir=parent, prefix=".osv-revert-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, q)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _revert(adv_dir: Path, before: dict, root_before: tuple[int, int] | None = None) -> dict:
    """Undo judge writes in the advisory dir (agy can write there): delete new entries, restore
    changed or deleted files. Fails closed if adv_dir itself was replaced (e.g. with a symlink)."""
    import shutil
    if root_before is not None and _root_id(adv_dir) != root_before:
        return {"added": [], "modified": [], "deleted": [], "root_replaced": True}
    root = adv_dir.resolve()
    after = _snapshot(root)
    added = sorted(set(after) - set(before))
    tops = [a for a in added if not any(a.startswith(o + "/") for o in added if o != a)]
    for rel in tops:
        if _has_symlink_ancestor(root, rel):
            continue
        q = root / rel
        if q.is_dir() and not q.is_symlink():
            shutil.rmtree(q, ignore_errors=True)
        else:
            q.unlink(missing_ok=True)
    modified, deleted = [], []
    for rel, entry in before.items():
        kind, old = entry
        if kind == "dir":
            if after.get(rel) != entry:
                modified.append(rel)
            _ensure_real_dir(root, Path(rel).parts)
            continue
        if rel not in after:
            deleted.append(rel)
        elif after[rel] != entry:
            modified.append(rel)
        else:
            continue
        parts = Path(rel).parts
        parent = _ensure_real_dir(root, parts[:-1])
        if kind == "file" and isinstance(old, bytes):  # code/ files are only reported, materialize rewrites them
            _replace_file_bytes(parent, parts[-1], old)
        elif kind == "symlink" and isinstance(old, str):
            q = parent / parts[-1]
            if q.is_dir() and not q.is_symlink():
                shutil.rmtree(q, ignore_errors=True)
            else:
                q.unlink(missing_ok=True)
            q.symlink_to(old)
    shown = [a for a in added if after[a][0] != "dir" or not any(b.startswith(a + "/") for b in added)]
    return {"added": shown, "modified": sorted(modified), "deleted": sorted(deleted)}


def _next_nn(log_dir: Path) -> int:
    nums = [int(p.name[:2]) for p in log_dir.glob("[0-9][0-9]-*.json") if p.name[:2].isdigit()]
    return max(nums, default=0) + 1


def _attempt(backend: Backend, adv_dir: Path, prompt: str, base_hash: str, model, budget, timeout,
             log_dir: Path, validate: Callable[[dict], list[str]]) -> Attempt:
    nn = _next_nn(log_dir)
    log_path = log_dir / f"{nn:02d}-{backend.name}.json"
    started = datetime.now(timezone.utc)
    t0 = time.monotonic()
    root_before = _root_id(adv_dir)
    before = _snapshot(adv_dir)
    with tempfile.TemporaryDirectory(prefix="osvtool-judge-") as tmp:
        out_file = Path(tmp) / "answer.txt"
        zdot = Path(tmp) / "zdot"
        zdot.mkdir()
        cmd = backend.command(prompt, adv_dir, DECISION_SCHEMA_PATH, model, budget, out_file)
        decision, raw, cost, error, errs = None, "", None, None, []
        try:
            # Empty ZDOTDIR skips user login profiles (e.g. ~/.zprofile calling brew shellenv,
            # which fails inside read-only sandboxes with temp-file errors on every shell call).
            rc, stdout, stderr = _run(cmd, adv_dir, timeout, extra_env={"ZDOTDIR": str(zdot)})
        except OSError as e:
            rc, stdout, stderr = 127, "", f"cannot start {backend.executable}: {e}"
        if rc is None:
            outcome, error = "timeout", f"no answer within {timeout}s"
        else:
            limited = backend.rate_limited(rc, stdout, stderr)  # before parsing: an error object
            cli_err = backend.cli_error(stdout)                 # must not pass as a decision
            try:
                decision, raw, cost, refused_flag = backend.parse(stdout, out_file)
            except Exception as e:  # noqa: BLE001 - parser bug on unexpected output
                decision, raw, cost, refused_flag = None, f"parse failed: {type(e).__name__}: {e}", None, False
            if limited:
                decision = None
                diag = cli_err[:2000] if cli_err else ((raw or "") + " " + stderr)[-2000:]
                outcome, error = "rate_limited", f"exit {rc}: {diag}"
            elif backend.budget_exceeded(stdout):
                outcome, error = "budget_exceeded", "max budget reached"
            elif cli_err and decision is None:
                outcome, error = "error", f"exit {rc}: {cli_err[:2000]}"
            elif refused_flag or (decision is None and detect_refusal(raw or stderr)):
                outcome, error = "refused", (raw or stderr)[-2000:]
            elif rc != 0 and decision is None:
                limit = " (rate/usage limit)" if _LIMIT_RE.search(stderr + stdout) else ""
                outcome, error = "error", f"exit {rc}{limit}: {stderr[-2000:]}"
            elif decision is None and not (raw or "").strip():
                outcome, error = "error", f"no answer produced: {stderr[-2000:]}"
            elif decision is None:
                outcome, errs = "invalid", ["no JSON decision object found in the final answer"]
            elif decision.get("status") == "refused":
                outcome, error = "refused", str(decision.get("notes") or "")[:2000]
            else:
                errs = validate(decision)
                outcome = "invalid" if errs else "accepted"
    duration = round(time.monotonic() - t0, 3)
    changes = _revert(adv_dir, before, root_before)
    root_replaced = bool(changes.get("root_replaced"))
    if root_replaced:
        decision = None
        outcome, errs, error = "error", [], "advisory directory root was replaced during judge run"
    elif errs:
        error = "; ".join(errs)[:4000]
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
        (log_dir / f"{nn:02d}-{backend.name}.transcript.jsonl").write_text(stdout, encoding="utf-8")
        shown_cmd = [("<prompt>" if a == prompt else a) for a in cmd]
        shown_cmd = [a if len(a) < 500 else a[:60] + "...<truncated>" for a in shown_cmd]
        log = {
            "attempt": nn, "judge": backend.name, "model": model, "cli_version": _cli_version(backend.executable),
            "command": shown_cmd, "prompt_hash": base_hash,
            "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest(),
            "osv_sha256": None if root_replaced else _sha256_file(adv_dir / "osv.json"),
            "candidates_sha256": None if root_replaced else _sha256_file(adv_dir / "candidates.json"),
            "started_at": started.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "ended_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "duration_s": duration, "returncode": rc, "cost_usd": cost,
            "tokens": backend.tokens(stdout) if rc is not None else None,
            "outcome": outcome, "error": error, "validation_errors": errs,
            "workspace_changes": changes,
            "stderr_tail": stderr[-2000:], "raw": (raw or "")[:MAX_RAW], "decision": decision,
        }
        write_json_atomic(log_path, log)
    finally:
        if root_replaced:
            raise WorkspaceTamperedError(error)
    return Attempt(backend.name, model, outcome, decision, raw or "", error, cost, duration, log_path, errs)


def _rotates(outcome: str, rotate_on: set[str]) -> bool:
    """A rate/usage limit never rotates: the next judge would answer for a different model, and
    the advisory is simply judged again once the limit resets (see runner)."""
    if outcome in ("refused", "invalid", "error"):
        return True
    if outcome == "timeout":
        return "timeout" in rotate_on
    if outcome == "budget_exceeded":
        return bool({"budget", "budget_exceeded"} & rotate_on)
    return False


def prompt_hash(prompt: str) -> str:
    return hashlib.sha256(prompt.encode("utf-8")).hexdigest()[:16]


def run_judges(adv_dir: Path, order: list[str], models: dict, prompt: str, timeout: int,
               budget: float | None, rotate_on: set[str], log_root: Path,
               validate: Callable[[dict], list[str]]) -> list[Attempt]:
    adv_dir = Path(adv_dir)
    log_dir = Path(log_root) / "judges" / adv_dir.name
    log_dir.mkdir(parents=True, exist_ok=True)
    base_hash = prompt_hash(prompt)
    attempts: list[Attempt] = []
    for name in order:
        backend = BACKENDS[name]
        model = (models or {}).get(name)
        a = _attempt(backend, adv_dir, prompt, base_hash, model, budget, timeout, log_dir, validate)
        attempts.append(a)
        if a.outcome == "invalid":
            retry = (prompt + "\n\nYour previous answer was invalid:\n- " + "\n- ".join(a.errors or ["?"])
                     + "\nReturn a corrected decision that satisfies the schema.")
            a = _attempt(backend, adv_dir, retry, base_hash, model, budget, timeout, log_dir, validate)
            attempts.append(a)
        if a.outcome == "accepted" or not _rotates(a.outcome, rotate_on):
            break
    return attempts
