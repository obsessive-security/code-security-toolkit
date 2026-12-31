"""Canonical GitHub repositories: follow renames and find the original repo of forks.

One clone per repository, not per URL spelling:
- renamed or moved repos (GitHub redirects the old URL) map to their current URL;
- for a fork, `fork_of` is the root of its fork network. resolve then works in that repo's clone
  and fetches only the fork's commit or PR ref into it, so a fork never needs its own full clone.

Built with the GitHub REST API through the `gh` CLI (read-only metadata) and cached in
<dataset>/_repo_canon.json. Keys are lower-cased URLs; both the queried URL and its canonical URL
are stored. URLs that are not on github.com, or not in the file, map to themselves.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from osvtool.jsonio import read_json, write_json_atomic

# Repos that moved off a host the API cannot see (same history at the new URL).
MOVED: dict[str, str] = {
    "https://git.eclipse.org/c/jgit/jgit": "https://github.com/eclipse-jgit/jgit",
    "https://bitbucket.org/asomov/snakeyaml": "https://bitbucket.org/snakeyaml/snakeyaml",
}
_MOVED = {k.lower(): v for k, v in MOVED.items()}
_GH = re.compile(r"^https://github\.com/([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)$")
_JQ = "{url: .html_url, fork: .fork, private: .private, source: .source.html_url}"


def key(url: str) -> str:
    return (url or "").lower().rstrip("/")


class Canon:
    def __init__(self, data: dict | None = None):
        self.data = data or {}

    @classmethod
    def load(cls, path: Path) -> "Canon":
        data = read_json(path, {})
        return cls(data if isinstance(data, dict) else {})

    def url(self, u: str) -> str:
        """Current URL of a possibly renamed or moved repo."""
        u = _MOVED.get(key(u), u)
        e = self.data.get(key(u))
        return e["url"] if e and e.get("url") else u

    def unavailable(self, u: str) -> bool:
        """The API reported the repo gone (404) or private: a clone cannot work."""
        return (self.data.get(key(u)) or {}).get("status") in ("gone", "private")

    def fork_of(self, u: str) -> str | None:
        """Root repo of the fork network if u is a fork, else None."""
        e = self.data.get(key(u))
        return e.get("fork_of") if e else None


def lookup(url: str) -> dict:
    """One repo's entry: status ok | gone | private | error."""
    m = _GH.match(url.rstrip("/"))
    if not m or m.group(2) in (".", ".."):
        return {"status": "error", "error": "not a github.com repo URL"}
    try:
        r = subprocess.run(["gh", "api", f"repos/{m.group(1)}/{m.group(2)}", "--jq", _JQ],
                           capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"status": "error", "error": str(e)[-300:]}
    if r.returncode != 0:
        if "HTTP 404" in r.stderr:
            return {"status": "gone"}
        return {"status": "error", "error": r.stderr.strip()[-300:]}
    try:
        v = json.loads(r.stdout)
        if v.get("private"):  # visible to this token only; the sandboxed clone has no credentials
            return {"status": "private"}
        if not (isinstance(v.get("url"), str) and _GH.match(v["url"])):
            raise ValueError(f"unexpected url {v.get('url')!r}")
        src = v.get("source") if v.get("fork") else None
        if src is not None and not (isinstance(src, str) and _GH.match(src)):
            raise ValueError(f"unexpected source {src!r}")
        return {"status": "ok", "url": v["url"], "fork_of": src}
    except (ValueError, AttributeError, TypeError) as e:  # malformed API answer: retry next build
        return {"status": "error", "error": f"bad API response: {e}"[-300:]}


def build(urls: list[str], path: Path, workers: int = 8) -> dict:
    """Look up every github.com URL not yet in the file (errors are retried). Returns counts."""
    if not shutil.which("gh"):
        raise RuntimeError("gh CLI not found; install it and run `gh auth login`")
    data = read_json(path, {})
    data = data if isinstance(data, dict) else {}
    todo = sorted({u.rstrip("/") for u in urls if _GH.match(u.rstrip("/"))
                   and (data.get(key(u)) or {}).get("status") in (None, "error")})
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for u, e in zip(todo, ex.map(lookup, todo)):
            data[key(u)] = e
            if e.get("url"):
                data.setdefault(key(e["url"]), e)  # also findable by its canonical URL
    write_json_atomic(path, data, sort_keys=True)
    st = [e.get("status") for k, e in data.items()]
    return {"looked_up": len(todo), "renamed": sum(1 for k, e in data.items() if e.get("url") and key(e["url"]) != k),
            "forks": sum(1 for e in data.values() if e.get("fork_of")),
            "gone": st.count("gone"), "private": st.count("private"), "errors": st.count("error")}
