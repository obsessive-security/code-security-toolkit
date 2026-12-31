"""Unified diff model: parse `git diff` output, select hunks, render patches, hash hunks.

Text is decoded with utf-8 + surrogateescape, so any bytes survive a parse/render round trip
(`render(...).encode("utf-8", "surrogateescape")` reproduces the selected input bytes).
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Literal

from osvtool.repositories.gitrepo import run_git

_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_ESCAPES = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}


@dataclass
class Hunk:
    index: int  # 1-based within file
    header: str
    old_start: int
    old_len: int
    new_start: int
    new_len: int
    text: str  # header + body, with line endings


@dataclass
class FileDiff:
    old_path: str | None
    new_path: str | None
    change: str  # modified / added / deleted / renamed
    binary: bool
    header: str
    hunks: list[Hunk] = field(default_factory=list)

    @property
    def path(self) -> str:
        return self.new_path or self.old_path or ""


def _unquote(s: str) -> str:
    """Undo git's C-style path quoting ("a\\303\\274" etc.); plain paths pass through."""
    if not (len(s) >= 2 and s[0] == '"' and s[-1] == '"'):
        return s
    out = bytearray()
    body, i = s[1:-1], 0
    while i < len(body):
        c = body[i]
        if c == "\\" and i + 1 < len(body):
            n = body[i + 1]
            octal = body[i + 1:i + 4]
            if len(octal) == 3 and all(ch in "01234567" for ch in octal):
                out.append(int(body[i + 1:i + 4], 8) & 0xFF)
                i += 4
                continue
            if n in _ESCAPES:
                out.append(_ESCAPES[n])
                i += 2
                continue
        out += c.encode("utf-8", "surrogateescape")
        i += 1
    return out.decode("utf-8", "surrogateescape")


def _strip_prefix(p: str) -> str | None:
    p = _unquote(p.rstrip("\n").rstrip("\t"))
    if p == "/dev/null":
        return None
    if p.startswith(("a/", "b/")):
        return p[2:]
    return p


def _paths_from_git_line(line: str) -> tuple[str | None, str | None]:
    """Best effort for `diff --git a/X b/Y` (needed for binary/mode-only entries)."""
    rest = line[len("diff --git "):].rstrip("\n")
    if rest.startswith('"'):
        end = rest.find('" ', 1)
        if end > 0:
            return _strip_prefix(rest[:end + 1]), _strip_prefix(rest[end + 2:])
    # unquoted: symmetric "a/P b/P" when old == new
    n = len(rest)
    if n % 2 == 1:
        half = (n - 1) // 2
        a, b = rest[:half], rest[half + 1:]
        if a[2:] == b[2:]:
            return _strip_prefix(a), _strip_prefix(b)
    parts = rest.split(" b/", 1)
    if len(parts) == 2:
        return _strip_prefix(parts[0]), parts[1]
    return None, None


def _finish(header_lines: list[str], hunks: list[Hunk]) -> FileDiff:
    old = new = None
    renamed = binary = added = deleted = False
    have_minus = have_plus = False
    for ln in header_lines:
        if ln.startswith("--- "):
            old, have_minus = _strip_prefix(ln[4:]), True
        elif ln.startswith("+++ "):
            new, have_plus = _strip_prefix(ln[4:]), True
        elif ln.startswith("rename from "):
            old, renamed = _unquote(ln[12:].rstrip("\n")), True
        elif ln.startswith("rename to "):
            new, renamed = _unquote(ln[10:].rstrip("\n")), True
        elif ln.startswith("new file mode"):
            added = True
        elif ln.startswith("deleted file mode"):
            deleted = True
        elif ln.startswith("Binary files ") or ln.startswith("GIT binary patch"):
            binary = True
    if not (have_minus and have_plus) and not renamed:
        g_old, g_new = _paths_from_git_line(header_lines[0])
        old = old if have_minus else g_old
        new = new if have_plus else g_new
    if added:
        old = None
    if deleted:
        new = None
    change = ("added" if added else "deleted" if deleted
              else "renamed" if renamed and old != new else "modified")
    return FileDiff(old, new, change, binary, "".join(header_lines), hunks)


def split_lines(text: str) -> list[str]:
    """Split on "\n" only, keeping it. str.splitlines also breaks on \f, lone \r, \x1c-\x1e,
    \x85 and U+2028/2029, which would forge hunk boundaries and shift line numbers."""
    parts = text.split("\n")
    out = [p + "\n" for p in parts[:-1]]
    if parts[-1]:
        out.append(parts[-1])
    return out


def parse(diff: bytes) -> list[FileDiff]:
    text = diff.decode("utf-8", "surrogateescape")
    files: list[FileDiff] = []
    header: list[str] | None = None
    hunks: list[Hunk] = []
    cur: list[str] | None = None  # lines of the current hunk

    def close_hunk():
        nonlocal cur
        if cur is not None:
            m = _HUNK_RE.match(cur[0])
            hunks.append(Hunk(
                index=len(hunks) + 1, header=cur[0].rstrip("\n"),
                old_start=int(m.group(1)), old_len=int(m.group(2) or 1),
                new_start=int(m.group(3)), new_len=int(m.group(4) or 1),
                text="".join(cur)))
            cur = None

    def close_file():
        nonlocal header, hunks
        close_hunk()
        if header is not None:
            files.append(_finish(header, hunks))
        header, hunks = None, []

    for line in split_lines(text):
        if line.startswith("diff --git "):
            close_file()
            header = [line]
        elif header is None:
            continue  # preamble outside any file
        elif _HUNK_RE.match(line):
            close_hunk()
            cur = [line]
        elif cur is not None:
            cur.append(line)
        else:
            header.append(line)
    close_file()
    return files


def render(files: list[FileDiff], selection: dict[str, list[int] | Literal["all"]]) -> str:
    """Patch text containing only the selected files/hunks, in the original file order."""
    out: list[str] = []
    for f in files:
        sel = selection.get(f.path)
        if sel is None:
            continue
        out.append(f.header)
        wanted = set(range(1, len(f.hunks) + 1)) if sel == "all" else set(sel)
        out.extend(h.text for h in f.hunks if h.index in wanted)
    return "".join(out)


def hunk_hash(h: Hunk) -> str:
    body = [ln.rstrip("\n") for ln in split_lines(h.text)[1:]]
    norm = "\n".join(line.rstrip() for line in body)
    return hashlib.sha256(norm.encode("utf-8", "surrogateescape")).hexdigest()


def patch_id(patch: str) -> str:
    """`git patch-id --stable` of a patch; empty string for an empty patch."""
    if not patch:
        return ""
    out = run_git(["patch-id", "--stable"], input=patch.encode("utf-8", "surrogateescape")).decode().split()
    return out[0] if out else ""
