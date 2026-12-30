"""File classification: kind (for stats/selection) and language."""
from __future__ import annotations

import posixpath

_LANG = {
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".scala": "scala",
    ".groovy": "groovy", ".clj": "clojure", ".js": "js", ".rb": "ruby",
    ".c": "c", ".h": "c", ".cpp": "c",
}
_VIEW_EXT = {".jelly", ".jsp", ".html", ".vm", ".ftl", ".xhtml"}
_CONFIG_EXT = {".xml", ".properties", ".yml", ".yaml"}
_WEB_DIRS = {"webapp", "web", "webroot", "static", "resources", "public"}
_TEST_DIR_PAIRS = (("src", "test"), ("src", "it"))


def _norm(path: str) -> list[str]:
    return [p for p in path.replace("\\", "/").split("/") if p]


def language(path: str) -> str:
    return _LANG.get(posixpath.splitext(path)[1].lower(), "other")


def is_test(path: str) -> bool:
    parts = _norm(path)
    if not parts:
        return False
    if "test" in parts[:-1]:
        return True
    for a, b in zip(parts, parts[1:]):
        if (a, b) in _TEST_DIR_PAIRS:
            return True
    stem, ext = posixpath.splitext(parts[-1])
    return ext in (".java", ".kt") and (stem.endswith("Test") or stem.endswith("Tests"))


def file_kind(path: str) -> str:
    if is_test(path):
        return "test"
    parts = _norm(path)
    name = parts[-1] if parts else ""
    ext = posixpath.splitext(name)[1].lower()
    if name == "pom.xml" or name.startswith("build.gradle") or name.endswith(".gradle.kts"):
        return "build"
    if ext == ".java":
        return "java"
    if ext == ".kt":
        return "kotlin"
    if ext in _VIEW_EXT:
        return "view"
    if ext == ".js" and _WEB_DIRS.intersection(parts[:-1]):
        return "view"
    if ext in _CONFIG_EXT:
        return "config"
    return "other"
