"""Java/Kotlin method extraction with tree-sitter.

Only named methods and constructors of named classes are returned. Method bodies are never
descended into, so lambdas, anonymous classes (Java `new X() {...}`, Kotlin `object : X {...}`)
and local classes/functions count as part of their enclosing method.
"""
from __future__ import annotations

import hashlib
import posixpath
import re
import threading
from dataclasses import dataclass
from functools import lru_cache
from typing import Literal

import tree_sitter as ts
import tree_sitter_java
import tree_sitter_kotlin

_WS = re.compile(r"\s+")


@dataclass
class Method:
    signature: str  # "<fqcn>#<name>(<params>)"
    cls: str
    start_line: int  # 1-based inclusive
    end_line: int
    text: str


_LOCAL = threading.local()


@lru_cache(maxsize=None)
def _language(lang: str) -> ts.Language:
    mod = tree_sitter_java if lang == "java" else tree_sitter_kotlin
    return ts.Language(mod.language())


def _parser(lang: str) -> ts.Parser:
    """One parser per thread: a tree-sitter Parser is not safe to share (runner --workers > 1)."""
    cache = getattr(_LOCAL, "parsers", None)
    if cache is None:
        cache = _LOCAL.parsers = {}
    if lang not in cache:
        cache[lang] = ts.Parser(_language(lang))
    return cache[lang]


def _txt(node) -> str:
    return _WS.sub(" ", node.text.decode("utf-8", "replace")).strip()


def _method(node, cls: str, name: str, params: list[str]) -> Method:
    sig = f"{cls}#{name}({', '.join(params)})" if cls else f"{name}({', '.join(params)})"
    return Method(sig, cls, node.start_point[0] + 1, node.end_point[0] + 1,
                  node.text.decode("utf-8", "surrogateescape"))


def _join(package: str, classes: list[str]) -> str:
    inner = "$".join(classes)
    return f"{package}.{inner}" if package and inner else (inner or package)


# ---------------------------------------------------------------- Java

_J_CLASS = {"class_declaration", "interface_declaration", "enum_declaration",
            "record_declaration", "annotation_type_declaration"}
_J_CLASS_KEYWORDS = {"class", "interface", "enum", "record"}
_J_METHOD = {"method_declaration", "constructor_declaration", "compact_constructor_declaration"}
_J_SKIP = {"object_creation_expression", "lambda_expression", "block", "constructor_body",
           "enum_constant"}  # enum constant bodies behave like anonymous classes


def _java_params(node) -> list[str]:
    params = node.child_by_field_name("parameters")
    out = []
    if params is None:
        return out
    for p in params.named_children:
        if p.type == "formal_parameter":
            t = p.child_by_field_name("type")
            out.append(_txt(t) if t else "?")
        elif p.type == "spread_parameter":
            t = next((c for c in p.named_children if c.type not in ("modifiers", "variable_declarator")), None)
            out.append((_txt(t) if t else "?") + "...")
    return out


def _java(root) -> list[Method]:
    pkg = ""
    for c in root.named_children:
        if c.type == "package_declaration":
            name = next((n for n in c.named_children if n.type in ("scoped_identifier", "identifier")), None)
            pkg = _txt(name) if name else ""
    out: list[Method] = []

    def visit(node, classes: list[str]):
        recovered = list(classes)
        kids = node.children
        for i, c in enumerate(kids):
            # error recovery: `class X {` tokens directly inside an ERROR node open a class
            if node.type == "ERROR" and c.type in _J_CLASS_KEYWORDS and i + 1 < len(kids) \
                    and kids[i + 1].type == "identifier":
                recovered = classes + [_txt(kids[i + 1])]
                continue
            if c.type in _J_CLASS:
                name = c.child_by_field_name("name")
                visit(c, recovered + [_txt(name) if name else "?"])
            elif c.type in _J_METHOD:
                if c.type == "method_declaration":
                    nm = c.child_by_field_name("name")
                    mname = _txt(nm) if nm else "?"
                else:
                    mname = "<init>"
                out.append(_method(c, _join(pkg, recovered), mname, _java_params(c)))
            elif c.type in _J_SKIP:
                continue
            else:
                visit(c, recovered)

    visit(root, [])
    return out


# ---------------------------------------------------------------- Kotlin

_K_CLASS = {"class_declaration", "object_declaration", "companion_object"}
_K_SKIP = {"function_body", "object_literal", "lambda_literal", "anonymous_initializer",
           "property_declaration", "block"}
_K_TYPES = {"user_type", "nullable_type", "function_type", "parenthesized_type", "type"}


def _kotlin_params(node) -> list[str]:
    params = next((c for c in node.named_children if c.type == "function_value_parameters"), None)
    out = []
    if params is None:
        return out
    for p in params.named_children:
        if p.type != "parameter":
            continue
        text = _txt(p)
        out.append(text.split(":", 1)[1].strip() if ":" in text else "?")
    return out


def _kotlin_fun_name(node) -> str:
    name = node.child_by_field_name("name")
    receiver = None
    for c in node.named_children:
        if name is not None and c.start_byte >= name.start_byte:
            break
        if c.type in _K_TYPES:
            receiver = c
    base = _txt(name) if name else "?"
    return f"{_txt(receiver)}.{base}" if receiver is not None else base


def _kotlin(root, filename: str | None) -> list[Method]:
    pkg = ""
    for c in root.named_children:
        if c.type == "package_header":
            q = next((n for n in c.named_children if n.type in ("qualified_identifier", "identifier")), None)
            pkg = _txt(q) if q else ""
    stem = posixpath.splitext(posixpath.basename(filename or "File.kt"))[0] or "File"
    file_cls = stem[:1].upper() + stem[1:] + "Kt"
    out: list[Method] = []

    def class_name(c) -> str:
        name = c.child_by_field_name("name")
        if name is None:
            name = next((n for n in c.named_children if n.type in ("identifier", "type_identifier")), None)
        if name is not None:
            return _txt(name)
        return "Companion" if c.type == "companion_object" else "?"

    def visit(node, classes: list[str]):
        for c in node.children:
            if c.type in _K_CLASS:
                visit(c, classes + [class_name(c)])
            elif c.type == "function_declaration":
                cls = _join(pkg, classes) if classes else _join(pkg, [file_cls])
                out.append(_method(c, cls, _kotlin_fun_name(c), _kotlin_params(c)))
            elif c.type == "secondary_constructor":
                out.append(_method(c, _join(pkg, classes), "<init>", _kotlin_params(c)))
            elif c.type in _K_SKIP:
                continue
            else:
                visit(c, classes)

    visit(root, [])
    return out


# ---------------------------------------------------------------- API

def extract(source: bytes, lang: Literal["java", "kotlin"], filename: str | None = None) -> list[Method]:
    """Methods and constructors in source order. `filename` names Kotlin top-level functions'
    class (`Utils.kt` -> `UtilsKt`); default `FileKt`."""
    tree = _parser(lang).parse(source)
    return _java(tree.root_node) if lang == "java" else _kotlin(tree.root_node, filename)


def overlapping(methods: list[Method], ranges: list[tuple[int, int]]) -> list[Method]:
    out = []
    for m in methods:
        for a, b in ranges:
            lo, hi = min(a, b), max(a, b)
            if m.start_line <= hi and lo <= m.end_line:
                out.append(m)
                break
    return out


def safe_filename(signature: str, lang: str) -> str:
    ext = ".kt" if lang == "kotlin" else ".java"
    name = signature.replace("/", "_").replace("\0", "_")
    if len((name + ext).encode("utf-8", "surrogateescape")) <= 200:
        return name + ext
    digest = hashlib.sha1(signature.encode("utf-8", "surrogateescape")).hexdigest()[:8]
    cut = name.encode("utf-8", "surrogateescape")[:180].decode("utf-8", "ignore")
    return f"{cut}~{digest}{ext}"
