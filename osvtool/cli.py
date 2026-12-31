from __future__ import annotations

import argparse
import importlib
import sys

# Modules that register subcommands via add_cli(subparsers); imported lazily to keep startup cheap.
COMMAND_MODULES = [
    "osvtool.dataset.dump",
    "osvtool.repositories.repomap",
    "osvtool.resolution.resolve",
    "osvtool.review.inspect_cmd",
    "osvtool.review.decision",
    "osvtool.extraction.materialize",
    "osvtool.runner",
    "osvtool.review.report",
    "osvtool.dataset.licenses",
    "osvtool.dataset.export_hf",
    "osvtool.review.codex_quota",
]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="osvtool", description="OSV fix extraction tool")
    sub = p.add_subparsers(dest="command", metavar="COMMAND")
    for name in COMMAND_MODULES:
        importlib.import_module(name).add_cli(sub)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    func = getattr(args, "func", None)
    if func is None:
        parser.print_help(sys.stderr)
        return 2
    return int(func(args) or 0)


if __name__ == "__main__":
    sys.exit(main())
