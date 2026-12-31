from pathlib import Path

from osvtool.cli import build_parser
from osvtool.repositories.gitrepo import repos_root


def test_workspace_defaults(monkeypatch):
    monkeypatch.delenv("OSVTOOL_REPOS_DIR", raising=False)
    parse = build_parser().parse_args
    run = parse(["run"])
    export = parse(["export-hf"])
    assert parse(["dump"]).out == "workspace/dataset"
    assert run.dataset == export.dataset == "workspace/dataset/Maven"
    assert run.runs_dir == export.runs_dir == "workspace/runs"
    assert Path(run.repos_dir) == repos_root() == Path("workspace/repos")
    assert export.out == "workspace/export/hf-v0.1"
    assert parse(["run", "--dataset", "custom"]).dataset == "custom"
