# Code Security Toolkit

Open-source vulnerability extraction tools and dataset pipeline for AI code security review and vulnerability detection.
Builds paired vulnerable and fixed code at file, method, and diff hunk granularities.
The first full Maven snapshot pairs selected security fixes with their vulnerable revisions and extracts Java and Kotlin methods.

- **Dataset:** [obsessive-security/code-security-dataset](https://huggingface.co/datasets/obsessive-security/code-security-dataset)
- **Repository:** [obsessive-security/code-security-toolkit](https://github.com/obsessive-security/code-security-toolkit)
- **Author:** Dmitry Protsenko ([protsenko.dev](https://protsenko.dev))

## [Dataset v1.0.0](https://huggingface.co/datasets/obsessive-security/code-security-dataset/tree/v1.0.0)

The pipeline processed all **7,461 advisories** in the December 2026 OSV Maven snapshot, up from 4,108 in v0.2.1.
It identified fixes for **5,630 advisories** across **1,246 repositories**. A single advisory can have several fixes, including backports.

| Release contents | Count |
|---|---:|
| Fix records (commits or ranges) | 10,271 |
| File pairs | 27,447 |
| Java/Kotlin method rows | 63,315 |
| Diff hunks | 69,724 |
| File pairs with an identified license | 27,103 (98.75%) |
| Upstream license texts | 1,175 |

The remaining 344 file pairs retain metadata, with code and diff fields set to null. License labels include project-specific `LicenseRef` values.
The [dataset card](https://huggingface.co/datasets/obsessive-security/code-security-dataset/blob/v1.0.0/README.md) lists all outcomes, including three failed judge runs and 242 ambiguous advisories.

### Load the release

```python
from datasets import load_dataset

methods = load_dataset(
    "obsessive-security/code-security-dataset", "methods", split="full", revision="v1.0.0"
)
```

All six tables use the `full` split. For evaluation, keep duplicate groups, repositories and backports together.
The [six-source comparison](researches/datasources-comparison/README.md) covers an earlier snapshot.

## Pipeline

`osvtool` pairs deterministic fix discovery over local blobless git mirrors with a read-only LLM judge that verifies fixes, drops unrelated edits and tests, and rebuilds clean fixed files.

```
osvtool dump              Download OSV advisories -> workspace/dataset/<ecosystem>/<id>/osv.json
osvtool build-repo-map    Map packages to canonical git repositories
osvtool run --only-clone  Clone bare blobless mirrors (--filter=blob:none) into workspace/repos/
osvtool resolve           Find candidate fixes via 7 waterfall strategies -> candidates.json
osvtool run               Judge diffs read-only (osvtool/review/prompts/ANALYZE.md) -> decision.json
osvtool materialize       Apply selected hunks, extract tree-sitter methods -> code/ + manifest.json
osvtool licenses          Resolve upstream SPDX licenses and store verbatim texts
osvtool export-hf         Export six flat Parquet / JSONL.gz tables for Hugging Face
```

### How It Works

- **Candidate discovery (`osvtool resolve`):** Recovers fixes from commit URLs (plus optional SAP Project KB / NVD links), Apache `git-svn-id`, Jenkins `N.vHASH` tags, PR/MR merge commits, compare ranges, `git log --grep` issue keys, and version-tag diffs.
- **Clean fixed snapshots:** Applies only judge-selected security hunks onto the vulnerable file so file, method, and hunk views match (keeping the untouched upstream file as `fixed_upstream`).
- **Tree-sitter methods:** Extracts enclosing Java and Kotlin methods overlapping selected hunks, paired by signature (`<fqcn>#<name>(<param types>)`).
- **Hardened execution:** Treats all advisory and repo content as untrusted data, runs network git inside a read-only Chainguard container (`OSVTOOL_GIT_SANDBOX=docker`), and restricts judges to allowlisted `osvtool inspect` views.
- **Leakage controls:** Strips fixed versions, patch URLs, and workarounds from `problem_text`; normalizes `vuln_class` into 28 canonical classes; attaches `duplicate_group` IDs to help group related examples during splitting.
- **License provenance:** Resolves the nearest upstream license file or `pom.xml` declaration per changed file, checks source headers when needed, and preserves verbatim license texts.

## Setup & Usage

Requires Python 3.10+, `git`, and Docker (for default `OSVTOOL_GIT_SANDBOX=docker`).

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pip install -e ".[export]"  # optional: Parquet output in export-hf
```

Run commands from the repository root; downloads, git mirrors, runs, and exports live in [workspace/](workspace/README.md).

```bash
osvtool dump --ecosystem Maven
osvtool build-repo-map
osvtool run --only-resolve
osvtool run --workers 4 --judges claude,agy,codex
osvtool licenses --workers 8
osvtool export-hf --format jsonl.gz --out workspace/export/hf-v1.0.0 --release-version v1.0.0
pytest
```

`osvtool export-hf` writes six flat, path-stripped tables (`advisories`, `files`, `methods`, `hunks`, `licenses`, `prompts`) in Parquet or `jsonl.gz`.

## Layout

- `osvtool/`: CLI entry point, runner, paths, and JSON helpers.
- `osvtool/repositories/`: Git access, canonical repo names, URL parsing, and repo maps.
- `osvtool/resolution/`: Blobless cloning, version matching, and candidate discovery.
- `osvtool/review/`: Read-only inspection, schema validation, judges, quotas, reports, and `prompts/ANALYZE.md`.
- `osvtool/extraction/`: File classification, diffs, tree-sitter methods, and materialization.
- `osvtool/dataset/`: OSV dumps, SPDX licensing, taxonomy, and Hugging Face export.
- `osvtool/schemas/`: JSON Schemas for `decision.json` and `manifest.json`.
- `researches/`: Multi-source dataset comparison and validation reports.
- `tests/`: Mirrors `osvtool/` with shared fixtures in `conftest.py`.

## Licensing

### Code (`osvtool`)

Dual-licensed under **AGPL-3.0-or-later** ([LICENSE](LICENSE)) and a commercial license, Copyright (C) 2026 Dmitry Protsenko ([protsenko.dev](https://protsenko.dev)).
Modified versions and network services must disclose source under AGPL-3.0; contact `tech@protsenko.dev` for a commercial license.

### Data, Documentation, and Research Reports (`obsessive-security/code-security-dataset`)

Starting with v0.2.1, original project-controlled annotations, vulnerability-to-commit mappings, selection and arrangement, documentation, and research reports are licensed under **CC-BY-4.0** (https://creativecommons.org/licenses/by/4.0/), allowing commercial and non-commercial reuse with attribution.
See [LICENSE-DATA.md](LICENSE-DATA.md) for covered fields, exclusions, the v0.1/v0.2 historical release boundary, and attribution examples.

- **Original annotations, labels, mappings, prompts, docs, and `researches/` reports:** **CC-BY-4.0** (no commercial permission required; attribution required).
- **Upstream source code, methods, diffs, and commit messages:** Excluded from `CC-BY-4.0`; governed by each repository's original license (`license_spdx`, verbatim texts in `licenses`), with code and diffs omitted for `NOASSERTION` rows.
- **Upstream advisory metadata (`summary`, `details`, `aliases`, `cwe_ids`, `severity`):** Sourced via [OSV.dev](https://osv.dev) under source-specific upstream terms (GitHub Security Advisories, Gradle Security Advisories, OpenSSF Malicious Packages, and originating CVE/NVD/CNA records).
