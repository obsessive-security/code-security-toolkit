# Code Security Toolkit — Open-Source Code Vulnerability Dataset & Extraction Tools

An open-source **code security toolkit** and **code vulnerability dataset** pipeline for training and evaluating AI code security review and vulnerability detection models.
The project builds a curated, multi-granularity corpus of real-world vulnerable and fixed open-source code — starting with **Java and Kotlin** (via OSV Maven in v0.1) and expanding across additional languages, ecosystems, vulnerability datasets, and security tools.

- **Dataset on Hugging Face:** [NordCoderd/code-security-dataset](https://huggingface.co/datasets/NordCoderd/code-security-dataset)
- **GitHub Repository:** [obsessive-security/code-security-toolkit](https://github.com/obsessive-security/code-security-toolkit)
- **Author:** Dmitry Protsenko ([protsenko.dev](https://protsenko.dev))

## What the Dataset Provides

Each confirmed vulnerability fix is extracted at three consistent granularities — **file**, **method**, and **diff hunk** — paired with sanitized problem descriptions, canonical vulnerability classes, CWE identifiers, detectability labels, and per-file upstream SPDX licenses.

### v0.1 Snapshot (Partial — Java & Kotlin / OSV Maven)

The initial v0.1 release covers **1,268 processed advisories** (17.3% of 7,322 OSV Maven records snapshotted in December 2026) and serves as the foundation before scaling to full Maven coverage, additional ecosystems, and more vulnerability datasets.

| Metric | Count |
|---|---:|
| Confirmed code fixes (`status=fixed`) | 963 advisories (1,552 fix commits/ranges) |
| Selected file pairs | 3,910 (across 452 repositories) |
| Extracted Java/Kotlin method pairs | 8,864 |
| Selected diff hunks | 9,787 |
| Exact SPDX license coverage (files) | 97.8% (3,825 / 3,910 files; 378 verbatim license texts) |
| Cross-model audit agreement (500-advisory pilot) | 75.4% OK (377 / 500) |

### Roadmap

- Finish judging and materializing the remaining OSV Maven advisories (Java and Kotlin).
- Expand Kotlin vulnerability coverage beyond Maven OSV.
- Add more ecosystems and languages (such as PyPI, npm, Go, and Rust) and additional open-source vulnerability datasets and analysis tools.

## Pipeline Overview

The current extraction tool (`osvtool`) combines deterministic fix discovery over local partial git clones with a read-only LLM judge that verifies each fix, isolates security-relevant hunks, and rebuilds clean fixed snapshots without unrelated refactors or test noise.

```
osvtool dump                (Stage 1) Download OSV ecosystem all.zip -> workspace/dataset/<ecosystem>/<id>/osv.json
     │
     ▼
osvtool build-repo-map      Learn package -> repo mappings & canonicalize moved/forked repos
osvtool run --only-clone    Clone bare blobless mirrors (--filter=blob:none) into workspace/repos/
osvtool resolve             (Stage 2a) Discover candidates via 8 strategies -> candidates.json
     │
     ▼
osvtool run                 (Stage 2b) Read-only LLM judge (claude -> agy -> codex)
  └─ osvtool/review/prompts/ANALYZE.md       using bounded `osvtool inspect` commands -> decision.json
     │
     ▼
osvtool materialize         (Stage 2c) Apply selected hunks, extract tree-sitter methods,
                              compute patch/hunk hashes -> code/ + manifest.json
     │
     ▼
osvtool licenses            Resolve per-file upstream SPDX licenses & store verbatim texts
osvtool export-hf           Export sanitized, flat Parquet / JSONL.gz tables for Hugging Face
```

### Fix-Discovery Strategies (`osvtool resolve`)

OSV Maven records contain zero structured `FIX` references and zero `GIT` ranges, so `osvtool resolve` recovers candidate fixes using an ordered waterfall.

1. Direct commit URLs in references (GitHub, GitLab, Bitbucket, Gitee, Apache gitbox/git-wip, googlesource, cgit) plus optional `extra_refs.json` links (SAP Project KB, NVD).
2. Apache SVN revision mapping (`git-svn-id`).
3. Jenkins `N.vHASH` fixed version strings.
4. PR / MR refs resolved to merge or squash commits.
5. Compare URL ranges (`A...B`).
6. `git log --grep` for GHSA, CVE, `SECURITY-NNNN`, Jira, and issue keys.
7. Version-to-tag diffing across affected version lines, plus commit-log filtering inside large release ranges (`tag_log`).

### Key Properties

- **Rebuilt fixed snapshots:** When a fix commit mixes security changes with unrelated edits, the judge selects only the security hunks, and `osvtool materialize` applies only those hunks onto the vulnerable file so file, method, and hunk granularities stay consistent (while preserving the untouched upstream file as `fixed_upstream`).
- **Tree-sitter method extraction:** Extracts enclosing Java and Kotlin methods and constructors overlapping selected hunks, matched by signature (`<fqcn>#<name>(<param types>)`) with `side_status` (`modified`, `added`, or `removed`).
- **Prompt-injection hardening:** Advisory text, commit messages, and source files are treated as untrusted data, network git calls run inside a minimal read-only Chainguard git container (`OSVTOOL_GIT_SANDBOX=docker`), and judges run read-only with allowlisted `osvtool inspect` subcommands.
- **No answer leakage:** `problem_text` is rewritten by the judge to strip fixed versions, patch URLs, and workaround sections, while raw `osv.json` `details` remain available separately for provenance.
- **Upstream license tracking:** `osvtool licenses` resolves the nearest upstream license file or `pom.xml` declaration per changed file and stores verbatim license texts for attribution.

See the [comparison of six advisory and fix datasets](researches/datasources-comparison/README.md) for coverage, evidence and limitations.

## Installation

Requires Python 3.10+ and `git` (plus Docker if using the default `OSVTOOL_GIT_SANDBOX=docker` mode).

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
# Optional: enable Parquet output in export-hf
pip install -e ".[export]"
```

## Usage

Run these commands from the repository root. The [local workspace](workspace/README.md) holds downloads, Git mirrors, run logs, exports and package metadata. Explicit path options override the defaults.

### 1. Download advisories

```bash
osvtool dump --ecosystem Maven
```

### 2. Resolve candidates and run Stage 2

```bash
osvtool build-repo-map
osvtool run --only-resolve
osvtool run --workers 4 --judges claude,agy,codex
```

### 3. Resolve upstream licenses and export for Hugging Face

```bash
osvtool licenses --workers 8
osvtool export-hf
```

`osvtool export-hf` writes six flat, Windows-safe tables (`advisories`, `files`, `methods`, `hunks`, `licenses`, `prompts`) in Parquet (when `pyarrow` is installed) or `jsonl.gz` (natively supported by Hugging Face `datasets`).
It strips local filesystem paths, normalizes free-text `vuln_class` labels into a 28-class canonical taxonomy (preserving `vuln_class_raw`), and attaches `duplicate_group` IDs so consumers can build leak-free train/test splits.

## Testing

```bash
pytest
```

## Repository Layout

- `osvtool/` — CLI registration, pipeline runner and shared JSON utilities
- `osvtool/repositories/` — Git access, repository names, URL parsing and package mappings
- `osvtool/resolution/` — repository cloning, version matching and fix candidates
- `osvtool/review/` — inspection, decision validation, judges, quotas and reports
- `osvtool/extraction/` — file classification, diffs, methods and materialization
- `osvtool/dataset/` — OSV downloads, licensing, taxonomy and dataset export
- `osvtool/schemas/` — JSON Schemas for `decision.json` and `manifest.json`
- `osvtool/review/prompts/ANALYZE.md` — versioned judge prompt
- `researches/` — dataset comparisons and validation reports
- `tests/` — mirrors the package layout, with shared fixtures in `conftest.py` and runner and workspace tests at the top level

## Licensing

### Code (`code-security-toolkit` / `osvtool`) — Dual License (AGPL-3.0-or-later / Commercial)

Copyright (C) 2026 Dmitry Protsenko ([protsenko.dev](https://protsenko.dev)).

- **Open-Source License:** The toolkit code is licensed under the **GNU Affero General Public License v3.0 or later** (`AGPL-3.0-or-later`), see [LICENSE](LICENSE) for the full text.
- If you modify this software or run a modified version as a network service, you must make the corresponding source code available under AGPL-3.0.
- **Commercial License:** If you wish to use this toolkit in proprietary or commercial products or services without the copyleft obligations of AGPL-3.0, a commercial license is available upon request at `tech@protsenko.dev`.

### Dataset Exports (`NordCoderd/code-security-dataset`)

Dataset exports combine three licensing layers.

- **Curated annotations, `problem_text`, canonical labels, hunk selections, and dataset packaging:** Licensed under **CC-BY-NC-SA-4.0** (Attribution-NonCommercial-ShareAlike 4.0 International); contact `tech@protsenko.dev` for a commercial license.
- **Upstream source code, methods, and diffs:** Remain under each repository's original license, recorded per row in `license_spdx` with verbatim texts preserved in the `licenses` table.
- **OSV / GHSA advisory metadata:** Sourced from [OSV.dev](https://osv.dev) under **CC-BY-4.0**.
