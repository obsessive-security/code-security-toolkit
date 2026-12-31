---
license: other
license_name: cc-by-4.0-annotations-plus-upstream-licenses
license_link: https://github.com/obsessive-security/code-security-toolkit/blob/main/LICENSE-DATA.md
language:
  - en
  - code
task_categories:
  - text-classification
  - token-classification
  - text-generation
tags:
  - code-security
  - code-vulnerability-dataset
  - vulnerability-dataset
  - vulnerability-detection
  - code-review
  - security
  - cve
  - cwe
  - osv
  - java
  - kotlin
  - jvm
  - maven
  - cc-by-4.0
size_categories:
  - {{size_category}}
configs:
  - config_name: advisories
    data_files:
      - split: full
        path: data/advisories/full-*.{{ext}}
  - config_name: files
    data_files:
      - split: full
        path: data/files/full-*.{{ext}}
  - config_name: methods
    data_files:
      - split: full
        path: data/methods/full-*.{{ext}}
  - config_name: hunks
    data_files:
      - split: full
        path: data/hunks/full-*.{{ext}}
  - config_name: licenses
    data_files:
      - split: full
        path: data/licenses/full-*.{{ext}}
  - config_name: prompts
    data_files:
      - split: full
        path: data/prompts/full-*.{{ext}}
---

# Code Security Dataset ({{release_label}})

Curated vulnerable and fixed open-source code pairs at **file**, **method**, and **diff hunk** granularities for training and evaluating AI code security review and vulnerability detection models.
Covers **Java and Kotlin** vulnerabilities from [OSV](https://osv.dev) Maven and expands to additional languages, ecosystems, and vulnerability sources in future releases.

- **Toolkit & Source Repository:** [obsessive-security/code-security-toolkit](https://github.com/obsessive-security/code-security-toolkit)
- **Data License & Attribution Matrix:** [LICENSE-DATA.md](LICENSE-DATA.md) (`CC-BY-4.0` for original annotations and mappings; upstream terms preserved for third-party code and advisory text)
- **Author:** Dmitry Protsenko ([protsenko.dev](https://protsenko.dev))

> **Release Snapshot ({{release_label}}):** Covers **{{processed_count}} of {{advisories_total}}** OSV Maven advisories ({{processed_pct}}%): **{{fixed_count}} confirmed fixes**, **{{files_count}} file pairs**, **{{methods_count}} Java/Kotlin method pairs**, and **{{hunks_count}} diff hunks** across **{{repos_count}} repositories**.
> {{pending_note}}

## Structure

Load any table by config name (`split="full"`).

```python
from datasets import load_dataset

methods = load_dataset("obsessive-security/code-security-dataset", "methods", split="full")
files = load_dataset("obsessive-security/code-security-dataset", "files", split="full")
advisories = load_dataset("obsessive-security/code-security-dataset", "advisories", split="full")
```

| Config | Rows | Contents |
|---|---:|---|
| `advisories` | {{advisories_total}} | One row per advisory ({{processed_count}} processed, {{pending_count}} pending): CWEs, canonical and raw `vuln_class`, sanitized `problem_text`, `repo_licenses`, `duplicate_group`, and judge provenance. |
| `files` | {{files_count}} | One row per changed production file in a confirmed fix: `vulnerable_code`, rebuilt `fixed_code` (selected hunks only), `fixed_upstream_code`, `diff_text`, `language`, `file_kind`, `license_spdx`, and `duplicate_group`. |
| `methods` | {{methods_count}} | Tree-sitter Java/Kotlin methods and constructors overlapping selected hunks, paired by signature (`<fqcn>#<name>(<param types>)`) with `side_status` (`modified`, `added`, `removed`). |
| `hunks` | {{hunks_count}} | One row per selected diff hunk with unified diff text, line ranges, normalized `hunk_hash`, and overlapping method signatures. |
| `licenses` | {{licenses_count}} | Verbatim upstream license texts keyed by git `blob_sha`. |
| `prompts` | {{prompts_count}} | Exact judge prompts keyed by `prompt_hash`. |

## Construction & Quality

Built with [obsessive-security/code-security-toolkit](https://github.com/obsessive-security/code-security-toolkit).

1. **Candidate discovery (`osvtool resolve`):** Recovers fixes from advisory links, SAP Project KB and NVD refs (`link_source`), Apache SVN revisions, Jenkins `vHASH` versions, PR merges, compare ranges, `git log --grep`, and tag diffs over local blobless clones.
2. **Read-only LLM judge (`ANALYZE.md`):** Reviews advisory text and diffs through bounded `osvtool inspect` calls, drops tests and unrelated hunks, assigns `cwe_primary`, `vuln_class`, and `detectability`, and writes a sanitized `problem_text`.
3. **Materialization (`osvtool materialize`):** Applies only selected hunks onto the vulnerable file so file, method, and hunk views align, and checks rebuilt files for unresolved symbols.
4. **Canonical taxonomy:** Maps free-text `vuln_class_raw` values into 28 canonical classes while preserving `vuln_class_raw`.

Treat the dataset as high-signal curated silver data rather than flawless gold labels.

## Statistics ({{release_label}})

**Processed statuses ({{processed_count}}):** {{status_line}} (`pending`: {{pending_count}}).

### Top Canonical Classes ({{fixed_count}} Fixed Advisories)

{{vuln_class_table}}

### Upstream File Licenses ({{files_count}} Files)

Exact SPDX coverage is **{{exact_spdx_pct}}%** (`{{exact_spdx_count}} / {{files_count}}` files; {{licenses_count}} verbatim license texts; `NOASSERTION`: {{noassertion_count}} files published as links and identifiers only with source code omitted).

{{license_table}}

## Splitting & Leakage Guidance

Published without a predefined train/test split (`split="full"`).

1. **Group by `duplicate_group` and `repo`:** Never split shared `duplicate_group` IDs ({{dup_clusters}} multi-advisory clusters), repositories, or backports across train and test.
2. **Split temporally by `commit_date` (or `cve_year`):** Avoid OSV `published` dates, which reflect GitHub's 2022 backfill.
3. **Use `problem_text` in prompts:** Raw `details` often leak fixed versions, commit URLs, and patched classes.

## Licensing & Attribution

This is a **mixed-license bundle**; see [LICENSE-DATA.md](LICENSE-DATA.md) for the full field-by-field table, release boundary, and attribution example.

- **Original annotations, labels, vulnerability-to-commit mappings, selection and arrangement, prompts, and packaging:** Licensed under **CC-BY-4.0** (https://creativecommons.org/licenses/by/4.0/), Copyright (C) 2026 Dmitry Protsenko ([protsenko.dev](https://protsenko.dev)). Commercial and non-commercial reuse are permitted with attribution.
- **Upstream source code, methods, diffs, and commit messages:** Excluded from `CC-BY-4.0` and governed by each repository's upstream license (`license_spdx`, with verbatim notices preserved in `licenses`). Where upstream redistribution rights are unclear (`NOASSERTION`), verify upstream terms before redistribution or use repository links and commit identifiers only.
- **Upstream advisory metadata (`summary`, `details`, `aliases`, `cwe_ids`, `severity`):** Sourced via [OSV.dev](https://osv.dev) with source-specific upstream terms across GitHub Security Advisories (`GHSA-*`), Gradle Security Advisories (`GRADLE-*`), OpenSSF Malicious Packages (`MAL-*`), and originating CVE/NVD/CNA records.
- **Toolkit software (`osvtool`):** Dual-licensed under **AGPL-3.0-or-later** and commercial license in [obsessive-security/code-security-toolkit](https://github.com/obsessive-security/code-security-toolkit).
