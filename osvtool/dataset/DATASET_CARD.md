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

Study how maintainers fixed security issues in open-source projects from the [OSV](https://osv.dev) Maven ecosystem. Start with an advisory, inspect the changed files, or compare the affected Java and Kotlin methods before and after the selected edits.

The pipeline processed **{{processed_count}} of {{advisories_total}} advisories** ({{processed_pct}}%) and identified fixes for **{{fixed_count}} advisories** across **{{repos_count}} repositories**. {{pending_note}}

The three code tables include **{{files_count}} file pairs**, **{{methods_count}} method rows** and **{{hunks_count}} diff hunks**. Some edits add or remove a method, so only one side may contain code. For {{noassertion_count}} file pairs with unresolved licenses, the release retains metadata and omits the code and diffs.

- **Toolkit & Source Repository:** [obsessive-security/code-security-toolkit](https://github.com/obsessive-security/code-security-toolkit)
- **Data License & Attribution Matrix:** [LICENSE-DATA.md](LICENSE-DATA.md) (`CC-BY-4.0` for original annotations and mappings; upstream terms preserved for third-party code and advisory text)
- **Author:** Dmitry Protsenko ([protsenko.dev](https://protsenko.dev))

## Load the dataset

Each configuration has a single `full` split. Pin the revision to reproduce this release.

```python
from datasets import load_dataset

repo = "obsessive-security/code-security-dataset"
methods = load_dataset(repo, "methods", split="full", revision="{{release_label}}")
files = load_dataset(repo, "files", split="full", revision="{{release_label}}")
advisories = load_dataset(repo, "advisories", split="full", revision="{{release_label}}")
```

Join `advisories.id` to `advisory_id` in the code tables. Within an advisory, use `fix_id` to distinguish commits and ranges. Match `methods.file` and `hunks.path` to `files.path` within the same fix.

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

The labels are model-assisted and can be wrong. A `fixed` status means the judge identified a fix. It does not certify that the reconstructed code builds or that the patch fully resolves the issue. Review examples before using them as evaluation ground truth.

## Statistics ({{release_label}})

{{status_line}} · `pending` {{pending_count}}

### Top Canonical Classes ({{fixed_count}} Fixed Advisories)

{{vuln_class_table}}

### Upstream File Licenses ({{files_count}} Files)

The resolver assigned license labels to **{{exact_spdx_count}} of {{files_count}} file pairs ({{exact_spdx_pct}}%)**. Labels include SPDX identifiers, expressions and project-specific `LicenseRef` values. Check `license_source` for the evidence used, including upstream files, Maven declarations and source headers. The `licenses` table contains {{licenses_count}} distinct upstream texts.

For `NOASSERTION` rows, the exporter sets `vulnerable_code`, `fixed_code`, `fixed_upstream_code`, `diff_text` and `hunk_text` to null wherever those fields occur.

{{license_table}}

## Splitting & Leakage Guidance

Published without a predefined train/test split (`split="full"`).

1. **Group by `duplicate_group` and `repo`:** Never split shared `duplicate_group` IDs ({{dup_clusters}} multi-advisory clusters), repositories, or backports across train and test.
2. **Split temporally by `commit_date` (or `cve_year`):** Avoid OSV `published` dates, which reflect GitHub's 2022 backfill.
3. **Use `problem_text` in prompts:** Raw `details` often leak fixed versions, commit URLs, and patched classes.

## Licensing & Attribution

This is a **mixed-license bundle**. See [LICENSE-DATA.md](LICENSE-DATA.md) for the full field-by-field table, release boundary, and attribution example.

- **Original annotations, labels, vulnerability-to-commit mappings, selection and arrangement, prompts, and packaging:** Licensed under **CC-BY-4.0** (https://creativecommons.org/licenses/by/4.0/), Copyright (C) 2026 Dmitry Protsenko ([protsenko.dev](https://protsenko.dev)). Commercial and non-commercial reuse are permitted with attribution.
- **Upstream source code, methods, diffs, and commit messages:** Excluded from `CC-BY-4.0` and governed by each repository's upstream license (`license_spdx`, with verbatim notices preserved in `licenses`). Where upstream redistribution rights are unclear (`NOASSERTION`), verify upstream terms before redistribution or use repository links and commit identifiers only.
- **Upstream advisory metadata (`summary`, `details`, `aliases`, `cwe_ids`, `severity`):** Sourced via [OSV.dev](https://osv.dev) with source-specific upstream terms across GitHub Security Advisories (`GHSA-*`), Gradle Security Advisories (`GRADLE-*`), OpenSSF Malicious Packages (`MAL-*`), and originating CVE/NVD/CNA records.
- **Toolkit software (`osvtool`):** Dual-licensed under **AGPL-3.0-or-later** and commercial license in [obsessive-security/code-security-toolkit](https://github.com/obsessive-security/code-security-toolkit).
