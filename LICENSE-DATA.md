# Data, Documentation, and Research License (CC BY 4.0)

Copyright (C) 2026 Dmitry Protsenko ([protsenko.dev](https://protsenko.dev)).

## 1. Scope of CC BY 4.0 Coverage

Starting with the next dataset release after v0.2, and for all original repository documentation and research reports going forward, the project releases its original data assets under the **Creative Commons Attribution 4.0 International License (`CC-BY-4.0`)**:

- Human-readable summary: https://creativecommons.org/licenses/by/4.0/
- Full legal code: https://creativecommons.org/licenses/by/4.0/legalcode

Commercial and non-commercial reuse, adaptation, redistribution, and model training are permitted with attribution.
No separate commercial license is required for material covered by `CC-BY-4.0`.

Where the project holds rights, `CC-BY-4.0` covers:

- Original annotations, labels, classifications, and reviewer notes.
- Original vulnerability-to-commit mappings, candidate selection, hunk selection, and database arrangement.
- Original documentation (`README.md`, `LICENSE-DATA.md`, `workspace/README.md`, `osvtool/dataset/DATASET_CARD.md`) and research reports, scripts' output tables, and analyses under `researches/`.
- Original judge prompts (`osvtool/review/prompts/ANALYZE.md` and exported `prompts` table).

This file does **not** change the license of `osvtool` software code.
Software code remains dual-licensed under `AGPL-3.0-or-later` (see [LICENSE](LICENSE)) and a commercial license.

## 2. Release Boundary

- **Historical releases (v0.1 and v0.2):** Previously published under `CC-BY-NC-SA-4.0`; historical release archives and cards (`workspace/export/hf-v0.1/`, `workspace/export/hf-v0.2/`) are preserved as historical records.
- **v0.2.1 onward and current repository docs/research:** Original project-controlled data, annotations, mappings, documentation, and research reports are licensed under `CC-BY-4.0`.

## 3. Field-by-Field Licensing Matrix

Every exported table in `osvtool export-hf` separates project-authored fields (`CC-BY-4.0`) from third-party material that stays under upstream terms.

| Table | Project-controlled fields (`CC-BY-4.0`) | Third-party fields (upstream license applies) |
|---|---|---|
| `advisories` | `processed`, `status`, `problem_text`*, `cwe_primary`, `vuln_class`, `vuln_class_raw`, `project_family`, `detectability`, `incomplete_fix_of`, `code_hints`, `repo`, `repo_source`, `repo_licenses`, `file_kinds_touched`, `languages`, `has_java`, `has_kotlin`, `fix_count`, `file_count`, `method_count`, `duplicate_group`, `duplicate_group_size`, `reason`, `notes`, `pipeline_version`, `prompt_hash`, `judge`, `judge_model`, `judge_cli_version`, `judge_attempts`, `created_at` | `id`, `aliases`, `cve_year`, `packages`, `osv_modified`, `summary`, `details`, `cwe_ids`, `severity`, `cvss_vectors` (upstream advisory sources) |
| `files` | `fix_id`, `fix_dir`, `fix_source`, `link_source`, `repo`, `commit`, `parent`, `range_commit`, `commit_date`, `version_line`, `patch_id`, `path`, `old_path`, `change`, `file_kind`, `language`, `is_test`, `binary`, `symlink`, `rebuilt`, `rebuild_error`, `dropped_hunks`, `contains_unselected_changes`, `unresolved_symbols`, `hunk_count`, `cwe_primary`, `vuln_class`, `vuln_class_raw`, `detectability`, `confidence`, `problem_text`*, `selection_reason`, `project_family`, `license_spdx`, `license_source`, `license_files`, `vulnerable_license_spdx`, `duplicate_group`, `duplicate_group_size` | `advisory_id`, `cwe_ids`, `severity`, `cve_year` (upstream advisory metadata); `commit_message`, `vulnerable_code`, `fixed_code`, `fixed_upstream_code`, `diff_text` (upstream source repository, governed by per-file `license_spdx`) |
| `methods` | `fix_id`, `fix_dir`, `fix_source`, `repo`, `commit`, `parent`, `commit_date`, `file`, `language`, `class_name`, `signature`, `side_status`, `hunk_indices`, `vulnerable_start_line`, `vulnerable_end_line`, `fixed_start_line`, `fixed_end_line`, `cwe_primary`, `vuln_class`, `vuln_class_raw`, `detectability`, `confidence`, `problem_text`*, `project_family`, `license_spdx`, `license_source`, `license_files`, `vulnerable_license_spdx`, `duplicate_group`, `duplicate_group_size` | `advisory_id`, `cwe_ids`, `severity`, `cve_year` (upstream advisory metadata); `vulnerable_code`, `fixed_code` (upstream source repository, governed by per-file `license_spdx`) |
| `hunks` | `fix_id`, `fix_dir`, `fix_source`, `repo`, `commit`, `parent`, `commit_date`, `path`, `old_path`, `language`, `file_kind`, `hunk_index`, `header`, `old_start`, `old_len`, `new_start`, `new_len`, `hunk_hash`, `methods`, `cwe_primary`, `vuln_class`, `vuln_class_raw`, `detectability`, `confidence`, `license_spdx`, `license_source`, `duplicate_group`, `duplicate_group_size` | `advisory_id` (upstream identifier); `hunk_text` (upstream source repository, governed by per-file `license_spdx`) |
| `licenses` | `blob_sha`, `spdx` (index and classification metadata) | `text` (verbatim upstream license notice text, preserved for attribution) |
| `prompts` | `prompt_hash`, `sha256`, `git_commit`, `prompt_text` | None |

*\*Note on `problem_text` and LLM-assisted annotations:* `problem_text` is written by LLM judges from inspected diffs and advisory context to avoid leaking fix versions or patch URLs.
Across v0.2 (3,589 entries), zero entries duplicate `summary` or `details` verbatim, and 8 entries (0.22%) share at least 35% 8-word shingle overlap with upstream advisory text.
Because these fields are AI-assisted summaries of factual defect mechanisms, copyrightability may vary by jurisdiction, and the project applies `CC-BY-4.0` to the extent of its rights without claiming ownership over underlying third-party text.

## 4. Third-Party Exclusions and Source-Specific Attribution

Third-party content bundled in or referenced by exports is **excluded** from `CC-BY-4.0` and remains under its original upstream terms:

- **Upstream source code, methods, diffs, and commit messages:** Governed by each repository's license, recorded per row in `license_spdx` (`files`, `methods`, `hunks`) with verbatim upstream license files preserved in the `licenses` table.
- **OSV.dev database records (`advisories`):** Exported from [OSV.dev](https://osv.dev) (`CC-BY-4.0` for OSV schema and aggregation), with underlying advisory text governed by each originating source:
  - **GitHub Security Advisories (`GHSA-*`):** GitHub-reviewed advisories are published under `CC-BY-4.0`; imported CVE descriptions may originate from MITRE, NVD, or individual CNAs under their respective terms.
  - **Gradle Security Advisories (`GRADLE-*`):** Originate from Gradle advisory feeds imported into OSV under Gradle's published advisory terms.
  - **OpenSSF Malicious Packages (`MAL-*`):** Originate from the OpenSSF Malicious Packages repository (`CC-BY-4.0` / `Apache-2.0`).
- **External fix-link references (`link_source` metadata):** Records only source identifiers and commit URLs/SHAs (no verbatim upstream statements) from:
  - **SAP Project KB (`pkb`):** Published under `Apache-2.0`.
  - **NIST NVD (`nvd`):** U.S. government data where applicable; third-party CNA text stays under upstream terms.
  - **GitLab Advisory Database (`glad`):** Community advisory metadata under its upstream terms.
- **Comparison benchmark inputs (`researches/datasources-comparison/`):** Analysis reports and derived statistics are original (`CC-BY-4.0`); external benchmark datasets (CVEfixes, MoreFixes, ReposVul, SAP Project KB, GHSA, OSV) are referenced by digest and stay under their own upstream licenses.

## 5. Unresolved Rights and Redistribution Policy

- **Unclear upstream code licenses (`NOASSERTION`):** Files whose upstream license could not be mapped to an exact SPDX identifier are flagged with `license_spdx="NOASSERTION"` (342 of 14,716 files across 64 repositories in the v0.2 snapshot).
- **Redistribution rule:** Where upstream redistribution rights are unclear (`license_spdx="NOASSERTION"`), `osvtool export-hf` omits third-party source code, diffs, and hunk text (`vulnerable_code`, `fixed_code`, `fixed_upstream_code`, `diff_text`, `hunk_text` set to `null`) and publishes repository URLs, commit SHAs, paths, and advisory identifiers only.
- **Mixed-license bundle notice:** Dataset exports are mixed-license bundles (`CC-BY-4.0` original annotations plus third-party upstream code and advisory records). Consumers must honor both `CC-BY-4.0` attribution for project annotations and the per-file `license_spdx` notices for any third-party source code used.

## 6. Attribution Example

To attribute original annotations, mappings, documentation, or research reports under `CC-BY-4.0`:

```text
Code Security Dataset annotations, mappings, and research reports by Dmitry Protsenko (Obsessive Security),
available at https://github.com/obsessive-security/code-security-toolkit and
https://huggingface.co/datasets/obsessive-security/code-security-dataset,
licensed under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/).
```
