# Advisory and fix comparison · Maven v0.1

This study checks which published advisories link to the same repositories and revisions as Code Security Toolkit. [Comparison protocol](PLAN.md) defines the scope and evidence rules. Each source directory contains its own research artifacts.

[Follow-up audit of 405 advisories and 188 unresolved links](audit/README.md)

[Validation of 142 priority advisories against publisher records, release tags and Git snapshots](validation/README.md)

[Expanded comparison of 3,102 fixed advisories and a 300-link evidence audit](refresh/README.md)

## Results · 30 December 2026 UTC

Across 963 fixed advisories, **503 have an exact external endpoint match**. Git history connects 19 more to an interior commit, bringing the total to **522**. Among 558 advisories with eligible links, 36 remain unresolved. The other 405 have no qualifying evidence in this comparison. Historical cutoffs, missing identifiers and short hashes limit the scope.

| Source and artifacts | Fixed IDs with links | Links | Endpoint | Interior | Unresolved | IDs with either match |
|---|---:|---:|---:|---:|---:|---:|
| [GitHub Advisory Database](ghsa/REPORT.md) | 479 | 775 | 591 | 74 | 110 | 459 |
| [OSV Maven](osv/REPORT.md) | 479 | 775 | 591 | 74 | 110 | 459 |
| [SAP Project KB](sap-project-kb/REPORT.md) | 69 | 110 | 63 | 15 | 32 | 60 |
| [CVEfixes v1.0.8](cvefixes/REPORT.md) | 53 | 59 | 49 | 5 | 5 | 52 |
| [MoreFixes, score ≥65](morefixes/REPORT.md) | 291 | 353 | 252 | 18 | 83 | 254 |
| [ReposVul Java](reposvul/REPORT.md) | 56 | 63 | 52 | 2 | 9 | 52 |
| **Deduplicated union** | **558** | **930** | **660** | **82** | **188** | **522** |

[Inspect the 930 links](links.csv) · [Review 107 candidates](candidates.csv) · [Read the review](REVIEW.md)

**What each source adds.** Beyond the 591 endpoints linked from OSV and GHSA, the other four sources add 69 distinct matching endpoints. MoreFixes contributes 48, SAP 21 and ReposVul 12, with overlaps between those sets. All eligible CVEfixes endpoint matches here also occur in OSV. This is a result for the selected export and source versions. It does not rank the sources globally.

**Short hashes.** A separate [SAP check](sap-project-kb/REPORT.md#supplemental-short-hash-check) resolved 26 of 34 abbreviated entries against local Git objects. Of 22 matching endpoints, 18 are additional to the six-source union. They stay outside the full-hash matrix.

**Where to review next.** Among 305 other processed advisories, 71 have candidate links. Start with the 18 marked `no_fix_found` and 17 marked `resolve_error`. The remainder include 17 `not_code_fix`, eight ambiguous, seven review failures, two processing limits and two withdrawn records. The queue uses `review_failed` for review failures and `budget_exceeded` for processing limits. Source records retain their original status. It makes no automatic changes to the dataset.

**Limits.** The [MoreFixes authors](https://github.com/JafarAkhondali/Morefixes) describe a score threshold around 65 for reducing noise. The matrix uses scores ≥65, including inferred links. [CVEfixes](cvefixes/manifest.json) used a mirrored archive prefix containing the fixes table. The complete publisher archive was not verified. File comparisons are limited to the ReposVul subset below. Method and hunk agreement, semantic correctness and the number of genuinely novel fixes remain open.

## Local reference

Run from the repository root with the exported v0.1 tables, matching local OSV records and Git mirrors available.

```sh
.venv/bin/python researches/datasources-comparison/baseline.py
```

The [baseline builder](baseline.py) writes `workspace/runs/comparison/baseline.jsonl`. Each row represents one fix or one advisory without a fix. Deduplicate by advisory ID for coverage. The observed file has 7,911 rows and SHA-256 `3be0681617b5575f4e4938fded54a8dbed8e5874a25c982c2a3e12c72b4b90be`. The output depends on the local OSV and Git snapshots as well as the export.

| Local unit | Count | Interpretation |
|---|---:|---|
| Maven advisories | 7,322 | 6,054 pending, 305 other processed, 963 fixed |
| Fixed with CVE | 949 | Keep the other 14 for GHSA and OSV |
| Fixed with Java / Kotlin | 847 / 8 | Languages can overlap |
| Fixed with verified publication date | 962 | Local OSV ID and modified timestamp match the export |
| Distinct fix records | 1,552 | Grouped by advisory, repository and fix ID |
| Direct parent | 1,390 | Git confirms the stated base is a parent of the endpoint |
| Earlier ancestor | 143 | The endpoint may represent a multi-commit change |
| Other base | 19 | All are tag comparisons. Verify the branch relationship before attributing an individual fix |

The two non-direct categories cover 125 distinct advisories together. For example, GHSA-3j2f-58rq-g6p7 has an upstream reference to `12987a72` inside the local range ending at `9891f4b6`. A strict endpoint-only test misses that relationship. A reference URL alone does not establish that the referenced change fixes the issue.

## Reading the results

GHSA feeds OSV, and this export uses OSV as input. A shared commit may reflect inherited evidence. Evaluate discovery separately from agreement. Release datasets may cover different publication windows. Never treat an inaccessible source, an unmatched identifier or a publication outside that window as a missing patch.

## Reconciliation rules

[overlap.py](overlap.py) reads source CSVs after each source replay. It selects fixed advisories, accepts exact IDs and unambiguous explicit aliases, and deduplicates full hashes per advisory and canonical repository. For ReposVul the fixed subset requires Java. The separate review queue retains non-fixed advisories with unknown language. It uses the project mapping `workspace/dataset/Maven/_repo_canon.json` (SHA-256 `489279ca79afed1bdd7e1449e066d96c48bcb352a15d3c6636aefa6dfbdf1aa1`). The mapping resolves repository moves. Forks are not collapsed by default.

1. An **endpoint** is the same full hash as a local fix endpoint.
2. An **interior** link is reachable from a local tip and outside its base's history. The base must be an ancestor of the tip. This includes merged side branches, and endpoint matches take precedence.
3. **Unresolved** covers all other eligible external links, including unavailable history, conflicting repos and different revisions. Short hashes are outside the matrix.

The unit is one distinct advisory, repository and full SHA. A single advisory may have several links. Per-source reports retain their original denominators so the effect of normalization is visible. For instance, 586 GHSA endpoint reference occurrences reduce to 581 distinct links. The repository map brings the total to 591. OSV and GHSA return identical sets of 775 qualifying links on this subset. Count that evidence once when combining sources.

## Same-revision check

The [ReposVul file audit](reposvul/REPORT.md#same-revision-file-comparison) found 47 unambiguous Java links with a common parent and endpoint. All 117 local path occurrences appeared among 208 external path occurrences, counted per revision. Upstream text matched on all 117 post-change files and all 108 available pre-change files. Of the 91 additional paths, 53 were classified as tests. Eleven were non-test Java paths worth reviewing separately.

## Replay the matrix

Build the baseline first. Follow the six linked reports to prepare their inputs and CSVs. The example uses the observed scratch directories. Point each argument to the equivalent path for a different run. The OSV reader also uses its sibling review and candidate CSVs.

```sh
.venv/bin/python researches/datasources-comparison/overlap.py \
  ghsa=workspace/runs/comparison/20261230T231929Z/ghsa/matches.csv \
  osv=workspace/runs/comparison/20261230T231821Z/osv/result/matches.csv \
  sap=workspace/runs/comparison/20261230T231821Z/sap-project-kb/matches.csv \
  cvefixes=workspace/runs/comparison/20261230/cvefixes/matches.csv \
  reposvul=workspace/runs/comparison/20261230T232200Z/reposvul/matches.csv \
  morefixes=workspace/runs/comparison/20261230T2322Z/morefixes/scoped.csv
.venv/bin/python researches/datasources-comparison/reposvul/details.py
cmp workspace/runs/comparison/links.csv researches/datasources-comparison/links.csv
cmp workspace/runs/comparison/candidates.csv researches/datasources-comparison/candidates.csv
```

Per-source manifests record the provenance and access limits. Repeating the commands on a new snapshot can change these results. This first observation does not measure update latency. The original source archives and per-source working CSVs stay in the ignored runs directory.
