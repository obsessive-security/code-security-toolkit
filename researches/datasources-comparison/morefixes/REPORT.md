# MoreFixes comparison

The [published release](https://zenodo.org/records/11199120) states that its CVE coverage ends on 24 January 2024; publication was 17 May 2024. The record specifies CC BY 4.0 and notes that mined repositories have their own licenses. It identifies NVD and GitHub Advisory Database as inputs, so its overlap with GHSA-derived data is not independent.

The 3,196,682,169-byte SQL ZIP contains one SQL dump, expanded size 14,551,559,457 bytes, and a small macOS metadata entry. Inspection of the compressed prefix as inert text shows `public.fixes(cve_id, hash, repo_url, rel_type, score, extraction_status)`, `public.commits(hash, repo_url, …)`, and `public.repository(repo_url, …)`. Its COPY sections begin with commits, cpe_project and cve; fixes had not been reached in the prefix inspected. No SQL was executed or restored.

A verified HTTP 206 response for patch ZIP bytes 1880580312–1885832756 returned its entire central directory and end record, 5,252,445 bytes. It has 32,020 entries, including 32,019 patch paths. For example `cvedataset-patches/github.com_snapcore_snapcraft_a0ceca9d531a34c979251030ed67b5fa2abfdd9a.patch` encodes a repository and commit but no CVE; these paths do not establish advisory-to-fix links. No patches were fetched or diff-verified.

## Completed archive and scoped link extraction

The complete SQL ZIP passed its published MD5; SHA-256 is `5c6645d38a6953cf947e6c87da14637cea7c3f416f68340aad6faf104e0e1017`. The `public.fixes` COPY table has 412,645 rows and 412,485 distinct CVE/repository/hash triples. This includes candidate rows: 361,690 have extraction status NOT_STARTED and 50,955 COMPLETED. Status describes extraction, not confirmation; neither status alone is a validated fix filter.

The [authors' README](https://github.com/JafarAkhondali/Morefixes) describes a score threshold around 65. At score >=65, 36,857 distinct triples cover 26,617 CVEs, of which 1,025 occur in multiple repositories and 6,376 have multiple repository/commit pairs. These 26,617 CVEs agree with the release's stated CVE count. There are 2,054 local advisories sharing a CVE alias; this is not a link-overlap count. The threshold is a heuristic, not proof of correctness. A strict >65 threshold has not yet been measured. Direct links and history-derived links remain mixed in these totals.

The all-score candidate-inclusive output is `workspace/runs/comparison/20261230T2322Z/morefixes/matches.csv`; the >=65 scoped output is `workspace/runs/comparison/20261230T2322Z/morefixes/scoped.csv`. Each groups local records by advisory and includes all observed external links for matching CVE aliases, even where no local commit is present. The script verifies the COPY end marker. The all-score offline replay was byte-identical; scoped replay was byte-identical. Local-only links, full/partial/disjoint advisory sets, date and status denominators, discrepancy review and patch verification remain outstanding.

The shared [reconciliation](../README.md) retains 353 external links on 291 fixed advisory IDs. Of these, 252 match endpoints, 18 are interior commits and 83 remain unresolved. For example, GHSA-223m-pgcq-f3xg maps to CVE-2023-4303 and the [Fortify plugin commit](https://github.com/jenkinsci/fortify-plugin/commit/357d7bfbcb0ff796ea7d078bee13159f1d000f5d) in both sources.

## Replay

Save the SQL ZIP from the [manifest](manifest.json) as dump.zip in the directory below. Verify its published MD5 and observed SHA-256. From the repository root run

```sh
dir=workspace/runs/comparison/20261230T2322Z/morefixes
.venv/bin/python researches/datasources-comparison/morefixes/extract.py "$dir/dump.zip" workspace/runs/comparison/baseline.jsonl "$dir/scoped.csv" 65
```
