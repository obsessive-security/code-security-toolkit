# ReposVul Java comparison

First observation, 2026-12-30 UTC. The [authors' README at pinned revision 67f53000715d0636403261f5f762d9bec13b9b3d](https://github.com/Eshe0922/ReposVul/blob/67f53000715d0636403261f5f762d9bec13b9b3d/README.md) links a Java JSONL file. The file was downloaded and parsed as data, not executed. Its 888 rows all identify `cve_language` as Java. There are 883 distinct CVE/repository/full-commit triples and five duplicate rows; none failed that coordinate validation. The dataset carries repository, commit, file, function and patch information; the observed 4,429 detail objects include 1,504 without `target`, and 1,204, 1,548 and 173 whose target values are -1, 0 and 1 respectively. The meaning and comparability of these labels have not been independently established. No line-level equivalence or patch comparison is asserted.

The Java JSONL has no explicit train, validation or test field in its top-level schema. The separate competition split mentioned by the authors is described as C/C++ and was not downloaded; cross-split membership and cross-split duplicates are therefore unknown. The deduplication above is within this Java file only. The authors identify CVE/commit records with nested per-file details; function annotations are nested inside each file. We have not established the source's release date or collection cutoff, and its individual `publish_date` values are not substituted for a coverage cutoff.

## Observed comparison

The local baseline contains 7,322 distinct advisories: 963 fixed, 305 other processed and 6,054 pending. Of the fixed, 847 identify Java, 8 Kotlin and 949 have a CVE; these subsets overlap. The baseline has 7,911 rows because fixes are grouped separately. Detail totals were not checked here.

Using exact CVE IDs or explicit baseline aliases, canonicalized repositories and full SHA endpoints, the 883 distinct source links produce 886 expanded advisory rows, including one placeholder per unmatched source link. The CVEs CVE-2019-16771, CVE-2022-26520 and CVE-2023-24057 each map to two local advisories. Outcomes are mutually exclusive per expanded row, not per source link. Of 53 raw same-endpoint rows, 52 have an unambiguous local advisory; CVE-2019-16771 also maps to an advisory with a different endpoint.

| Outcome | Expanded advisory rows | Distinct local advisories |
|---|---:|---:|
| Same repository and endpoint, local fixed Java | 53 | 53 |
| Same repository, different endpoint, local fixed Java | 12 | 11 |
| Local fixed but Java not recorded | 11 | 10 |
| Local pending | 489 | 433 |
| Local review candidate | 9 | 9 |
| No matching local ID or alias | 312 | unavailable |

These are expanded row outcomes, not full/partial/disjoint advisory-set results. A different endpoint may be inside the local range; history was not examined. Pending means not yet assessed, not a local miss. Unmatched IDs may be outside the local Maven universe. The applicable date subset, full/partial/disjoint sets, local-only links, source-only verified fixes, and source-wide detail comparisons remain unknown. The Java file includes records for repositories whose link-level language is Java but whose individual files may be other languages; no file-language restriction was used to claim compatible file labels. The README does not define whether missing target, -1, or zero have equivalent semantics, so they remain separate.

Trace: source row index 10635 claims CVE-2014-125087, repository `jmurty/java-xmlbuilder` and [commit e6fddca201790abab4f2c274341c0bb8835c3e73](https://github.com/jmurty/java-xmlbuilder/commit/e6fddca201790abab4f2c274341c0bb8835c3e73). The commit URL returned HTTP 200 on 2026-12-30; this verifies availability, not its security relevance. Baseline GHSA-3vrc-rrpw-r5pw explicitly aliases that CVE, identifies package `com.jamesmurty.utils:java-xmlbuilder`, and records the same repository and endpoint with `commit_ref` evidence and a direct parent. Upstream input evidence may be shared; this overlap is not independent validation.

The sample and all other outcomes are unreviewed for security relevance. Up to ten discrepancies per category, range ancestry, same-diff-side coordinates, and source-provided versus history-derived evidence beyond the trace remain to be checked. `matches.csv` and `review.csv` are in scratch alongside the source file; a different or unavailable label must not be interpreted as a negative label.

## Reproduction

A Drive confirmation page described `ReposVul_java.jsonl` as 250M. The manifest records the stable URL without temporary confirmation parameters. With 102 GiB available, download to a temporary file, validate each line as JSON, verify the SHA-256 in the manifest, then rename it to `workspace/runs/comparison/20261230T232200Z/reposvul/java.jsonl`. The pinned README supplies the original file ID; Drive confirmation parameters may change. Then from the repository root:

```sh
PYTHONPATH=. .venv/bin/python researches/datasources-comparison/reposvul/compare.py > workspace/runs/comparison/20261230T232200Z/reposvul/stats.json
```

The script validates every JSON line as it reads, asserts basic coordinate acceptance and rejection, emits sorted `matches.csv` and `review.csv`, and uses the existing local canon map. Re-running offline with the same inputs produced byte-identical CSVs. A second download and first-observation change detection were not performed. `stats.json` key order for local status counts can vary; compare parsed JSON rather than bytes. The local baseline and canon map hashes are recorded in the manifest. Original source code and large data remain outside the research directory.

## Same-revision file comparison

After the shared overlap run, execute `.venv/bin/python researches/datasources-comparison/reposvul/details.py`. Of the 52 unambiguous endpoint links, 47 have one source parent equal to the local base. Five links are excluded for differing or non-unique parents. The script keeps the first record for each matching advisory, repository and endpoint and requires one entry per file path on each side.

Counting paths once per revision, all 117 locally selected file paths appear among the 208 ReposVul paths on those 47 links. The 91 extra paths break down into 53 tests, 11 non-test Java files, six configuration files, two build files and 19 other files according to the project's `file_kind` classifier. These are path classifications. The relevance of individual files to a fix remains unverified.

Exact text agrees on all 108 available pre-change files and all 117 upstream post-change files. Nine local files are additions. The comparison uses the export's upstream text or the corresponding local Git blob, without whitespace normalization. It makes no claim about agreement with selected hunks or the cleaned reconstruction. Paths use ReposVul's `file_name`, since `file_path` is a dataset storage location.
