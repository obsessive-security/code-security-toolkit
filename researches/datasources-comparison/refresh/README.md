# Expanded Maven comparison · 31 December 2026

**External agreement increased from 54.2% to 61.1% of fixed advisories.** All 930 original link rows reproduced, including sources and classifications. The added cohort has higher overlap with the same external snapshots. The populations differ, so this comparison cannot attribute the increase to pipeline improvements.

The priority for further validation is tag-based selection. It accounts for all selected fixes on 578 of the 744 advisories still awaiting review. In the stratified sample, 85 of 88 tag-selected links lacked both an exact advisory reference and a matching message identifier. This is a gap in attribution evidence. The checks cannot establish whether those changes fixed the reported issue.

[Protocol](PLAN.md) · [Sources](sources/REPORT.md) · [Advisory outcomes](advisories.csv) · [External links](links.csv) · [Other processed candidates](candidates.csv) · [Sample](sample.csv) · [Evidence by link](assessment.csv) · [Results by method](methods.csv) · [Cross-check](review/ASSESSMENT.md)

## Patch coverage

[Follow-up audit of the 1,682 unmatched patches](gap/README.md)

The [patch comparison](patches.csv) counts each distinct selected diff once across the 3,102 fixed advisory IDs. The [script](patches.py) recomputes Git's stable patch ID from each saved diff and checks it against its manifest. The 5,440 fix records yield **4,066 distinct selected patch IDs**. Of these, 896 appear at multiple repository and commit pairs. Stable patch IDs ignore whitespace and line numbers. They can group changes across repositories and do not capture all semantically equivalent edits.

For each source, count a patch as linked when at least one of its canonical repository and SHA pairs occurs anywhere in the [eligible external links](links.csv). A reference under any advisory counts. The union links **2,122 patches (52.2%)** and leaves **1,944 (47.8%)** without an endpoint reference. Several selected patches may share a commit. An endpoint reference alone does not establish that the source distributes the selected diff.

The separate fingerprint check compares available complete single-parent diffs from external revisions with our selected diffs. A match can recover the same change under a different SHA. A mismatch is inconclusive when a commit contains additional changes, a fix spans several revisions or the local selection omits files or hunks. Missing objects, binary diffs, timeouts, roots and merges are excluded from that check. The comparison covers the six frozen source projections within the study cohort. It cannot establish worldwide uniqueness.

Across 3,198 distinct external repository and SHA pairs, 2,930 full diffs were comparable. The other 268 comprised 153 roots or merges, 42 missing or empty diffs, 35 missing mirrors, 33 binary diffs, four missing commits and one timeout. The 467 matching patch IDs include nine beyond the endpoint matches, leaving **1,935 of 4,066 (47.6%)** without either signal. As a sensitivity check, allowing MoreFixes scores down to zero and ambiguous aliases adds 253 possible endpoint matches among those 1,935. The remaining 1,682 are still subject to the same snapshot and diff coverage limits.

## Coverage

The frozen local snapshot has 7,461 advisory IDs. Of these, 3,353 are pending and 1,006 were processed without a fixed result. The remaining 3,102 have 5,440 distinct advisory, repository and commit triples. Git confirmed 4,972 direct parents, 420 earlier ancestors and 42 other relationships. Six were unavailable. All original 963 fixed IDs retained the same canonical repository and SHA sets.

Count each advisory once by its strongest match. An interior revision is reachable from a selected endpoint and outside its verified base history. Multiple commits or branches can belong to one advisory.

| Local cohort | Fixed IDs | Exact | Interior only | Unresolved only | No eligible link | Exact or interior |
|---|---:|---:|---:|---:|---:|---:|
| Original | 963 | 503 | 19 | 36 | 405 | 522 (54.2%) |
| Added | 2,139 | 1,337 | 37 | 95 | 670 | 1,374 (64.2%) |
| All | 3,102 | 1,840 | 56 | 131 | 1,075 | 1,896 (61.1%) |

The table below counts distinct external triples per source. The last column counts IDs with any matching endpoint or interior. The original [eligibility rules](../README.md#reconciliation-rules) apply. The inputs have different historical cutoffs and collection scopes. GHSA and OSV use direct ID lookup and yield identical eligible triples. CVEfixes and ReposVul have partial source coverage. These are overlaps within local fixed IDs.

| Source | Eligible links | Exact | Interior | Unresolved | Matching IDs |
|---|---:|---:|---:|---:|---:|
| GHSA | 2,833 | 2,218 | 218 | 397 | 1,685 |
| OSV Maven | 2,833 | 2,218 | 218 | 397 | 1,685 |
| SAP Project KB | 375 | 242 | 47 | 86 | 230 |
| CVEfixes | 260 | 214 | 20 | 26 | 216 |
| MoreFixes ≥65 | 1,231 | 902 | 65 | 264 | 891 |
| ReposVul Java | 227 | 186 | 10 | 31 | 183 |
| Deduplicated union | 3,364 | 2,468 | 264 | 632 | 1,896 |

Beyond GHSA and OSV the other sources contribute 250 distinct exact endpoint links and 211 additional matching IDs. Among other processed IDs, 178 have 275 potential external links. This separate queue includes 69 IDs with no fix found and four resolution errors. Language may be unknown in this queue.

## What remains after checking the 1,075 absent IDs?

The ordered checks in [compare.py](compare.py) found 159 with a reference on a selected input and 169 more with an endpoint or range match after lowering the MoreFixes score cutoff to zero. Three had unverified metadata dates. The remaining **744 advisory IDs (24.0% of fixed IDs)** include all 286 from the original audit and 458 additional IDs. Of these, 416 were published by 24 January 2024. The number 744 is a review queue. Other sources, abbreviated hashes, indirect selection inputs and untested histories could still explain these mappings.

## What the sample establishes

The [sampling script](sample.py) ranks each unique triple by SHA-256 of the tab-separated seed `maven-20261231-refresh-1`, advisory ID, repository and commit within each of eight selection methods. The sample has 300 links across 285 advisories. It includes every compare and vhash link and oversamples several rare methods. Per-row inclusion probabilities are in [sample.csv](sample.csv).

The [reference review](review/REPORT.md) checks exact canonical repository and SHA mentions. The [message review](corroboration/REPORT.md) checks identifiers, scoped tracker tokens and pull requests. The latter expanded tracker coverage after a scope review. The first pass supported 65 links and the revised pass supported 116. Generic tag ancestry is tracked separately. A difference between checks means one evidence type was missing. No explicit contradiction was established.

| Evidence | Links |
|---|---:|
| Both checks | 49 |
| Exact reference only | 59 |
| Message only | 67 |
| Neither | 125 |

All 108 direct references appeared in selected candidate inputs. Commit messages can also influence selection. The checks agree on presence or absence for 174/300 links. Among 73 sampled links from the remaining 744 IDs, 19 have message evidence and 54 have neither signal. External endpoints also miss some supported links. Of 175 links with metadata support, 68 have no exact six-source endpoint.

The population-weighted estimate for at least one metadata signal is **63.4%**. The design-based standard error is about 1.6 percentage points using the stratified finite-population estimate in [assessment.py](assessment.py). This measures sampling variability conditional on the rules. It omits systematic errors such as unrecognized tracker namespaces. Treating every inconclusive case as supported would give 100%, versus 63.4% when none is credited. These are scoring scenarios. Semantic precision remains unidentified because neither check supplies independent correctness labels.

For a precision benchmark, obtain blinded link-level assessments using independent maintainer attribution or adjudicated records. Keep labels for insufficient evidence separate. Prioritize tag-selected links for diagnosis while retaining all strata and their original weights for estimation. Compare pipeline versions on the same IDs and source snapshots.

## Offline replay

Use the repository root, original mirrors, cached inputs described in the [source report](sources/REPORT.md), and the unchanged advisory metadata. Raw inputs stay under the ignored workspace. The freeze step refuses to overwrite a different baseline. For the recorded snapshot the baseline digest is `9bbd3ba82b37d694cfe16d10fd5d7e953e452c59db46a27032dea04034404370` and the sample digest is `a7e24f08e0ecdcd0bf040c5281c3959126226fe1a78a091e4be4e096df972a4a`.

```sh
set -e
export PYTHONPATH=.
v=researches/datasources-comparison/refresh
r=workspace/runs/comparison/refresh
.venv/bin/python "$v/freeze.py"
.venv/bin/python "$v/sample.py"
.venv/bin/python "$v/sources/run.py"
.venv/bin/python "$v/../morefixes/extract.py" workspace/runs/comparison/20261230T2322Z/morefixes/dump.zip "$r/baseline.jsonl" "$r/inclusive.csv" 0
.venv/bin/python "$v/compare.py"
.venv/bin/python "$v/review/check.py"
.venv/bin/python "$v/corroboration/check.py" "$r/verified"
cmp "$r/verified/results.csv" "$v/corroboration/results.csv"
cmp "$r/verified/evidence.csv" "$v/corroboration/evidence.csv"
.venv/bin/python "$v/assessment.py"
.venv/bin/python "$v/patches.py"
```
