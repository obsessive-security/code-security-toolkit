# Retained source link audit

The frozen cohort has 2,072 unique advisory/repository/commit/patch keys and 1,682 distinct patch IDs. The cohort SHA-256 is `ba06ffddceb74600cf2aa2f151bcc1b105970afd3e5f8dcfe85d732eafa2471b`. Every cohort row has one result and at least one evidence row. Results and evidence matched byte-for-byte on replay.

| Strongest row outcome | Cohort rows | Distinct patch IDs |
|---|---:|---:|
| No matching retained metadata on this row | 1,864 | 1,533 |
| Full repository and SHA, different advisory ID | 60 | 49 |
| Verified short prefix, same advisory ID | 134 | 99 |
| Verified short prefix, different advisory ID | 2 | 2 |
| Same full SHA, different repository | 12 | 11 |

Patch counts overlap across row outcomes because a patch may have multiple cohort rows. Of all 1,682 patch IDs, **1,521 have no matching retained metadata on any cohort row**. The evidence table retains all matches, not just the strongest row outcome. The 60 full-hash other-advisory rows have nonempty competing local advisory IDs; they are not automatically equivalent advisories. A full SHA in another repository is not a same-repository match.

For matching prefixes, `git rev-parse --disambiguate` was run offline in the mapped local mirror with validated hexadecimal input, lazy fetching and replacement objects disabled. Only a unique object confirmed as a commit and equal to the cohort SHA is labeled verified. There were 137 distinct repository/prefix pairs verified, represented by 239 evidence rows across 102 patch IDs. Counts include repeated source projections. Prefix expansion establishes identity of an object in that mirror, not that an advisory refers to the same vulnerability or that a link is correct.

For example, `GHSA-fr26-qjc8-mvjx` / `e4cf42f11ce79a309025611295ffafac252ed247` has a MoreFixes projection for a different local advisory ID and CVE-2021-31412. Source URLs and original projection rows are retained in `evidence.csv`.

The audit uses retained comparison tables. The current all-score MoreFixes projection is `workspace/runs/comparison/refresh/inclusive.csv`, SHA-256 `6ea0b0cd9448f002d243f1ac54daccbd9ca20ea77abcff1bd4701c35e2bdfca2`. GHSA and OSV projections are primarily exact-ID scoped. CVEfixes and ReposVul are partial inputs; ReposVul excluded and unknown-language rows are retained as evidence, not treated as compatible matches. No network, source code, diffs or vulnerability discovery were used. No absence or overlap establishes correctness, novelty or security relevance.

Run `PYTHONPATH=. .venv/bin/python researches/datasources-comparison/refresh/gap/sources/audit.py` to reproduce the scratch CSVs in `workspace/runs/comparison/refresh/gap/sources/` and the copy of results in this directory. Original source outcomes and table paths are retained for review; local-only fix rows are excluded.
