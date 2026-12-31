# OSV Maven comparison — partial

The downloaded OSV Maven snapshot contains 7,485 records; 7,461 match local OSV input IDs, with 24 fresh-only and no local-only IDs. Among the 7,461 common records, no modified timestamp or extracted range-fixed/reference evidence changed. Local inputs contain 124 withdrawn records; the fresh snapshot contains 125. These are counts of records marked withdrawn, not a withdrawal transition count. The local input contains more records than the exported baseline: 7,461 versus 7,322 distinct baseline advisories. This is a scope difference, not a proven discrepancy in the export.

All 963 fixed and 6,054 pending baseline advisory IDs appear exactly in the snapshot; 305 other processed advisories are separately present in the baseline. This is ID overlap, not fix coverage. Applicable language and date denominators, alias ambiguity, conflict checks, and verified missing-fix counts were not assessed. No accuracy or completeness conclusion follows.

The snapshot contains 10,182 distinct-per-record ECOSYSTEM fixed events, 117 SEMVER fixed events, and no GIT fixed events. These are version boundaries, not commit SHAs. It contains 6,012 distinct-per-record references classified as commit URLs, alongside 1,306 pull requests, 1,410 releases/tags and other reference classes in scratch stats. References are evidence links, not necessarily assertions that a commit fixes the advisory. Of the 7,485 records, 7,451 contain an affected-package source URL pointing to GitHub's advisory database. Those imports and the pipeline's OSV input are dependent; their links are not independent corroboration.

Among 1,552 distinct local advisory/repository/full-SHA links across the 963 fixed advisories, 581 match an OSV direct commit reference exactly. Of these, 580 have local fix_source `commit_ref` and one `log_grep`. These labels describe the pipeline selection and do not independently verify the origin of each link. The review queue contains distinct local-only and reference-only links, including local links for advisories without a qualifying reference. It is not a list of confirmed missing fixes.

For the 305 other processed advisories, 56 contain 86 full-SHA direct reference links; among 6,054 pending, 2,931 contain 4,688 such links. These groups are separate from fixed-link counts.

## Trace

[GHSA-3j2f-58rq-g6p7](https://osv.dev/vulnerability/GHSA-3j2f-58rq-g6p7) has alias CVE-2023-31581, package `com.usthe.sureness:sureness-core`, ECOSYSTEM fixed version `1.0.8`, and a WEB reference to [12987a72cbf1eabbca1e308ed1fe9445958aeca7](https://github.com/dromara/sureness/commit/12987a72cbf1eabbca1e308ed1fe9445958aeca7). The local `commit_ref` fix is a range with base `4e54fb20a927accca23f70aa5b547c00bc7843bf` and endpoint `9891f4b6e75b1a1d306625c19202116d1b741955`. Local Git verifies the base is an ancestor of the endpoint, the referenced commit is an ancestor of the endpoint, and the referenced commit is not an ancestor of the base. It is therefore an interior commit of `(base, endpoint]`, not an endpoint match. The local OSV input identifies GitHub Advisory Database as its package source. No patch-equivalence claim is made.

## Reproduction and limits

`manifest.json` identifies the observed archive and baseline. The project downloader and direct curl initially failed DNS in the sandbox; an escalated `curl -fL` succeeded. The archive was tested with `unzip -tq`, and member paths and expanded size were checked before parsing without extraction. HEAD metadata and download were separate requests, so generation is observed metadata rather than a generation-pinned download. The snapshot is a first observation; its object modification time is not a collection cutoff. License was not verified. Local input modified timestamps are compared directly; a timestamp does not itself prove unchanged content.

Run from the repository root, using the retained archive and unchanged baseline:

```sh
.venv/bin/python researches/datasources-comparison/osv/compare.py workspace/runs/comparison/20261230T231821Z/osv/all.zip workspace/runs/comparison/20261230T231821Z/osv/replay
```

A second offline run produced byte-identical `matches.csv` and `review.csv`; its SHA-256 is in the manifest. The script includes a fixture asserting that an ECOSYSTEM version is not a GIT commit. It writes `matches.csv`, `review.csv`, and `stats.json` under scratch. These CSVs contain exact endpoint matches and distinct set differences, not full reconciliation: no global history traversal, deterministic discrepancy sampling, live upstream validation for each sample, file/method/hunk comparison, or matching of IDs through aliases was completed. No prior fresh snapshot is available to measure first-observation changes or latency.

For the 963 fixed export advisories, an exact-ID, full-SHA, normalized-repository set comparison finds 1,552 local advisory/repository/SHA links and 775 distinct direct-reference links, with 581 in both sets, 971 local-only and 194 reference-only. These are differences from the available direct URLs, not demonstrated new or missing fixes: range interiors, ambiguous repositories, other reference types, short hashes and patch equivalence require review. Of the 963 advisories, 479 have at least one full-SHA direct reference: their sets are equal for 283, overlap partially for 150, and are disjoint for 46. The remaining 484 have no qualifying direct reference; absence of such a URL does not imply absence of a fix. For example, GHSA-3j2f's reference is counted reference-only by exact endpoint sets despite being a verified interior commit. Counts are per advisory link, not globally unique commits.

The separate scratch `candidates.csv` lists the 86 full-SHA direct reference links for 56 of the 305 other processed advisories, each marked `review_candidate`. Offline replay reproduced it byte-for-byte; these links require review.
