# Evidence review

## First pass

I checked the shared baseline digest against both manifests, verified both input archive digests and counted distinct matched links in the scratch CSVs. The baseline has 1,390 direct-parent fixes and 162 other comparisons. Of the latter, 143 have ancestral bases and 19 do not. Interior matches require an ancestral base and separate containment checks.

- [OSV](osv/REPORT.md) — **Revision requested.** Both CSV replay digests agree. The 586 endpoint rows collapse to 581 distinct advisory/repository/commit links. The direct-reference totals reconcile (581 + 971 local and 581 + 194 external). The initial review queue cross-joins alternatives, so 219 advisories have both endpoint and unresolved rows. Replace that queue with set differences including local-only cases. Correct contradictory scope text, separate the 305 from pending, and split provenance. The Sureness trace illustrates why endpoint differences require review.
- [SAP](sap-project-kb/REPORT.md) — **Revision requested.** The 724 common pairs split into 88 fixed, 628 pending and eight other processed. The 64 exact rows are distinct links. The 1,216 external-only or unknown rows include 1,122 pending, 82 fixed and 12 other processed. Separate full-hash eligible sets, ambiguity and short hashes before reporting fixed-link comparisons. Retain the backport groups and verify byte replay.
- [GHSA](ghsa/REPORT.md) — Updated bulk results await review. The earlier web trace alone cannot establish population counts.

These findings describe the first deliveries. Overlap does not establish accuracy, independent discovery, historical coverage or line-level agreement.

## Second pass

These findings supersede the first pass for the named sources. I checked the GHSA archive, both CVEfixes byte ranges and the ReposVul Java file against their manifest hashes. GHSA matches replayed with identical digests. Both revised OSV CSV pairs agree byte for byte and the two SAP output hashes agree with its revision.

- [OSV](osv/REPORT.md) and [GHSA](ghsa/REPORT.md) — **Accepted for direct-reference overlap.** The revised OSV queues separate set differences and distinguish 56 of 305 processed candidates from pending. GHSA reports 586 endpoint reference occurrences. Removing duplicates leaves 581 distinct raw endpoint links. Applying the shared repository map raises this to 591. The two sources have an empty symmetric difference on the 775 qualifying canonical links for fixed advisories. This does not imply identical populations, withdrawals or all reference types.
- [SAP](sap-project-kb/REPORT.md) — **Accepted for scoped comparison.** The revised results reconcile 63 shared links plus 47 SAP-only against 110 distinct full-hash links and 63 plus 83 against 146 eligible local links. The latter population includes advisories with no usable SAP endpoint. The four eligible candidates among the other processed advisories need review.
- [CVEfixes](cvefixes/REPORT.md) — **Accepted for the recovered fixes table only.** Explicit alias filtering and repository normalization change the original 61 links on 55 advisories to 59 on 53. Keep advisory publication dates separate from the CVE collection cutoff. Neither complete archive identity nor downstream file and method tables were verified.
- [ReposVul](reposvul/REPORT.md) — **Corrected and rechecked for Java link counts.** The Java file has 883 distinct source triples. The CSV has 886 rows including unmatched placeholders because CVE-2019-16771, CVE-2022-26520 and CVE-2023-24057 each map twice. The consolidated filter excludes ambiguous mappings, leaving 52 endpoint links among 63 comparable links. Label values and missing fields do not establish changed-line agreement.
- [MoreFixes](morefixes/REPORT.md) — **Interim.** Patch filenames lack CVE associations. Require completed data checks and deduplicated link sets before reporting overlap. Cartesian row outcomes in the provisional extractor cannot measure disagreement.

## Consolidation check

The revised [overlap script](overlap.py) checks for exact endpoints before interior membership. It requires the base to precede the tip, includes commits reachable from the tip and excludes the base's history. This also handles merged branches. An unknown ancestry result cannot establish an interior match. I counted these distinct advisory/repository/commit triples in the five-source scratch output after the change.

| Source | Endpoint | Interior | Unresolved | Total |
|---|---:|---:|---:|---:|
| GHSA | 591 | 74 | 110 | 775 |
| OSV | 591 | 74 | 110 | 775 |
| SAP | 63 | 15 | 32 | 110 |
| CVEfixes | 49 | 5 | 5 | 59 |
| ReposVul | 52 | 2 | 9 | 63 |

The observed five-source endpoint union is 624 distinct links. The sources differ in time, language and evidence type. Do not interpret the remainder of the 1,552 local links as new discoveries or the unresolved column as missing fixes. The table excludes pending records and other processed candidates. No assessment of security relevance, patch equivalence or comparative accuracy follows from these counts.

## Five-source follow-up

- I replayed [the file comparison](reposvul/details.py) and independently checked that each of the 52 qualifying links resolves to exactly one ReposVul record through an unambiguous alias. The 47 compatible parent/endpoint pairs contain 117 local path occurrences, all shared with the 208 external occurrences. Pre-change text agrees in 108 comparisons with nine additions. Upstream post-change text agrees in all 117. These are revision-specific text checks. Method, hunk and security-label agreement remain unmeasured.
- I verified 95 distinct candidate links across 64 of the 305 other processed advisories. Each ID and status was checked against the baseline before display labels were normalized. The 64 comprise 17 resolution errors, 15 classified as non-code fixes, 13 with no fix found, eight ambiguous, seven review failures, two processing limits and two withdrawn. A candidate is a reason to inspect the existing decision. It does not imply a missed fix. The ReposVul Java restriction applies to fixed links where local language is known.
- I checked the [SAP short-hash supplement](sap-project-kb/short_hashes.py) and its CSV. The 26 unique expansions all use 39-character prefixes. Their 22 distinct exact endpoints fall outside the five-source endpoint union. Keep those results separate because they depend on local mirror contents. Eight other rows lack a matching mirror.

## Final six-source assessment

**Accepted for descriptive comparison.** This section supersedes the five-source totals and the interim MoreFixes assessment. I reran the summary and independently grouped the consolidated CSVs by advisory, canonical repository and full commit hash. Each triple had one consistent classification across sources. I checked every endpoint against the local baseline.

| Six-source result | Count | Unit |
|---|---:|---|
| External links on fixed advisories | 930 | Distinct triples |
| Exact endpoints | 660 | Distinct triples matching local endpoints |
| Interior commits | 82 | Distinct triples inside local ranges |
| Unresolved | 188 | Distinct triples requiring further evidence |
| Advisories with an endpoint | 503 of 963 | Fixed advisory IDs |
| Advisories with an endpoint or interior commit | 522 of 963 | Fixed advisory IDs |
| Other processed advisories with candidates | 71 of 305 | Advisory IDs with 107 distinct candidate links |

I verified the [MoreFixes](morefixes/REPORT.md) SQL archive SHA-256 against its manifest and checked that the score ≥65 CSV and replay are byte-identical. The [extractor](morefixes/extract.py) reads the fixes table as text. The chosen threshold yields 36,857 distinct source triples before local matching. Six short values among processed rows with unambiguous aliases fail the full-hash requirement. The fixed subset contributes 353 eligible links, comprising 252 endpoints, 18 interior and 83 unresolved. Of these, 36 endpoints were absent from the five-source union. A score threshold does not verify a fix.

Four of the 22 SAP endpoints expanded from short hashes now occur in the full-hash union. The remaining 18 are supplemental. They are excluded from the 660 endpoints above. Among the 71 review candidates, 18 advisories had no fix found, 17 were classified as non-code fixes, 17 had resolution errors, eight were ambiguous, seven had review failures, two were withdrawn and two reached processing limits. Pending records remain outside this queue.

The union describes observed agreement across differently scoped and partly dependent sources. The results cannot establish completeness, accuracy or exclusive discovery. Remaining work includes systematic review of discrepancies, patch equivalence, method and hunk agreement, and repeated observations for latency.
