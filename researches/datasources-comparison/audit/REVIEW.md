# Follow-up audit review

## First checks

**OSV accepted for record and reference inventory.** I reconstructed the cohort from the baseline and overlap files. The 405 unique result IDs exactly match the cohort. All publication values agree with the baseline, and both results and evidence CSVs match their replay digests. The evidence contains ECOSYSTEM fixed boundaries for 367 advisory IDs, releases for 35, pull requests for 24, short commit references for seven and SVN revisions for five. These groups overlap. A boundary alone does not establish that the record contains only version evidence. Unclassified URLs require separate interpretation. Dates describe advisory publication.

**Provenance accepted for retained candidate evidence.** The trace has 651 candidate rows for 615 distinct fixes. Of these, 68 candidate rows across 66 fixes and 44 advisories have a URL matched to a retained input. The other 583 candidate rows have empty URLs. This records what the selected candidates retained and does not establish independent discovery. I checked full endpoint and endpoint-prefix references against the canonical repository and found no mismatches. A prefix match alone cannot establish unique resolution.

**Remaining checks.** The initial Git output marked all 188 repositories unavailable despite existing local mirrors for 169 same-repository links. Recheck availability, ancestry and patch comparison bases after regeneration. The initial excluded-row inventory included local rows and needs a separate external-only reconciliation. The original cohorts stay frozen during corrections.

## Final assessment

The revised outputs pass the cohort and counting checks. This assessment supersedes the initial mirror and inventory findings. I compared the published CSV keys with the original baseline and overlap, verified each advisory's publication date, fix count and direct-parent flag, and independently recomputed all 14 equal patch pairs against the local Git mirrors.

### Advisory triage

The [405 advisory rows](advisories.csv) partition into 12 with selected full endpoint references, ten with selected endpoint prefixes, 22 with selected pull request or SVN evidence, 75 additional IDs with lower-scored MoreFixes matches and 286 remaining IDs. Of the 79 IDs with lower-scored endpoint or interior agreement, four already appear in the selected URL groups.

The 286 remaining advisories contain 435 local fixes. Of these advisories, 114 have retained excluded rows without endpoint or interior agreement and 172 have no retained excluded rows. Neither condition establishes independent discovery. The retained inventory is narrower than a search of every public reference. All 11 short OSV commit references have corresponding retained GHSA prefixes.

| Advisory publication window, inclusive | Remaining IDs | All fixes have direct parents |
|---|---:|---:|
| Through 2024-01-24 | 161 | 142 |
| 2024-01-25 through 2024-07-23 | 16 | 11 |
| From 2024-07-24 | 109 | 93 |
| Total | 286 | 246 |

These dates describe advisory publication. They cannot establish CVE collection eligibility. A direct parent establishes a Git relationship only.

The exclusion table contains 1,825 evidence rows. For 1,803 MoreFixes keys, the recorded maximum scores agree with the original threshold membership. Of those, 1,802 fall below 65. The remaining score of 1337 corresponds to CVE-2019-16771, which maps to multiple local advisory IDs and therefore fails the original unambiguous-alias rule. The same ambiguity affects four source rows in total. Keep these out of the frozen full-hash union.

### Unresolved links

The [188 distinct triples](discrepancies.csv) span 121 advisories. The corrected Git audit compares 169 triples with same-repository fixes. Another 19 have repository conflicts. No new exact endpoint or interior match was found in this cohort. Incomplete history can still affect negative ancestry results.

Stable patch IDs were comparable for 90 triples on 66 advisory IDs. Of 171 compared pairs, 14 had equal IDs and 157 differed. Equal pairs collapse to 11 external triples on nine advisory IDs. Eight of these triples belong to advisories already having another endpoint or interior match. The other three span two advisory IDs. The independent recheck confirmed both commits had a single parent in each equal pair and each local parent matched the export. Equal stable patch IDs indicate similar diffs. Security relevance, semantic equivalence and whether to change a label remain unverified.
