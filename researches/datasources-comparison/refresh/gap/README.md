# Why 1,682 selected patches lacked an external match

**Tag-based selection accounts for 769 of the 853 patches in the strictest review group (90.2%).** These 853 patch IDs span 664 advisories. They are candidates for an attribution audit. None of the counts below establishes semantic correctness or global novelty.

[Original comparison](../README.md#patch-coverage) · [Protocol](PLAN.md) · [Population breakdown](breakdown.csv) · [Patch records](patches.csv) · [Source checks](sources/REPORT.md) · [Input exposure](review/ASSESSMENT.md) · [Sample checks](corroboration/REPORT.md)

## Which number answers which question?

The original 4,066 distinct selected patch IDs were deduplicated across repositories and advisories using stable Git patch IDs. Their coverage includes endpoint references as a proxy for patch availability. The first screen credited 2,122 endpoint matches and nine more equivalent full diffs. The permissive screen credited another 253 potential endpoints with looser MoreFixes rules. This left 1,682 patch IDs across 2,072 records, 1,317 advisory IDs and 477 canonical repositories.

| Cumulative screen | Patches left | Share of 4,066 |
|---|---:|---:|
| Original permissive snapshot comparison | 1,682 | 41.4% |
| Also credit 99 abbreviated hashes verified against the same advisory and repository | 1,583 | 38.9% |
| Set aside 51 revision matches under other advisories and 11 hashes in different repositories | 1,521 | 37.4% |
| Set aside 33 full input references, 151 other selected URLs and six snapshot mismatches | 1,331 | 32.7% |
| Require no eligible six-source link to any associated advisory, even at another revision | 966 | 23.8% |
| Set aside 113 more scoped tracker or pull request associations | 853 | 21.0% |

Use **1,521** for patches without even the broader reference signals in these source tables. Only the 99 same-advisory expansions establish new same-repository endpoint references in this breakdown. A shared revision under another advisory may cover several issues. An indirect link can support the selection process without publishing the patch itself. The last three screens deliberately remove uncertain cases to prioritize review. They do not measure additional external patch coverage.

The [attribution table](attribution.csv) has one row per patch. Filter to `category=unresolved`, `best_advisory_match=absent` and an empty `reference_types` field to reproduce the 853. The first two filters leave 966. The final step excludes 90 tracker-only matches in the initial namespaces, 18 additional Apache tracker-only matches, four PR-only matches and one combined Apache and PR match. The full-population extension requires a matching candidate revision and repository, an advisory reference and a matching message token. Apache checks also require a compatible Jira project. Unsupported tracker namespaces and missing candidate metadata can hide additional associations.

## Timing, method and scope

Of the initial 1,682, 983 have advisory dates through 24 January 2024, 103 fall between then and 23 July 2024 inclusive, 590 are later and six are unknown. Dates are UTC calendar days. These boundaries use the retained [MoreFixes](../../morefixes/manifest.json) and [CVEfixes](../../cvefixes/manifest.json) cutoff descriptions. Local advisory publication can differ from CVE publication or the date a fix became discoverable.

For 961 representatives both dates were on or before the earlier cutoff. This remains true for **431 of the strict 853**. Timing alone is insufficient to explain their absence. The source inputs also differ by ecosystem, language, identifiers and collection criteria.

| Representative selection | All patches | In initial gap | Gap rate |
|---|---:|---:|---:|
| Direct commit reference | 2,008 | 169 | 8.4% |
| Commit log search | 563 | 337 | 59.9% |
| Tag log | 802 | 609 | 75.9% |
| Tag diff | 520 | 451 | 86.7% |
| Pull request | 142 | 92 | 64.8% |
| SVN, version hash or compare | 31 | 24 | 77.4% |

Of the 1,682 patches, 272 occur at multiple commit hashes, 29 cover multiple advisory IDs, and 51 have more than one selection method. The method table uses one deterministic representative per patch. Checking all occurrences, 1,046 patches were selected exclusively through tag logs or tag diffs. Within the strict group, 740 representatives have a verified direct parent and 113 have a different base relationship. The pipeline assigned high confidence to 749 of 853. That label still needs calibration.

## Can independent evidence confirm precision?

The [sample](sample.csv) contains 300 distinct patch IDs. The [cohort script](cohort.py) chooses one representative by seeded hash rank, then uses a separate seed to sample within each of eight methods. [All original mappings](cohort.csv) remain available for the broader checks.

The original reference screen found 62 cases with matching inputs, 235 inconclusive cases and three timestamp mismatches. The 62 include ten exact supplemental references and 52 other tracker or PR associations. The later Apache extension applies to the population screen only. Digest-checked publisher records were available for 35 sampled representatives and yielded no additional exact commit URL. That leaves independent precision unmeasured.

| Release evidence on representative links | Sample count | Weighted share |
|---|---:|---:|
| At least one fixed tag testable | 184 | 62.4% |
| Selected commit present in a fixed release | 164 | 56.2% |
| Also absent from a sampled affected predecessor on the same package and branch | 71 | 24.0% |
| Commit present in a sampled affected predecessor | 3 | 1.0% |

Weights equal the stratum population divided by its sample size, with all 1,682 patches as denominator. Missing checks receive no positive credit. Of 170 tag-selected representatives, 108 had a testable fixed tag and all 108 had at least one positive. Tag information could already have driven selection. Only 49 of 170 showed the paired release pattern. In the strict group, 143 representatives were sampled, 88 had positive fixed-release ancestry and 41 showed the paired pattern. These are descriptive counts from a post-selection subgroup.

Three high-confidence records deserve review before being used as benchmark labels. In each, the selected revision occurs in both the sampled affected tag and its corresponding fixed tag.

| Advisory | Project | Earlier tag | Fixed tag |
|---|---|---|---|
| GHSA-94g8-xv23-7656 | Vaadin | 23.6.1 | 23.6.2 |
| GHSA-9cvr-8xq4-2m73 | ActiveMQ | activemq-5.10.0 | activemq-5.10.1 |
| GHSA-xm78-4m3g-7wm7 | Kafka | 0.11.0.1 | 0.11.0.2 |

A partial fix, a later correction or inaccurate version metadata could explain these cases. No labels were changed. For the next validation round, compare a blinded subset of tag-selected records against independent maintainer attribution, with direct-reference cases as controls. Record insufficient evidence separately.

## Offline replay

Start with the exact [refresh inputs and fingerprints](../README.md#offline-replay), retained source tables and matching local manifests and Git mirrors. Run from repository root. The [assessment](assessment.csv) retains sample-level tag outcomes. Detailed release evidence remains in the local workspace.

```sh
set -e
export PYTHONPATH=.
g=researches/datasources-comparison/refresh/gap
r=workspace/runs/comparison/refresh/gap
.venv/bin/python "$g/cohort.py"
.venv/bin/python "$g/sources/audit.py"
.venv/bin/python "$g/review/exposure.py"
.venv/bin/python "$g/corroboration/check.py" "$r/sample-refs"
cmp "$g/corroboration/results.csv" "$r/sample-refs/results.csv"
cmp "$g/corroboration/evidence.csv" "$r/sample-refs/evidence.csv"
.venv/bin/python "$g/corroboration/check.py" "$r/all-refs" --all
.venv/bin/python "$g/../../validation/ghsa/validate.py" --gap-sample
.venv/bin/python "$g/synthesis.py"
```
