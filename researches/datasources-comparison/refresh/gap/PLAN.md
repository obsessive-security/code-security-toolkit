# Unmatched patch attribution and timing

Use the frozen cohort.csv and sample.csv. Preserve every cohort row keyed by patch_id, advisory_id, repo and commit. Count 1,682 distinct patch IDs, then 300 distinct sampled IDs with one representative row per ID. Check exact key membership and record input digests. A representative's evidence describes that row. Avoid projecting it onto every related advisory. Use only retained link metadata and aggregate counts. No network, upstream code, diffs, or execution of downloaded material.

## Evidence checks

1. **sources/** — Compare every cohort row against the retained six-source projections. Include ambiguous aliases, short hashes and eligible links under other advisory IDs. Keep full canonical repository/commit matches separate from prefixes, forks and unrelated records. A prefix is unresolved without prior verified expansion. Report unavailable inputs and filters. Write results.csv with the original keys, outcome and source counts.
2. **corroboration/** — Check sampled representatives against retained official records and references. Require exact repository and revision or a documented ticket/PR association with a compatible project namespace. Write results.csv with the original keys, verdict (additional, reused or inconclusive), basis, locator and selection_dependency. Evidence already supplied to the resolver cannot count as independent. Missing records or different revisions cannot refute a link.
3. **review/** — Independently compare sampled links and claimed supporting references with original resolver metadata. Distinguish references on selected candidates, other references available during selection, and evidence outside inspected inputs. Check counts, cross-source overlap and limits of attribution before synthesis.

Each check provides an English report, reproducible script and keyed evidence with source, locator and reason. Keep raw inventories in scratch. Verify sorted replay and publish denominators, including missing observations.

## Timing and estimates

Compute publication date minus commit date in UTC calendar days. Positive means the commit predates public disclosure as recorded by the advisory. Report unknown dates separately. Distinguish commit dates, advisory publication and dataset collection cutoffs. Timing cannot establish motive, availability at release or discovery. For patch-level time summaries choose representatives deterministically and report repeated IDs separately. For sample estimates apply population weights within strata, document inclusion probabilities and preserve uncertainty from inconclusive evidence. Never infer novelty or correctness solely from absence in a comparison table.
