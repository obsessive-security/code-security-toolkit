# Expanded comparison and stratified precision audit

Freeze workspace/runs/comparison/refresh/baseline.jsonl and sample.csv with SHA-256 digests. The unit is a distinct (advisory_id, repo, commit) triple. Record stratum definitions, seed, population and sample counts and inclusion probabilities. Require 300 unique fixed links, each assigned to exactly one stratum. Preserve repeated revisions across advisories.

## Frozen comparison

Use sources/. Rebuild the six source projections from retained inputs against the expanded population. Keep prior eligibility rules, including exact IDs or unambiguous aliases, canonical repositories, full hashes, ReposVul Java scope and MoreFixes score ≥65. Classify exact endpoints first, then verified Git range interiors, then unresolved links. Keep unavailable inputs unknown. Write links.csv with the triple, sources and relation, plus candidates.csv with the triple, status and sources for other processed records. Report source and union denominators, pending separately and source dependencies. Do not infer changes in upstream coverage from a changed local population.

## Two separate reviews

Use corroboration/ for the first review. Check published identifiers in offline Git metadata, project-scoped ticket references and release tag ancestry. Use review/ for the second review. Check direct repository and revision references in local advisory and publisher records without Git message or release checks. Freeze each review before comparing decisions. Use metadata only. No network, upstream code inspection, execution or source excerpts.

Each reviewer writes results.csv with advisory_id,repo,commit,stratum,verdict,basis,locator,selection_dependency. Require exact sample keys and one row per link. Use supported for specific affirmative evidence, contradictory for explicit incompatible evidence and inconclusive for missing, ambiguous or non-diagnostic observations. A different revision, missing tag or absent reference alone cannot refute a link. Record whether the signal was used, possibly used, independent or unknown. Reuse cannot establish independent confirmation. Supply scripts, input locators, counts and replay checks.

## Reconciliation

Preserve both verdicts, review disagreements and document the basis for adjudication. Report class counts by stratum, unresolved share and agreement. Weight by population shares for link-level estimates. Report bounds counting unresolved cases first as unsupported and then as supported. A resolved-only proportion must include its denominator. Metadata agreement alone cannot establish true precision. Identify sampling uncertainty separately from missing evidence.
