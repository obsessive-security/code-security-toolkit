# Follow-up audit protocol

Assess the quality of public advisory metadata and Git relationships in the [six-source comparison](../REVIEW.md). Limit work to published records and offline history. No vulnerability discovery, exploit research, reproduction, code execution from upstream or publication of code excerpts.

## Freeze the cohorts

Use the original workspace/runs/comparison/baseline.jsonl and overlap.csv read-only. Record SHA-256 digests and the pinned source inputs from the comparison manifests. Preserve the original repository mapping, full-hash requirement, unambiguous aliases, Java restriction and MoreFixes score ≥65.

- **405 advisory IDs** equal the 963 distinct fixed IDs minus every ID in overlap.csv. A link classified as unresolved still counts as a link. The other 558 IDs include 522 with an endpoint or interior match.
- **188 links** are distinct unresolved (advisory_id, repo, commit) triples across sources. Union source names before counting. Include links whose advisory also has another matched revision. Never add link and advisory counts.

Assert both sizes. Keep supplemental findings separate from the frozen cohorts.

## Checks by source

1. **osv** — For each of the 405 IDs, inspect pinned OSV and GHSA records, local input provenance, packages, CVE availability and local fix sources. Distinguish missing record, withdrawal, no commit reference, short or unusable reference, PR, tag and version-only evidence. Record explicit publication dates from matching ID and modified snapshots. Compare dates descriptively with documented source cutoffs. GHSA dates cannot establish CVE eligibility. Preserve unknown dates and coverage.
2. **ghsa** — For each of the 188 triples, compare all same-repository local fixes. Record repository conflicts, object availability, ancestry relative to base and tip, merged history, divergent or later commits and unknown history. Recheck endpoint and range membership. Where both sides have complete, unambiguous single-parent changes, compare stable Git patch IDs offline using identical diff options, disabled external diff and text conversion, no lazy fetch or replacements. Skip empty, binary, merge or otherwise incompatible diffs with reasons. Record comparison bases and outcomes. Equal patch IDs suggest similar changes and cannot establish security relevance.
3. **sap** — For each of the 405 IDs, inspect retained source records and excluded rows across the six sources, including ambiguous CVE aliases, short hashes, repository moves, language filters and score exclusions. Preserve competing IDs, original references and exclusion reasons. Expand a hexadecimal prefix only in its known repository when exactly one local object matches and it is a commit. Separate absent mirrors, insufficient prefixes, ambiguity and non-commit objects. Compare verified expansions with local endpoints and ranges. Do not silently relax the original inclusion rules.

## Delivery and controls

Keep each report and reproducible script in its source directory under `audit/`. Place row outputs in workspace/runs/comparison/audit/<source>/results.csv with one row per assigned key. Use advisory_id for the 405 and advisory_id, repo, commit for the 188. Keep multi-valued evidence in a separate keyed evidence.csv with source, record ID, URL or pinned locator, observed fields, classification and reason. Distinguish unavailable, unchecked and observed absence. Preserve negative results and conflicting evidence.

Use local inputs read-only, no credentials or network Git operations. Validate exact key equality, uniqueness and deterministic sorted replay. Include commands, counts, limitations and a traceable example per major outcome. Join the two 405 tables by ID and retain the 188 table separately. Verify denominators and evidence traces. Flag unsupported conclusions. No default label of novelty, correctness or missed fix follows from an unmatched record.
