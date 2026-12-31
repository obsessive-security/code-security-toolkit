# Validation review

## Cohort and interpretation

I checked that all results tables and evidence cover the same 187 priority triples across 142 advisories, with one result per triple. The publisher table has the same keys. There are 182 distinct repository/commit pairs. A revision can appear under multiple advisories. These are selected direct-parent fixes and the observations cannot be extrapolated to all fixes.

## Identifiers and selection

The initial [OSV check](osv/REPORT.md) found 12 triples with matching advisory or CVE tokens. Its six tracker matches cover four ticket identifiers. The first-pass host list leaves 48 matching token occurrences unclassified, including 31 Jenkins bulletin tokens, 11 XWiki, five RESTEasy and one Jetty. These are occurrences, potentially repeated across URLs or revisions. Require compatible tracker, project and repository before counting a match. Keep the original URL and record selection exposure even if a publisher repeats it.

The initial [publisher table](publisher.csv) linked Jenkins SECURITY identifiers to 32 triples on 26 advisories. Three other triples had different SECURITY identifiers. Review the bulletin mapping and project scope before interpreting those cases. The initial tracker pass recognized XWiki, while the OSV pass omitted it. Both passes need explicit treatment of issues.redhat.com RESTEasy references. Do not add independent-looking totals across these overlapping sources.

A direct repository and SHA lookup in candidate lists missed 49 tag_diff and five tag_log triples. The earlier [resolver trace](../audit/provenance.py) uses the selected candidate IDs recorded in each manifest. Prefer that join to infer provenance. Matching a candidate-list entry alone cannot establish that its metadata determined selection.

## Release ancestry

Of 187 triples, 122 had any testable release evidence and 121 had at least one testable fixed tag. Across tested fixed tags, 78 triples had only positive containment, 34 had both outcomes and nine had only negative observations. Another 66 had no testable fixed tag. The 67 negative fixed checks are individual tag comparisons. Branches and backports limit interpretation.

I paired checks by triple, package and target fixed version. In 53 distinct pairs across 48 triples and 40 advisories, the selected revision was reachable from the fixed tag and was not observed in the sampled earlier affected tag. The earlier version is a numeric same-branch sample. No tested affected tag contained the selected revision. This does not establish coverage of every affected version.

The nine negative-only triples span six advisory IDs. Five of those IDs have another selected revision with positive fixed-tag evidence. Only GHSA-8c82-9rgp-4qvr lacks such a positive across its tested fixed tags. The nine triples' mirrors reported non-shallow history. Reverse ancestry also showed a selected revision for GHSA-m3c3-9qj7-7xmx descending from the 14.10.1 tag. These cases warrant branch-level review. Neither a release tag nor a ticket establishes security relevance.

## Mechanical consistency

All 1,152 side checks for 576 file rows passed, including expected absence where applicable. No selected file was flagged as containing unselected changes. The [structural check](structure.py) reports zero hunk or method errors across 1,534 hunks and 1,504 method rows. All 576 rows passed reconstruction, signature coverage and reverse-link checks. I checked for repeated signatures on every parsed Java and Kotlin file side and found none, so the first-signature lookup did not hide a duplicate on this cohort.

Method extraction and hunk parsing reuse project code. These checks support consistency of the stored data with that implementation. They cannot establish parser correctness, completeness of file selection or accuracy of security labels.

## Final join assessment

The revised publisher matcher scopes tracker URLs by repository, project prefix and host, including XWiki and RESTEasy. I verified the 187 unique joined keys against the publisher table and checked every selected candidate ID set against its resolver manifest. Across the 187 links, 62 have an identifier or ticket match, 112 have fixed-tag containment and 34 have both. The union covers 140 links across 109 advisories. The remaining 47 links across 33 advisories warrant further review. A missing signal does not establish a wrong link.

Three publisher ticket matches fall outside the OSV reference URLs. The narrower bulletin field identifies two Jenkins tokens absent from local OSV and extra reference inputs. Both tokens already appear in the corresponding candidate, manifest and decision files. The added evidence is the publisher's CVE-to-ticket association. The identifiers themselves were available during selection. Neither count measures independent validation.
