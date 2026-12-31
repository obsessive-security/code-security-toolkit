# Cross-check of the expanded comparison

I independently regrouped the six retained source projections, excluding local-only rows, ambiguous aliases and ineligible evidence. The 3,364 unique external links cover 2,027 fixed advisory IDs. Of these links, 2,468 match exact local endpoints on 1,840 IDs. The consolidated history check reports 264 interior links adding 56 IDs and 632 unresolved links. Only unresolved evidence remains on 131 IDs. There are also 275 review links on 178 other processed advisories.

The GHSA and OSV projections contain identical sets of 2,833 eligible links, including 2,218 endpoints. Count those links once in the union. All 930 original rows reappear with unchanged repository, revision, relation and sources. The expanded comparison retains the earlier coverage limits, including exact-ID lookup for GHSA and OSV, the CVEfixes table from a partial archive and the Java-only ReposVul input.

## Sample reconciliation

Both reviews contain the same 300 unique sample keys. I checked that every affirmative metadata result has a matching identifier, tracker or pull request observation. The revised tracker checks include scoped Jenkins, XWiki, RESTEasy and JBoss tokens. I inspected the matched Apache project prefixes. The first-pass restrictive tracker list missed relevant tokens. The revised results below supersede that pass.

| Observation | Sample links |
|---|---:|
| Both reviews supportive | 49 |
| Git metadata only | 67 |
| Direct reference only | 59 |
| Both inconclusive | 125 |

The 126 asymmetric decisions reflect different tests. Neither review established an explicit contradiction. Generic version tag checks were limited to single-package records. The 88 positive ancestry observations count versions, and did not determine the verdicts. A missing or unrelated tag is insufficient to disprove a link.

All 97 OSV endpoint references in the direct review also match the normalized six-source endpoint union. All 108 direct references, including supplemental inputs, appear on selected candidates. The metadata review may also repeat signals used for selection. Agreement between the reviews cannot be treated as independent replication.

At least one test supports 175 of 300 links. Weighting each stratum by its share of 5,440 links gives 63.4% estimated metadata support. This is a measure of available evidence. It does not estimate the proportion of correct fixes. The 125 jointly inconclusive links require other evidence, and even a matching reference can be incidental.
