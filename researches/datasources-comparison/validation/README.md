# What supports the 142 priority advisories?

Of the 286 candidates left after the [six-source audit](../audit/README.md), we selected 142 early advisories with direct Git parents for every selected fix. They cover 187 advisory/repository/commit links and 182 distinct repository/commit pairs. **109 advisories have at least one supporting observation. Only 23 have a link with both an identifier match and fixed-release containment.** These figures describe the selected cohort. They do not measure precision, exclusivity or time to publication.

[Link results](results.csv) · [Publisher evidence](publisher.csv) · [Tag checks](release-evidence.csv) · [Tree comparisons](trees.csv) · [Input hashes](inputs.csv) · [Plan](PLAN.md) · [Review](REVIEW.md)

## Reading the evidence

Each row counts a link once. An advisory qualifies if at least one link meets the full condition. Rows overlap.

| Observation | Links / 187 | Advisories / 142 |
|---|---:|---:|
| Commit message matches a CVE, GHSA or scoped ticket | 62 | 40 |
| At least one fixed tag contains the selected SHA | 112 | 92 |
| Both on the same link | 34 | 23 |
| Fixed tag contains SHA and sampled affected tag for the same package and branch does not show it | 48 | 40 |
| Paired tag evidence plus an identifier match | 16 | 12 |
| Neither identifier match nor positive fixed tag | 47 | 33 |

All 47 links in the last row lack a testable fixed tag. Of these, 25 were selected by `tag_diff` and 21 by `tag_log`. Inspect the original tag selection and package mapping first, especially Apache and Liferay, which account for 27 links together. Missing evidence alone cannot disprove a link.

The [metadata pass](osv/REPORT.md) found 12 exact CVE or GHSA mentions. The [publisher pass](publisher.py) extends ticket matching to project-specific tracker hosts and Jenkins bulletin sections with one SECURITY number per block. The 142 published CVE records contain zero CNA reference URLs classified as direct commits. The 36 Jenkins bulletins yield a CVE-to-ticket mapping for 54 advisories and a matching message for 26. Ticket matches can overlap. A single ticket can cover multiple CVEs.

Two bulletin matches stand out. [SECURITY-559](https://www.jenkins.io/security/advisory/2017-08-07/) connects CVE-2017-1000113 to [deploy-plugin](https://github.com/jenkinsci/deploy-plugin/commit/86b637e8b72b5c9e1c9d31a9802b8f44c41cc5af) in deploy-1.13. [SECURITY-699](https://www.jenkins.io/security/advisory/2018-02-05/) connects CVE-2018-1000058 to [workflow-support-plugin](https://github.com/jenkinsci/workflow-support-plugin/commit/a9b071025b5eea33176cefddc1928bce9904c0ef) in workflow-support-2.18. The tokens in `new_bulletin_ids` are absent from stored OSV and extra references but present in candidate and decision records. The publisher supplies the CVE association. Selection could already have used those tokens or release information.

One repository and SHA also appears under another advisory in the comparison. The [Jenkins bulletin](https://www.jenkins.io/security/advisory/2021-11-04/) associates both CVE-2021-21687 and CVE-2021-21691 with SECURITY-2455. Preserve both identities when counting coverage.

## Where the evidence disagrees

Three Jenkins links have `ticket_review=True`. All three selected commits are reachable from the fixed tag. The ticket discrepancies warrant review before changing any labels.

| Bulletin and target ticket | Commit message tickets | Local tag history |
|---|---|---|
| [CVE-2018-1000153](https://www.jenkins.io/security/advisory/2018-03-26/) SECURITY-745 | [504 and 754](https://github.com/jenkinsci/vsphere-cloud-plugin/commit/f0fb143af340c7529dd9e50f5514334756019356) | vSphere 2.16 to 2.17 has one commit besides release preparation. A transposition is possible. |
| [CVE-2019-10443](https://www.jenkins.io/security/advisory/2019-10-16/) SECURITY-1436 | [1484 and 1461](https://github.com/jenkinsci/icescrum-plugin/commit/9f97947edcc6eda04cb95c421957d65f3f64a624) | iceScrum 1.1.4 to 1.1.5 has one commit besides release preparation. The bulletin assigns 1484 to two other CVEs. |
| [CVE-2018-1000010](https://www.jenkins.io/security/advisory/2018-01-22/) SECURITY-657 | [655](https://github.com/jenkinsci/dry-plugin/commit/f332f3e551a2938f3e355dd3db5f3a605384bed8) | DRY 2.49 to 2.50 contains this commit and dependency updates. The bulletin groups PMD (655) and DRY (657) together. |

Across [fixed tags](ghsa/REPORT.md), 78 links show only positive ancestry, 34 have both outcomes across tags, nine have only negative observations and 66 are untested. Eight of the nine have another selected revision for that advisory in a tested tag. The [tracker search](ghsa/SUPPLEMENT.md) found a reachable commit mentioning the same ticket for all nine. Five links across four advisories have matching stable patch IDs. This search compared at most 20 candidates per link, so the remaining four are inconclusive. The [tree check](trees.py) examined all 17 package/tag observations for those nine links. One matched both complete snapshots across different SHAs.

For Apache Sling CVE-2017-9802, the [selected commit](https://github.com/apache/sling-org-apache-sling-servlets-post/commit/66c29452932a52ad3a42062e89736729e27095d6) and [release commit](https://github.com/apache/sling-org-apache-sling-servlets-post/commit/868a2cfc96fe0498b43f6a69a2141ad2cbf80594) share SLING-7041 and identical parent and resulting trees. Only the latter reaches 2.3.22. Counting this separately raises release support from 92 to 93 advisories. The original SHA comparison remains unchanged. Backports with different surrounding files can evade this strict check.

## Integrity and replay

[Blob checks](reposvul/REPORT.md) matched all 1,152 file sides, including expected absences. [Reconstruction](structure.py) reproduced all 576 exported files from 1,534 hunks and checked 1,504 method pairs and their links. The parser is shared with the exporter. These checks cover stored content and coordinates. They cannot establish semantic relevance to a CVE or completeness of the selected changes.

Run from the repository root with the original Maven dataset, mirrors, baseline and audit outputs. The fetch step uses cached files when available. Compare the regenerated input hashes to the saved copy because bulletin pages may change.

```sh
export PYTHONPATH=.
v=researches/datasources-comparison/validation
r=workspace/runs/comparison/validation
.venv/bin/python "$v/fetch.py"
.venv/bin/python "$v/osv/validate.py" "$r/osv"
.venv/bin/python "$v/ghsa/validate.py"
.venv/bin/python "$v/ghsa/supplement.py"
.venv/bin/python "$v/reposvul/check.py"
.venv/bin/python "$v/publisher.py"
.venv/bin/python "$v/structure.py"
.venv/bin/python "$v/join.py"
.venv/bin/python "$v/trees.py"
```
