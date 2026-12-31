# Follow-up audit of missing links and conflicting revisions

**286 advisory IDs remain candidates for manual review** after checking the 405 records without an eligible external link. In a separate cohort of 188 unresolved links, 11 have the same stable patch ID as a local change. The original [six-source matrix](../README.md) stays frozen. This audit measures evidence available in those snapshots and local mirrors. It cannot establish exclusive discovery or validate a security fix.

[405 advisory decisions](advisories.csv) · [188 link decisions](discrepancies.csv) · [Prioritized fixes](priority.csv) · [Evidence review](REVIEW.md) · [Protocol](PLAN.md)

## 405 advisory IDs

The original 963 fixed IDs include 558 with an eligible link, even where the revision did not match. This leaves 405. Every ID has an OSV record and 404 have a reviewed GHSA record in the pinned archives. Seven lack a CVE alias. None has a full commit URL recognized by the OSV reference parser. All 615 local fix records were traced to their selected candidates using ID, modification timestamp, repository, parent and endpoint.

The table assigns the first applicable group per advisory. One linked fix can account for an advisory with several fixes. This grouping never asserts that all fixes within an advisory have identical provenance.

| First applicable observation | IDs |
|---|---:|
| A selected candidate used a full endpoint URL from retained supplemental references | 12 |
| A selected candidate used an abbreviated SHA matching the endpoint | 10 |
| A selected candidate used a pull request or SVN reference | 22 |
| A MoreFixes link below the original score threshold matches an endpoint or falls inside a local range | 75 |
| No selected input URL and no matching excluded link observed | 286 |

The first three groups include 29 IDs with OSV inputs, 11 with NVD inputs and four with Project KB inputs. For example, GHSA-2935-2wfm-hhpv has a [Keycloak commit](https://github.com/keycloak/keycloak/commit/a10c8119d4452b866b90a9019b2cc159919276ca) in local supplemental NVD references. The 19 abbreviated GHSA and SAP evidence rows resolved uniquely in local mirrors, 17 to endpoints. One CVE with two local aliases explains four additional excluded rows across sources. See the [exclusions inventory](sap/REPORT.md).

[MoreFixes](morefixes/REPORT.md) contains 1,802 retained rows below score 65. Of these, 75 links match endpoints and 46 fall within local ranges. These links cover 79 IDs, four of which already had a selected input URL. The other 75 IDs form the fourth group. The result is sensitive to the score cutoff. Low-scoring candidates can be incidental.

Of the remaining 286 IDs, 172 have no retained external rows in the excluded-link inventory and 114 have rows without a verified endpoint or interior match. Forty have an OSV or GHSA issue, PR, release or SVN reference. A resolver can use indirect hints without retaining a URL on the selected candidate. The original [OSV inventory](osv/REPORT.md) and [provenance script](provenance.py) address different questions.

### Priority for manual verification

Of these 286, 161 were published through 24 January 2024, 16 from 25 January through 23 July 2024 and 109 later. These are advisory dates compared with the MoreFixes and CVEfixes collection cutoffs. Neither date proves that a CVE was present in the corresponding release.

[priority.csv](priority.csv) lists 187 fixes for the 142 earliest-group advisories with a CVE and a verified direct Git parent for every fix. It ranks the 12 commits mentioning an exact CVE or GHSA identifier first. They represent seven advisories. For example, the [Jenkins plugin commit](https://github.com/jenkinsci/image-tag-parameter-plugin/commit/616d1c9c0d0b533a37d7bc50a469bfb840a2ccd6) mentions CVE-2023-30516. A message reference helps trace attribution but may have been used by the resolver itself. Independent review should check upstream release notes, version lines and the actual scope of the change before accepting a new mapping.

## 188 unresolved links

The [Git audit](ghsa/REPORT.md) covers 121 distinct advisory IDs. Of the 188 links, 140 belong to an advisory with another endpoint or interior match. Nineteen have a repository conflict. The remaining 169 were checked against same-repository fixes. No new endpoint or interior match was found.

Stable patch IDs could be compared on 90 links. There were 171 comparable external/local pairs. Fourteen equal pairs collapse to 11 external links on nine IDs. Of those, three links on **GHSA-2fw5-rvf2-jq56** and **GHSA-2r87-74cx-2p7c** concern advisories without another endpoint or interior match. Review those first for possible backports. An equal patch ID can mask whitespace differences. A different ID does not rule out a backport. The other 98 links have no comparable pair under the single-parent and locally available diff checks.

In discrepancies.csv, outcomes is the set of history relations across candidate tips. The equal_patch_tips column contains the matching local hashes. An empty value with zero patch_comparisons means unchecked. No dataset label was changed.

## Reproduction

Run from the repository root after the [original comparison](../README.md#replay-the-matrix). Keep the original per-source CSVs, archives, local mirrors and matching advisory directories available. Use the source manifests to verify input hashes. The Git comparisons are offline. Per-source evidence stays in workspace/runs/comparison/audit. The last two scripts regenerate the three published CSVs here.

```sh
set -e
a=researches/datasources-comparison/audit
r=workspace/runs/comparison/audit
mkdir -p "$r/morefixes"
.venv/bin/python "$a/osv/audit.py" "$r/osv"
.venv/bin/python "$a/sap/audit.py"
.venv/bin/python "$a/morefixes/scores.py" "$r/sap/evidence.csv" workspace/runs/comparison/20261230T2322Z/morefixes/dump.zip "$r/morefixes/scores.csv"
.venv/bin/python "$a/provenance.py"
.venv/bin/python "$a/exclusions.py"
PYTHONPATH=. .venv/bin/python "$a/ghsa/audit.py"
.venv/bin/python "$a/summarize.py"
.venv/bin/python "$a/priority.py"
```
