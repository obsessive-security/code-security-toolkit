# 01: Schema and field inventory of the osv.dev Maven export

Scope: every `dataset/Maven/<id>/osv.json` file (7322 records), read-only.
Scripts (stdlib, run with `python3 -I`): `inventory.py`, `details.py`, `followup.py`, `followup2.py` in the session scratchpad `agent-schema/`.
All 7322 files parse. For every record, the `id` matches the directory name. No file is missing.

## 1. Record population

| Item | Count |
|---|---|
| Records | 7322 |
| `GHSA-*` | 7320 |
| `MAL-*` (OpenSSF malicious packages) | 2 (`MAL-2025-191470`, `MAL-2025-2552`) |
| Withdrawn (`withdrawn` set) | 122 (1.7%) |
| Live (not withdrawn) | 7200 |
| `schema_version` | `1.9.0`: 7147, `1.9.2`: 123, `1.9.3`: 43, `1.7.3`: 9 |

The 9 `1.7.3` records are the 2 MAL records and 7 old GHSA records: `GHSA-2xcm-h7vv-g8m9`, `-6v9v-3f4c-cjgx`, `-g7h2-wf29-2rw6`, `-g8pg-qrvm-wgh2`, `-jwvw-v7c5-m82h`, `-vmm8-82m2-pcp5`, `-xgxp-9x8p-gcw4`. These carry most of the structural outliers (see section 9).

## 2. Every JSON path

`records` = records containing the path at least once. `occ` = total occurrences.

| Path | records | % | occ | type | examples |
|---|---|---|---|---|---|
| `schema_version` | 7322 | 100 | 7322 | str | `1.9.0` |
| `id` | 7322 | 100 | 7322 | str | `GHSA-222w-xmc5-jhp3` |
| `published` | 7322 | 100 | 7322 | str | `2025-08-12T15:31:19Z` |
| `modified` | 7322 | 100 | 7322 | str | `2025-08-12T21:42:27.240895Z` |
| `withdrawn` | 122 | 1.7 | 122 | str | `2025-01-16T23:09:01Z` |
| `aliases` | 7141 | 97.5 | 7141 | list | |
| `aliases[]` | 7141 | 97.5 | 7821 | str | `CVE-2025-43735`, `BIT-jenkins-2025-59475` |
| `related` | 44 | 0.6 | 44 | list | |
| `related[]` | 44 | 0.6 | 49 | str | `CVE-2024-32888` |
| `summary` | 7322 | 100 | 7322 | str | never empty |
| `details` | 7322 | 100 | 7322 | str | never empty, Markdown |
| `severity` | 6845 | 93.5 | 6845 | list | |
| `severity[].type` | 6845 | 93.5 | 7275 | str | `CVSS_V3`, `CVSS_V4` |
| `severity[].score` | 6845 | 93.5 | 7275 | str | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` (vector, not number) |
| `affected` | 7322 | 100 | 7322 | list | |
| `affected[]` | 7322 | 100 | 13914 | dict | |
| `affected[].package.ecosystem` | 7322 | 100 | 13914 | str | `Maven`, `npm`, `NuGet`, ... |
| `affected[].package.name` | 7322 | 100 | 13914 | str | `com.liferay.portal:release.portal.bom` |
| `affected[].package.purl` | 7322 | 100 | 13914 | str | `pkg:maven/com.liferay.portal/release.portal.bom` |
| `affected[].ranges` | 7300 | 99.7 | 13847 | list | always exactly 1 element when present |
| `affected[].ranges[].type` | 7300 | 99.7 | 13847 | str | `ECOSYSTEM`, `SEMVER` |
| `affected[].ranges[].events[]` | 7300 | 99.7 | 27574 | dict | one key per event |
| `affected[].ranges[].events[].introduced` | 7300 | 99.7 | 13847 | str | `0`, `7.4.0` |
| `affected[].ranges[].events[].fixed` | 6166 | 84.2 | 11854 | str | `7.4.3.132` |
| `affected[].ranges[].events[].last_affected` | 1403 | 19.2 | 1873 | str | `2024.q4.7` |
| `affected[].versions` | 6591 | 90.0 | 12058 | list | |
| `affected[].versions[]` | 6591 | 90.0 | 692869 | str | `7.4.1-1` |
| `affected[].database_specific.source` | 7322 | 100 | 13914 | str | GHSA repo URL of source JSON |
| `affected[].database_specific.last_known_affected_version_range` | 1645 | 22.5 | 2666 | str | `<= 7.4.3.131`, `< 1.10.5` |
| `affected[].database_specific.cvss.{score,vectorString}` | 1 | 0.0 | 2 | float/str | only `GHSA-g7h2-wf29-2rw6` |
| `affected[].database_specific.cwes[].{cweId,name,description}` | 1 | 0.0 | 2 | str | only `GHSA-g7h2-wf29-2rw6` |
| `affected[].database_specific.ghsa` | 1 | 0.0 | 2 | str | only `GHSA-g7h2-wf29-2rw6` |
| `references` | 7322 | 100 | 7322 | list | |
| `references[].type` | 7322 | 100 | 52174 | str | `WEB`, `ADVISORY`, `PACKAGE`, `ARTICLE` |
| `references[].url` | 7322 | 100 | 52174 | str | |
| `database_specific` | 7321 | 100 | 7321 | dict | missing only in `GHSA-g7h2-wf29-2rw6` |
| `database_specific.severity` | 7319 | 100 | 7319 | str | `MODERATE` |
| `database_specific.cwe_ids` | 7319 | 100 | 7319 | list | may be empty |
| `database_specific.cwe_ids[]` | 7097 | 96.9 | 8389 | str | `CWE-79` |
| `database_specific.github_reviewed` | 7319 | 100 | 7319 | bool | always `true` |
| `database_specific.github_reviewed_at` | 7316 | 99.9 | 7316 | str | |
| `database_specific.nvd_published_at` | 7316 | 99.9 | 7316 | str or null | 615 nulls |
| `database_specific.malicious-packages-origins[]` | 2 | 0.0 | 2 | dict | MAL only: `source`, `sha256`, `import_time`, `modified_time`, optional `ranges`, `versions` |
| `credits[].{name,type}` | 1 | 0.0 | 1 | str | `MAL-2025-2552` only: `Socket`/`FINDER` |

Paths that never occur, although the OSV schema allows them:

- `upstream`
- `affected[].ecosystem_specific`
- `affected[].severity`
- `ranges[].repo`
- `GIT` range type
- `limit` event
- `credits` (except 1 MAL record)
- `references` of type `FIX`, `REPORT`, `EVIDENCE`, `GIT`, `PACKAGE` with git URL types

There is no machine-readable fix commit anywhere in the data.

Top-level key layouts: 6627 records have the full set with `severity`. 437 lack `severity`. 71 lack `aliases`. 40 have `related`. 76 are withdrawn with `severity`.

## 3. `affected[]` structure

### 3.1 Entries and packages per advisory

GHSA represents each version range as a **separate `affected[]` entry**. Every entry has at most one `ranges[]` element. A package with several vulnerable branches repeats in several entries.

| `affected[]` entries per record | records |
|---|---|
| 1 | 4478 |
| 2 | 1438 |
| 3 | 657 |
| 4 | 288 |
| 5-9 | 384 |
| 10-36 | 77 |

Max: 36 entries.

| Distinct Maven packages per record | records |
|---|---|
| 1 | 6396 (87.4%) |
| 2 | 615 |
| 3 | 203 |
| 4-18 | 108 |

- Multi-range advisories: in 2272 records (31.0%), at least one package appears in more than one `affected[]` entry. Entries per (record, package): 1 x6496, 2 x1511, 3 x801, 4 x286, 5 x119, 6 x30, 7 x5, 11, 12 and 16 x1 each. Max 16 in `GHSA-rcjc-c4pj-xxrp` (Apache Derby, one entry per 10.x branch).
- `ranges[]` length: 1 in 13847 entries, absent in 67, never more than 1.

### 3.2 Ecosystems inside a "Maven" export

| ecosystem | `affected[]` entries |
|---|---|
| Maven | 13529 |
| npm | 90 |
| PyPI | 87 |
| NuGet | 77 |
| RubyGems | 66 |
| Packagist | 29 |
| Go | 19 |
| SwiftURL | 13 |
| crates.io | 2 |
| Pub, Hex | 1 each |

151 records also list non-Maven packages. Examples: bootstrap/jquery advisories that cover webjars plus npm/NuGet/RubyGems, and pyspark. Every record has at least one Maven package.

### 3.3 Range types and events

| range type | count |
|---|---|
| `ECOSYSTEM` | 13724 (all Maven ranges plus some PyPI/NuGet/RubyGems/Packagist/Pub/npm) |
| `SEMVER` | 123 (only non-Maven: npm, Go, crates...) |
| `GIT` | 0 |

Event shapes, which are always ordered and start with `introduced`:

| shape | ranges |
|---|---|
| `introduced, fixed` | 11854 |
| `introduced, last_affected` | 1873 |
| `introduced` only (no upper bound) | 120 |
| no ranges at all (versions only) | 67 entries |

- No range contains both `fixed` and `last_affected`. No range has more than one `fixed`. No event uses `limit`.
- `introduced: "0"` ("all versions before") occurs in 6277 of 13847 ranges (45.3%).
- No `introduced == fixed`. No version string is empty or contains whitespace. None has a leading `v`.

### 3.4 Fixed vs last_affected per record

| record-level status | records |
|---|---|
| every affected entry has `fixed` | 5834 (79.7%) |
| some entries `fixed`, others not | 332 (4.5%) |
| no `fixed` at all, only `last_affected` | 1103 (15.1%) |
| no `fixed`, only `introduced` (open-ended) | 23 |
| no `fixed`, versions-only (no ranges) | 22 |
| mixed no-fix shapes | 8 |

Live records with at least one `fixed` version: 6089 of 7200 (84.6%). **1111 live records (15.4%) have no fixed version anywhere.**

### 3.5 `versions[]` (explicit enumerations)

- Present in 12058 of 13914 entries (86.7%) and in 6591 records.
- Never empty. No duplicates. 692869 strings in total.
- Size per entry: p50 17, p90 145, p99 620, max 2765.
- Histogram: 1 → 766; 2-10 → 3738; 11-50 → 4440; 51-200 → 2338; 201-1000 → 735; >1000 → 41.
- A `fixed` version never appears in the same entry's `versions[]`, so the list is consistent with the ranges.
- `versions[]` is missing in 1666 `introduced, fixed` entries, 182 `introduced, last_affected` entries and 8 introduced-only entries. Version enumeration must not depend on it.
- 67 entries (47 records, none withdrawn) have **no `ranges`, only `versions` with exactly 1 version**. Example: `GHSA-2q39-w2hw-2pjm` `org.infinispan:infinispan-query` `["15.1.0.Dev01"]`.

### 3.6 `affected[].database_specific.last_known_affected_version_range`

This field is present on 2666 entries in 1645 records. It is GitHub's raw upper bound.

| op | events in the same entry | count |
|---|---|---|
| `<= V` | `introduced, fixed` | 2483 |
| `< V` | `introduced, fixed` | 71 |
| `< V` | `introduced` only | 112 |

The last row is important. 112 of the 120 open-ended ranges still carry an upper bound here. Example: `GHSA-264p-99wq-f4j6` `ion-java` has `< 1.10.5` with only `introduced: 0`. In practice, V is the first unaffected version, so it is a usable fix-version hint. The `<= V` form gives the last vulnerable version when `fixed` is a later release.

## 4. Package names

- 3336 distinct Maven names. 1178 distinct groupIds.
- All Maven names match `groupId:artifactId` (`[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+`).
- Every `purl` equals `pkg:maven/<groupId>/<artifactId>` exactly. There are 0 mismatches and no case-duplicate names.
- Oddities:
  - 61 names contain uppercase letters, for example `net.dv8tion:JDA`, `org.jenkins-ci.plugins:jobConfigHistory`, `RPD:bmc-rpd`.
  - Some groupIds have no dot. Most are legacy (`commons-io`, `log4j`, `xalan`, `bouncycastle`). Some are suspicious: `RPD:bmc-rpd`, `egor-n:fabric-beta-publisher`, `cprice404:pipeline-classpath`.
  - 108 Scala artifacts carry a `_2.12`/`_2.13`/`_3` suffix. Some suffixes even include a Scala pre-release version: `akka-http-core_2.13.0-RC3`, `spray-json_2.12.0-M5`, `fs2-io_2.12.0-M4`, `lift-webkit_2.8.0`.
  - One upstream typo: `com.typesafe.akka:aakka-http-core_2.13.0-M3`.
  - Non-JVM-source artifacts: `org.webjars*` (49 names, repackaged JS), `org.mvnpm` (1, repackaged npm).
  - Aggregator artifacts that hold no code: `*parent*` (61), `*bom*` (8), `*-all`, `*dist*`. Examples: `release.portal.bom`, `keycloak-parent`, `openmeetings-parent`.
- Concentration: Jenkins dominates. `org.jenkins-ci.plugins` appears in 1053 records, `org.jenkins-ci.main` in 266, `io.jenkins.plugins` in 120. Next come `org.keycloak` (252), `org.xwiki.platform` (237), `org.apache.tomcat` (224) and `com.liferay.portal` (218).
- Top packages: `jenkins-core` 259, `tomcat` 169, `release.portal.bom` 159, `release.dxp.bom` 125, `keycloak-services` 124, `jackson-databind` 87.

## 5. Dates

| field | count | min | max | format |
|---|---|---|---|---|
| `published` | 7322 | 2017-10-24 | 2026-12-11 | always `YYYY-MM-DDTHH:MM:SSZ` |
| `modified` | 7322 | 2021-12-16 | 2026-12-12 | mixed precision: 0 (182), 3 (10), 6 (5443) or 9 (1687) fractional digits |
| `withdrawn` | 122 | 2019-04-26 | 2026-11-06 | mostly second precision, 4 with microseconds |
| `database_specific.github_reviewed_at` | 7316 | 2019-04-22 | 2026-12-12 | second precision |
| `database_specific.nvd_published_at` | 6701 non-null, 615 null | 2000-10-20 | 2026-12-09 | second precision |

- `published` by year: 2017: 3, 2018: 250, 2019: 159, 2020: 151, 2021: 394, 2022: 3009, 2023: 951, 2024: 565, 2025: 713, 2026: 1127. 2022-05 alone has 1940 records. That month is GitHub's bulk import of older CVEs, so `published` is not the disclosure date for old issues. Use `nvd_published_at` or the CVE year instead.
- Anomalies:
  - `GHSA-j7c3-96rf-jrrp` has `published` (21:01:51) later than `modified` (18:57:47).
  - In 824 records, `github_reviewed_at` is slightly before `published`.
  - `nvd_published_at` is null in 615 records, 210 of them published in 2026.
  - 74 records have `nvd_published_at` but no CVE alias.
- Do not parse `modified` with a fixed `strptime` format. Nanosecond precision breaks `%f`.

## 6. Identifiers: aliases and related

- `aliases` is absent in 181 records and never an empty list. Lengths: 1 → 6526, 2 → 576, 3 → 31, 4 → 5, 5/8/17 → 1 each.
- Alias prefixes: CVE 7156, BIT (Bitnami) 517, PYSEC 91, GHSA 22, SNYK 22, GO 9, plus 1 each of A, ASB, DRUPAL, HSEC.
- Records without any CVE: 182. These are the 181 without aliases and 1 with only a GO id.
- Records with more than 1 CVE: 10. For example, `GHSA-5f42-97gr-vfhq` has 8 CVEs.
- 11 CVEs are shared by 2 GHSA records. These records point to each other through GHSA aliases: duplicates or split advisories.
- `related`: 44 records with 49 ids (CVE 47, RUSTSEC 1, HSEC 1).

## 7. Severity and CWE

- `database_specific.severity` label: MODERATE 3472, HIGH 2459, CRITICAL 970, LOW 418, missing 2 (MAL).
- `severity[]`:
  - V3 only: 5897
  - V4 only: 518
  - V3 + V4: 430
  - none: 477 (mostly labelled MODERATE)
- CVSS versions: 3.1 → 5202, 3.0 → 1125, 4.0 → 948. The `score` is always a vector string, never a number, and the type always matches its prefix.
- `cwe_ids` per record: 0 → 222, 1 → 5949, 2 → 1030, 3+ → 118 (max 8). 332 distinct CWEs. All match `CWE-\d+`.
- Top CWEs: 79 (979), 502 (419), 862 (392), 352 (381), 20 (370), 22 (346), 200 (343), 611 (288), 400 (287), 522 (213), 863 (206), 94 (185), 287 (172), 918 (153), 770 (146), 89 (118).

## 8. Text and references

### 8.1 summary and details

- `summary` length: 12 to 245 characters, median 63.
- `details` length: 47 to 33906 characters. p10 177, median 371, p90 1448, p99 5911.
- In 8 records `summary == details`.
- `details` is Markdown:
  - 1409 records use headings. GHSA template sections: Impact 1163, Workarounds 748, Patches 745, References 545, Summary 398, Details 277, PoC/Proof of Concept 215, Credit 144.
  - 422 records contain code fences. Fence languages: untagged 1638, `java` 479, `bash` 129, `xml` 29, `scala` 16, `kotlin` 12, `diff` 9.
  - 752 records contain non-ASCII characters.
  - 1345 live records say "fixed in", "patched in" or "upgrade to".
  - 256 records embed GitHub commit URLs in `details`. Only 3 live records have a commit URL there and nowhere in `references`.
  - Kotlin is mentioned in 27 records, Java in 1183.
- The text is untrusted free text from advisory authors. It contains code samples, URLs and PoC payloads.

### 8.2 references

- Per record: 1 to 257, median about 5. 52174 in total, 0 duplicate URLs within a record.
- Types: WEB 39408, ADVISORY 7399, PACKAGE 5366, ARTICLE 1 (MAL). **There is no `FIX` type.** Fix commits are just `WEB` links.
- `PACKAGE` appears 0 or 1 times per record. 5366 records (73.3%) have one. Its host is github.com in 5315 cases, plus gitee 17, bitbucket 13, gitbox/svn.apache 7.
- 11 references are not URLs, all of type `PACKAGE`:
  - `spring-projects/spring-security`, `apache/cayenne`, `jython/frozen-mirror`, `apache/commons-configuration`
  - `github.com/opendaylight/odlparent`, `github.com/spring-projects/spring-authorization-server`
  - three `ttps://github.com/...` (missing `h`)
  - `scm:git:git@nmp.app:snmp4j-agent.git`
  - a CVSS vector string (`GHSA-449w-c77c-vmf6`)
- 6068 references use `http://`.
- Top hosts: github.com 17143, lists.apache.org 7323, nvd.nist.gov 7052, access.redhat.com 2877, openwall 1895, oracle 1615, jenkins.io 1778 (www + bare).
- GitHub URL kinds: commit 5729, other/repo-root 6021, security/advisories 1491, pull 1288, releases 1258, issues 821, blob 434, tree 114, compare 58.
- Commit URLs:
  - 231 GitHub commit URLs do not use a 40-hex SHA. There are 9-char Struts/ActiveMQ short SHAs, truncated 39-char SHAs (143), over-long ones (`.../commit/28726cc2e63bed68771f5eb0f65a78dc7080571823`, 42 chars) and a `.patch` suffix.
  - 55 commit URLs carry `#diff-...` or `?` suffixes.
  - Non-GitHub commit links: bitbucket 17, gitbox/git-wip-us/git1-us-west.apache.org 19, gitee 6, plus single links on Eclipse, GNOME GitLab, Gerrit and cgit.
- Distinct GitHub commits per record: 0 → 3836, 1 → 2379, 2 → 581, 3 → 317, 4-22 → 210.
- In 46 of the 2937 records with both a PACKAGE repo and commit links, no commit is in the PACKAGE repo. Typical causes: forks, renamed orgs, and upstream libraries.

### 8.3 Fix-source availability (live records, 7200)

| best available pointer | records |
|---|---|
| commit link in `references` (GitHub or other forge) | 3512 (48.8%) |
| PR link only | 296 (4.1%) |
| commit URL only in `details` | 3 |
| only a PACKAGE repo, so the fix must be found from version tags or diffs | 2096 (29.1%) |
| no repo or commit information at all | 1293 (18.0%) |

## 9. Surprising, inconsistent or malformed items

1. **`GHSA-g7h2-wf29-2rw6`** (schema 1.7.3, withdrawn) has no top-level `database_specific`. Instead it has per-affected `cvss`, `cwes` and `ghsa`, and `source` points to a flat `.../main/GHSA-g7h2-wf29-2rw6.json` path. The legacy layout covers 4 `source` URLs outside `advisories/github-reviewed/`.
2. Records `GHSA-6v9v-3f4c-cjgx`, `GHSA-vmm8-82m2-pcp5` and `GHSA-xgxp-9x8p-gcw4` (1.7.3) lack `github_reviewed_at` and `nvd_published_at`.
3. MAL records have no severity and no CWE. `MAL-2025-191470` has no `ranges`, only `versions: ["4.18.1"]`. `MAL-2025-2552` has `introduced: 0` with no end. Both are malware, not vulnerable code with a fix. Exclude them.
4. Malformed `PACKAGE` references: 11, as listed in 8.2.
5. Truncated or padded commit SHAs: 231.
6. `published > modified` in `GHSA-j7c3-96rf-jrrp`.
7. Scala pre-release versions encoded into artifactIds, and the `aakka-http-core` typo.
8. Withdrawn records keep full data: 103 of 122 still have `severity` and 77 have `fixed` versions. You must filter on the presence of `withdrawn`.
   - 77 withdrawn records have summary "Duplicate Advisory: ...". The rest are "Withdrawn Advisory: ..." or keep their original title.
   - 2 live records (`GHSA-9623-mj7j-p9v4`, `GHSA-p83c-4wj9-p6w9`) mention "Duplicate" in the summary, but are not withdrawn.
9. 615 null `nvd_published_at` values. The key is present with a null value, not absent.
10. Non-Maven packages (385 entries) sit inside Maven records.

## 10. Implications for the pipeline

1. **Filter first:**
   - Drop the 122 withdrawn records and the 2 MAL records. This leaves 7198 candidate GHSA advisories.
   - Inside each record, keep only `affected[]` entries with `ecosystem == "Maven"`. 385 entries are npm/PyPI/NuGet etc.
   - Merge CVE-shared duplicates: 11 CVEs appear in 2 records.
2. **Group `affected[]` by package.** One package can have up to 16 entries, one per release branch. A record can therefore have several valid fix versions and several fix commits, one per backport branch. Model an advisory as a list of (package, introduced, fixed or last_affected) triples. Do not assume a single fix.
3. **Fix-version resolution order:**
   1. `events.fixed` (11854 ranges)
   2. `database_specific.last_known_affected_version_range` with `<` op (183 entries, 112 of them the only hint)
   3. `last_affected` plus the next released version (1873 ranges)
   4. otherwise, none

   About 15% of live advisories have no `fixed` version. They need an LLM or manual search, or should be dropped from the version-diff path.
4. **Do not rely on `versions[]`.** It is missing in 13.3% of entries, can be very large (max 2765, total 693k strings), and 67 entries are versions-only. Use Maven Central metadata for ordering, and implement Maven `ComparableVersion` semantics. Version strings include `.Final`, `.RELEASE`, `-M1`, `.fp1`, `2024.Q4.7`/`2024.q4.7`, `-ga112`, `-incubating`.
5. **Fix commits are not structured.** There is no `FIX` reference type and no `GIT` range. Mine `references[].url` with a regex for:
   - GitHub `/commit/<sha>` and `/pull/<n>`
   - GitLab `/-/commit/`
   - Bitbucket `/commits/`
   - gitbox `;h=`
   - Gerrit `/+/`

   Normalize URLs: strip `#diff-…`, `?…` and `.patch`. Resolve short or truncated SHAs through the API. Treat SHAs that are not 40 hex characters as prefixes and validate them.

   Expect direct commit links for about 49% of live advisories and PR-only links for 4%. About 29% need a tag-diff between the last vulnerable and the fixed release, using the `PACKAGE` repo. About 18% have no repo at all and need a groupId-to-SCM lookup from the Maven POM `<scm>`.
6. **Repo discovery:** use the `PACKAGE` reference (73%), but sanitize it. It can be a bare `owner/repo`, can miss the `h` in `https`, can be `scm:git:` or garbage. Fall back to the owner/repo of commit links, `/security/advisories/` URLs (1480 records) and the POM `<scm>`. In 46 records, the commits live in a different repo than PACKAGE. Prefer the commit's repo.
7. **Multiple commits per advisory are common.** 1108 records have at least 2 distinct GitHub commits, up to 22. These are usually backports or multi-part fixes. Dedupe backports by patch-id, and keep the commit on the branch that matches the chosen fixed version.
8. **Language filter is required downstream.** Do not assume the code is Java:
   - Scala artifacts: 108 `_2.x`/`_3` names
   - webjars/mvnpm: JS
   - BOM/parent POMs: no code (Liferay `release.*.bom` packages alone are in 203 records)
   - Jenkins (`org.jenkins-ci*`, `io.jenkins*`, `org.jvnet.hudson*`): 1557 records, often Jelly/Groovy/JS for XSS fixes

   Map BOM or parent coordinates to the real module through the fix commit, not through the package name.
9. **Dataset balance:** Jenkins, Keycloak, XWiki, Tomcat and Liferay together make up a large share of records. CWE-79 alone is in 979 records. Consider capping per project or per CWE so the reviewer model does not overfit to Jenkins XSS.
10. **Useful labels already present:** CWE ids (96.9% of records have at least 1), a severity label (100% of GHSA), CVSS vectors (93.5%), and GHSA-template sections in `details` (Impact, Patches, Workarounds, Impact 16%, Patches/Workarounds about 10%, PoC 3% of records). PoC sections and ```java fences (479) give the LLM agent concrete exploit context. Treat all `details` text as untrusted input in agent prompts, because it contains attacker-style payloads.
11. **Dates:** use `nvd_published_at` (or the CVE year) for disclosure chronology, not `published`. 41% of records have `published` in 2022, and 26.5% (1940) in the 2022-05 bulk import alone. Parse timestamps with a tolerant ISO parser because `modified` has nanosecond precision. Handle `nvd_published_at: null`.
12. **Incremental refresh:** `modified` goes up to 2026-12-12, and 55 records changed in 2026-12 alone. Key cached downstream artifacts on (`id`, `modified`) so re-downloads invalidate only the changed advisories.
