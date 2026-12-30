# Maven OSV export analysis

The local export contains **7,322 advisories**, of which 7,320 are GHSA and two are MAL. **3,436** have both a Maven fixed-version event and a commit-shaped reference. **3,412** remain in that group after excluding withdrawn advisories and MAL records. These counts measure available evidence. The number of verified Java/Kotlin source fixes requires checking repositories, release history and changed files.

I parsed every `dataset/Maven/*/osv.json` with isolated Python and the standard library. All files parsed, IDs were unique, and every ID matched its directory. Counts are per distinct advisory unless a row specifies entries or links. Categories can overlap. URL classifications use hostname and path patterns. No URLs were fetched, and no patches were retrieved or executed.

## Field inventory

| Scope | Fields and coverage |
| --- | --- |
| Identity and timing | `id`, `schema_version`, `published`, `modified` on all 7,322. Schema versions 1.9.0 (7,147), 1.9.2 (123), 1.9.3 (43), 1.7.3 (9). Publication years span 2017–2026, with 3,009 dated 2022 and 1,127 dated 2026. |
| Cross-record identity | `aliases` on 7,141, including a CVE on 7,140. There are 7,145 distinct CVE aliases, 11 shared by at least two records. Other alias namespaces include BIT (490 records), PYSEC (90), SNYK (22) and GHSA (21). `related` appears on 44. |
| Narrative and administrative | `summary` and `details` on all records. `withdrawn` on 122 and `credits` with name and type on one. |
| Packages | `affected[].package` with `ecosystem`, `name`, `purl` on every record. Maven accounts for 13,529 of 13,914 affected entries. |
| Versions | `affected[].ranges[].type` and `events` on 7,300. Event keys are `introduced`, `fixed` and `last_affected`. `affected[].versions` occurs on 6,591 overall and 6,585 within Maven. No `GIT` ranges, range `repo` fields or `limit` events. |
| Per-package metadata | `affected[].database_specific.source` on all records. Of 13,529 Maven entries, 13,527 source paths point into the GitHub Advisory Database. `last_known_affected_version_range` on 1,645 records overall and 1,640 within Maven. One record has nested `ghsa`, `cwes` (ID, name, description) and `cvss` (score and vector). |
| References | `references[].type` and `url` on all records. |
| Labels and review | `database_specific` on 7,321. Its `cwe_ids`, `severity` and `github_reviewed` occur on 7,319 each. All observed review flags are true. `github_reviewed_at` on 7,316. `nvd_published_at` is a string on 6,701 and null on 615. Top-level `severity[]` entries have `type` and `score` on 6,845 records. |
| Malicious-package provenance | `database_specific.malicious-packages-origins` on two, with source, import and modification times, and SHA-256. One has origin versions and one has an origin range with an introduced event. |

## Fix discovery

### Version evidence

| Maven evidence | Advisories | Entries where applicable |
| --- | ---: | ---: |
| `ECOSYSTEM` range with `introduced` | 7,300 | 13,465 events |
| At least one `fixed` | 6,162 | 11,510 events |
| At least one `last_affected` | 1,402 | 1,839 events |
| Both `fixed` and `last_affected` across Maven ranges | 287 | |
| More than one distinct Maven `fixed` string | 2,301 | |
| Explicit Maven version list | 6,585 | 682,093 version strings, including repeats across entries |
| No Maven `fixed` and at least one `last_affected` | 1,115 | |
| Maven ranges with only `introduced` | 23 | |
| No Maven range | 22 | |

Across the full export, 5,222 records use `introduced: "0"` and 3,371 use a nonzero introduced value. Some records do both. The 13,465 Maven ranges are all `ECOSYSTEM`. There are 123 `SEMVER` ranges in other ecosystems. Four records have a fixed event somewhere in the record but lack one for Maven. Keep events attached to their package and range and interpret Maven version ordering at that level. Treat zero as the range-start sentinel and `last_affected` as an inclusive affected endpoint. Keep provider-specific range strings as supplementary evidence. A Maven fixed release can contain multiple commits or bundle a fix from a different repository.

### Links and repositories

There are **52,174 reference entries** across **821 hostname buckets**.

| Reference type | Advisories | Links |
| --- | ---: | ---: |
| `WEB` | 7,304 | 39,408 |
| `ADVISORY` | 7,042 | 7,399 |
| `PACKAGE` | 5,366 | 5,366 |
| `ARTICLE` | 1 | 1 |
| `FIX` | 0 | 0 |

| URL shape in references | Advisories | Links |
| --- | ---: | ---: |
| Commit or revision path with 7–64 hex characters | 3,534 | 5,777 |
| Same pattern with a 40-character hash | 3,460 | 5,550 |
| Pull or merge request | 902 | 1,282 |
| Release or tag | 825 | 1,286 |
| Issue or ticket | 2,227 | 2,809 |
| Repository security advisory | 1,441 | 1,489 |
| Blob path | 341 | 438 |
| Compare path | 53 | 58 |
| Patch or diff suffix | 8 | 13 |
| Apache-style numeric SVN revision patterns | 88 | 216 |
| Gitweb or cgit commit patterns | 11 | 14 |

Every hash-shaped commit link is typed `WEB`. Of the 5,777 links, 5,753 are on GitHub, 16 on Bitbucket, six on Gitee, one on hg.python.org and one on gitlab.gnome.org. GitHub appears anywhere in references on 6,228 advisories. A rough GitHub owner/repository extraction from reference paths yields 1,829 distinct candidates across 6,118 records, with multiple candidates on 542. The extraction includes forks, advisory databases and related projects. `PACKAGE` links point to a GitHub owner/repository-shaped path on 5,314 records, of which 4,557 also have a Maven fixed event. Non-GitHub `PACKAGE` hosts include Gitee, Bitbucket, Apache GitBox and SVN. Other common reference hosts include NVD (7,040 records), Openwall (1,772) and Apache mailing lists (1,395). In `details`, commit-shaped HTTP links appear on 215 and PR-shaped links on 104. They supply a link of that shape on three and six records respectively that lack the corresponding reference shape.

| Reference evidence, mutually exclusive | Maven fixed | No Maven fixed | Maven fixed, active GHSA | No Maven fixed, active GHSA |
| --- | ---: | ---: | ---: | ---: |
| Commit and PR | 558 | 33 | 553 | 30 |
| Commit only | 2,878 | 65 | 2,859 | 64 |
| PR only | 286 | 25 | 276 | 22 |
| Neither | 2,440 | 1,037 | 2,397 | 997 |
| Total | 6,162 | 1,160 | 6,085 | 1,113 |

Here “active GHSA” means a GHSA without `withdrawn`. The table uses hash-shaped commit paths and PR/MR paths in `references`. Its “neither” row can still have release notes, legacy revision links, issue discussions or evidence in the prose. Maven fixed events co-occur with release/tag references on 805 records.

## Labels and description quality

| Database severity | Records | CVSS vector availability | Records |
| --- | ---: | --- | ---: |
| MODERATE | 3,472 | V3 only | 5,897 |
| HIGH | 2,459 | V4 only | 518 |
| CRITICAL | 970 | Both | 430 |
| LOW | 418 | Neither | 477 |
| Missing | 3 | | |

There are **332 distinct CWE labels**. Of 7,322 records, 5,949 have one CWE, 1,148 have multiple and 225 have none. The leading labels are CWE-79 (979), CWE-502 (419), CWE-862 (392), CWE-352 (381), CWE-20 (370), CWE-22 (346), CWE-200 (343), CWE-611 (288), CWE-400 (287) and CWE-522 (213). Counts are advisory-level. Preserve each original vector and its version along with the provider's severity. Apply CWE labels to individual files, methods or hunks only where the change supports the assignment.

| Narrative signal | Count or distribution |
| --- | ---: |
| Nonempty summary and details | 7,322 |
| Summary length, min / median / p90 / max characters | 12 / 63 / 98 / 245 |
| Details length, min / median / p90 / max characters | 47 / 371 / 1,448 / 33,906 |
| Details under 100 characters | 111 |
| Details at least 500 characters | 2,490 |
| Details exactly equal to summary after trimming | 8 |
| Markdown headings / fenced blocks | 1,409 / 418 |
| Selected version, patch or mitigation headings | 862 |
| Simple `.java`, `.kt`, `.kts` or `Class#member` text patterns | 870 |

Length and formatting measure structure. A long description can contain release lists, operational instructions or reproduction text with little information about the changed method. The lexical locator count can include unrelated filenames and misses fully qualified symbols in other formats. Extract the affected component, triggering conditions and security impact separately from remediation text. Keep raw text as provenance and sanitize derived problem statements for unnecessary exploit material and answer leakage such as patch links, fixed versions and exact changed lines.

## Project composition

Maven contains **3,336 distinct coordinates**, with 6,396 single-coordinate and 926 multi-coordinate advisories. A further 151 records have affected entries from another ecosystem. The largest non-Maven contributors by affected entries are npm (90), PyPI (87), NuGet (77) and RubyGems (66).

| Maven group family, by coordinate prefix | Advisories | Individual Maven coordinate | Advisories |
| --- | ---: | --- | ---: |
| Apache | 1,661 | `org.jenkins-ci.main:jenkins-core` | 259 |
| Jenkins, including Hudson namespaces | 1,557 | `org.apache.tomcat:tomcat` | 169 |
| Liferay | 314 | `com.liferay.portal:release.portal.bom` | 159 |
| Spring | 279 | `com.liferay.portal:release.dxp.bom` | 125 |
| XWiki | 269 | `org.keycloak:keycloak-services` | 124 |
| Keycloak | 252 | `com.fasterxml.jackson.core:jackson-databind` | 87 |
| Tomcat, included in Apache | 240 | `org.apache.tomcat.embed:tomcat-embed-core` | 83 |
| JetBrains Kotlin group family | 3 | `org.apache.struts:struts2-core` | 73 |

Group-family counts overlap. Leading GitHub repository candidates are `liferay/liferay-portal` (297), `xwiki/xwiki-platform` (238), `jenkinsci/jenkins` (227), `keycloak/keycloak` (210) and `apache/tomcat` (196). The same extraction surfaces `pypa/advisory-database` on 62 records, illustrating why link frequency alone is insufficient to identify upstream. Kotlin group IDs measure publishing identity. Determine source-language coverage from candidate changes and the module that produced the affected artifact.

## Records without a demonstrated Java/Kotlin code fix

| Signal | Records | Interpretation |
| --- | ---: | --- |
| Withdrawn | 122 | Exclude as standalone positives. 77 still have a fixed event somewhere and 28 have a commit-shaped reference. Follow confirmed replacements when available. |
| MAL record | 2 | Malicious artifact cases. MAL-2025-191470 concerns `org.mvnpm:posthog-node` and MAL-2025-2552 concerns `io.github.leetcrunch:scribejava-core`. |
| No Maven fixed event | 1,160 | Unresolved by Maven version metadata. Some still have commits or PRs. |
| No-fix or unpatched wording | 154 | 23 still have Maven fixed events. Check whether wording applies to another branch or is historical. GHSA-6vwp-35w3-xph8 is a no-fix review candidate. |
| Operational mitigation wording | 1,325 | Terms such as workaround, disable and configuration often coexist with source patches. Review for mitigation-only cases. |
| Dispute, false-positive or withdrawal wording | 114 | 109 also have structured withdrawal. Check the five remaining records before using them as positives. |
| Retirement or unsupported wording | 171 | Review for end-of-life and migration-only remediation. |
| Explicit dependency-update phrasing | 3 | All three have Maven fixed events. A narrow wording check supplies triage candidates. Inspect the material change to count dependency-only fixes. |
| Native or non-JVM wording | 275 | Mentions of native code, JNI, JavaScript, WebJars or Electron. Determine the affected source language from the patch. |
| WebJars group prefix / BOM or parent artifact suffix | 48 / 390 | Artifact-level cues for vendored assets and aggregate coordinates. A sibling module or upstream project can still contain the relevant code fix. |

These categories overlap. Treat prose and coordinate matches as review queues. The metadata cannot establish corpus-wide totals for configuration-only, dependency-only, build-only, or non-JVM fixes. Verified examples in the target format require a source delta with before and after context.

## Implications for the pipeline

1. **Start with the 3,412 active GHSAs with both a commit-shaped reference and a Maven fixed event.** Rank candidates by whether the repository owns the artifact and whether the commit is explicitly connected to the advisory and present on the corresponding release branch. A linked hash can also identify the introduction, a test, a backport or an unrelated change.
2. **Handle release and PR evidence independently.** Use merged PR history for the 276 active records with a fixed event and a PR but no hash-shaped commit reference. For the 2,397 fixed-version records with neither shape, resolve package ownership from repository links, published SCM metadata and provider advisories, then map versions to branch-specific tags. Include legacy revision links, release notes and issue discussions. Narrow a release diff to changes with independent advisory and module evidence.
3. **Record provenance at the package and branch level.** Retain ID, aliases, PURL, version range, upstream repository, fixed revision, its chosen parent and the evidence tying those revisions to the artifact. Review merge parents and multi-commit fixes explicitly. The 2,301 records with multiple distinct Maven fixed strings are a reason to preserve branch mappings and identify backport families.
4. **Build file, method and hunk examples from the same verified before/after pair.** Check artifact-to-module mapping and actual file language. Identify the security-relevant changes and retain context for fixes spread across symbols or files. Track tests, dependency-only bumps, configuration, vendored code and operational mitigation during review so they do not become mislabeled Java/Kotlin source positives.
5. **Group splits by vulnerability and repository.** Link GHSA/CVE aliases and confirmed duplicates, cluster backports and group all granularities of an example together. Use repository-level holdouts when measuring generalization. Report coverage by repository, language, CWE, severity, evidence tier and publication year so large families and the 2022 publication concentration are visible.
6. **Keep the advisory text as untrusted input.** Treat reference URLs and prose as evidence to parse. Store descriptions and labels with provenance, and derive the learner-facing problem from defensive context and verified behavior. Track resolution outcomes so later measurements can distinguish candidate references, verified source fixes and records closed for a different remediation type.
