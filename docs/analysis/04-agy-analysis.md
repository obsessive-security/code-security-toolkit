# OSV Maven Export Analysis for Java/Kotlin Security PR Review Dataset

**Scope:** Independent analysis of all **7,322** JSON records in `dataset/Maven/<id>/osv.json` (0 parse errors) to inform a pipeline extracting `(problem, vulnerable_code, fixed_code)` training pairs at file, method, and diff-hunk granularity for a Java/Kotlin security PR review model.

---

## 1. Executive Summary

| Headline Metric | Count | Share of 7,322 |
|---|---:|---:|
| Total records (`GHSA-*`: 7,320; `MAL-*`: 2) | 7,322 | 100.0% |
| Active (non-withdrawn) records | 7,200 | 98.3% |
| Clean Java/Kotlin candidates (excl. withdrawn, malware, WebJars, non-Java/Kotlin JVM langs, native/JNI) | 7,017 | 95.8% |
| **Actionable Java/Kotlin pool** (direct commit, PR/compare, or fixed version) | **6,030** | **82.4%** |
| — **Tier 1 (direct commit/SVN ref in `references[]`)** | **3,427** | **46.8%** (48.8% of clean) |
| — **Tier 2 (PR / MR / compare / Gerrit ref, no commit ref)** | **291** | **4.0%** (4.1% of clean) |
| — **Tier 3 (clean source repo + `fixed` version, no commit/PR)** | **1,476** | **20.2%** (21.0% of clean) |
| — **Tier 4 (Maven coordinates + `fixed` version only)** | **836** | **11.4%** (11.9% of clean) |
| Unfixed clean Java/Kotlin records with no commit/PR (Tier 5 + Tier 6) | 987 | 13.5% |

**Five critical findings that immediately shape pipeline design:**
1. **Zero OSV `FIX` references and zero `GIT` ranges:** `references[].type` contains **0** `"FIX"` entries and `affected[].ranges[].type` contains **0** `"GIT"` entries. Because 99.97% of records come from GitHub Advisory Database (GHSA), every commit, PR, compare, and release URL is stored under `type: "WEB"`. URL-pattern classification is mandatory.
2. **Nearly half of the export (3,567 total; 3,427 clean Java/Kotlin) already links directly to a fixing commit**, and another 291 link to a PR/compare/Gerrit change. Together, **3,718 clean records (50.8%)** are 0–1 API hops from ground-truth diffs; another **2,312 (31.6%)** have a `fixed` version (92.0% also have enumerated vulnerable `versions[]` enabling exact `last_vulnerable -> fixed` tag or Maven `-sources.jar` diffing).
3. **Severe project concentration & leakage risk:** Two organizations—**Jenkins** (`1,557` records, 21.3%) and **Apache** (`1,662` records, 22.7%)—account for **44.0%** of the entire export. Top 10 GitHub repos hold **33.0%** of all Tier 1 commit records; **242 GitHub commit SHAs** are shared across **425** clean Tier 1 records. Splitting randomly by advisory ID will cause heavy train/test leakage.
4. **Kotlin is nearly absent (<0.5%):** Only **13** records explicitly target Kotlin packages (`kotlin-stdlib`, `ktor`, `pubnub-kotlin`, etc.) and only **37 (0.5%)** mention Kotlin/Ktor/JetBrains/`.kt` anywhere. A Maven-OSV-only dataset trains an overwhelmingly Java model; Kotlin coverage must be supplemented separately.
5. **Non-code traps exist both inside metadata and inside diffs:** 1,292 records (17.6%) are eliminated before cloning (withdrawn, malware, WebJars/JS, Scala/Groovy/Clojure/JRuby, native/JNI, unfixed). Inside the remaining 6,030, post-diff filtering must still remove frontend/template-only fixes (JSP/Jelly/JS/Freemarker/Velocity — 8.5% text signal), bundled/transitive dependency bumps (86 records citing an upstream CVE + dependency wording), and **79 "incomplete fix" records** whose parent CVE's "fixed" code remained vulnerable.

---

## 2. Field Inventory & Schema Audit

### 2.1 Corpus Composition & Timestamps

- **ID Prefixes:** `GHSA-*` = **7,320** (99.97%); `MAL-*` = **2** (0.03%: `MAL-2025-191470` for `org.mvnpm:posthog-node`, `MAL-2025-2552` for `io.github.leetcrunch:scribejava-core`).
- **Schema Versions:** `1.9.0` = 7,147 (97.6%), `1.9.2` = 123 (1.7%), `1.9.3` = 43 (0.6%), `1.7.3` = 9 (0.1%).
- **Withdrawn:** **122** records (1.7%) carry a `withdrawn` timestamp.
- **Review Status:** `database_specific.github_reviewed == true` on **7,319** records (99.96%); absent on the 2 `MAL-*` records and 1 withdrawn outlier (`GHSA-g7h2-wf29-2rw6`). There are **0** unreviewed GHSA records in this export.
- **Historical Backfill Effect in `published`:** `published` spikes artificially in **2022** (**3,009** records, 41.1%) due to GitHub's bulk Maven CVE backfill. Actual vulnerability age (by earliest CVE year, spanning 2000–2026) is much smoother:

| Period (by CVE year, fallback `published`) | Records | Share | Has Commit (T1) | T1 Rate | Has PR/Compare/Gerrit Only (T2) | Has `fixed` Version |
|---|---:|---:|---:|---:|---:|---:|
| 2000–2010 | 141 | 1.9% | 53 | 37.6% | 0 | 117 (83.0%) |
| 2011–2015 | 411 | 5.6% | 246 | 59.9% | 2 | 401 (97.6%) |
| 2016–2018 | 879 | 12.0% | 405 | 46.1% | 30 | 823 (93.6%) |
| 2019–2021 | 1,706 | 23.3% | 730 | 42.8% | 95 | 1,442 (84.5%) |
| 2022–2023 | 1,867 | 25.5% | 791 | 42.4% | 101 | 1,362 (73.0%) |
| 2024–2026 | 2,318 | 31.7% | 1,342 | 57.9% | 95 | 2,021 (87.2%) |
| **Total** | **7,322** | **100.0%** | **3,567** | **48.7%** | **323** | **6,166 (84.2%)** |

### 2.2 Complete Recursive Field Inventory

| JSON Path | Records Present | % | Observed Value Types (total occurrences) | Notes for Pipeline |
|---|---:|---:|---|---|
| `id` | 7,322 | 100.0% | `str` (7,322) | Primary key (`GHSA-*`, 2 `MAL-*`) |
| `schema_version` | 7,322 | 100.0% | `str` (7,322) | `1.7.3`–`1.9.3` |
| `published` / `modified` | 7,322 | 100.0% | `str` (7,322 each) | ISO-8601 UTC; `published` has 2022 backfill spike |
| `summary` | 7,322 | 100.0% | `str` (7,322) | Always non-empty; median 63 chars |
| `details` | 7,322 | 100.0% | `str` (7,322) | Always non-empty; median 371 chars (54 words) |
| `withdrawn` | 122 | 1.7% | `str` (122) | Hard exclusion signal |
| `aliases` | 7,141 | 97.5% | `list[str]` (7,141) | 7,140 contain ≥1 CVE; 182 records have no CVE |
| `related` | 44 | 0.6% | `list[str]` (44) | Related advisories (cluster for dedup/splits) |
| `upstream` | 0 | 0.0% | — | Never populated |
| `credits` | 1 | 0.0% | `list[dict]` (1) | Only `MAL-2025-2552` (`type: "FINDER"`) |
| `severity` | 6,845 | 93.5% | `list[dict]` (6,845) | 7,275 entries: `CVSS_V3` (6,327) & `CVSS_V4` (948) |
| `severity[].type` / `.score` | 6,845 | 93.5% | `str` (7,275 each) | Vector string (not numeric score) |
| `references` | 7,322 | 100.0% | `list[dict]` (7,322) | 52,174 total URLs (median 5, mean 7.1, max 257) |
| `references[].type` / `.url` | 7,322 | 100.0% | `str` (52,174 each) | Types: `WEB`, `ADVISORY`, `PACKAGE`, `ARTICLE` (1) |
| `affected` | 7,322 | 100.0% | `list[dict]` (7,322) | 13,914 entries (mean 1.9, max 36 per record) |
| `affected[].package.{ecosystem,name,purl}` | 7,322 | 100.0% | `str` (13,914 each) | 13,529 Maven + 385 non-Maven; 100% valid `group:artifact` |
| `affected[].ranges` | 7,300 | 99.7% | `list[dict]` (13,847) | Missing on 22 records; types: `ECOSYSTEM` (13,724), `SEMVER` (123) |
| `affected[].ranges[].events[].introduced` | 7,300 | 99.7% | `str` (13,847) | `"0"` in 6,277 entries; specific version in 7,570 |
| `affected[].ranges[].events[].fixed` | 6,166 | 84.2% | `str` (11,854) | Key version boundary; absent on 1,156 records |
| `affected[].ranges[].events[].last_affected` | 1,403 | 19.2% | `str` (1,873) | Only boundary on 1,111 records (no `fixed`) |
| `affected[].versions` | 6,591 | 90.0% | `list[str]` (12,058) | Enumerated vulnerable versions (median 17, max 2,765); **never** contains `fixed` |
| `affected[].database_specific.source` | 7,322 | 100.0% | `str` (13,914) | Upstream JSON URL in `github/advisory-database` (13,912) or `ossf/malicious-packages` (2) |
| `affected[].database_specific.last_known_affected_version_range` | 1,645 | 22.5% | `str` (2,666) | Human range string (e.g., `<= 1.2.3`) |
| `affected[].database_specific.{cvss,cwes,ghsa}` | 1 | 0.0% | nested (2 entries) | Legacy schema artifact in withdrawn `GHSA-g7h2-wf29-2rw6` |
| `database_specific` | 7,321 | 100.0% | `dict` (7,321) | Absent only on `GHSA-g7h2-wf29-2rw6` |
| `database_specific.cwe_ids` | 7,319 | 100.0% | `list[str]` (7,319) | Empty list `[]` on 222 records (+3 absent = 225 without CWE) |
| `database_specific.severity` | 7,319 | 100.0% | `str` (7,319) | `LOW` / `MODERATE` / `HIGH` / `CRITICAL` |
| `database_specific.github_reviewed` | 7,319 | 100.0% | `bool` (7,319) | Always `true` when present |
| `database_specific.github_reviewed_at` | 7,316 | 99.9% | `str` (7,316) | ISO-8601 timestamp |
| `database_specific.nvd_published_at` | 7,316 | 99.9% | `str` (6,701) / `None` (615) | Nullable! Present non-null on 91.5% |
| `database_specific.malicious-packages-origins` | 2 | 0.0% | `list[dict]` (2) | Present only on `MAL-2025-191470` and `MAL-2025-2552` |

### 2.3 Aliases & Cross-Record Deduplication

- **7,140** records (97.5%) have ≥1 CVE alias (**7,145** distinct CVEs); **182** records (2.5%) have no CVE.
- **Alias multiplicity:** 6,526 records have 1 alias, 576 have 2, 31 have 3, 5 have 4, and outliers have 5, 8, and 17 aliases (one GHSA covering a batch of related CVEs).
- **Duplicate CVEs across records:** **11** CVEs appear in 2 records (18 records total); **9** of those CVEs remain duplicated across **14 active (non-withdrawn)** records (e.g., `CVE-2019-16771`, `CVE-2021-21028`/`21043`, `CVE-2021-29441`/`29442`, `CVE-2022-0225`, `CVE-2022-26520`, `CVE-2023-24057`, `CVE-2024-23686`). Deduplicating by canonical CVE + commit SHA is required.

---

## 3. Locating the Fixing Commit, Repository, and Version

### 3.1 Reference Types vs. Actual URL Targets

Across **52,174** reference entries, `references[].type` takes only four values:

| `references[].type` | Link Count | Share | Dominant URL Targets |
|---|---:|---:|---|
| `WEB` | 39,408 | 75.5% | `other_web` (16,575), Apache mailing lists (7,416), **GitHub commits (5,749)**, Jenkins advisories (1,770), GH repo advisories (1,489), GH releases (1,257), **GH PRs (1,233)**, GH issues (819) |
| `ADVISORY` | 7,399 | 14.2% | `nvd.nist.gov` (7,049), `github.com/advisories/GHSA-*` (327), other (23) |
| `PACKAGE` | 5,366 | 10.3% | Clean GitHub repo URLs (5,285), Gitee (17), Bitbucket (13), Apache gitbox/SVN (7), malformed/empty-host (8), other (36) |
| `ARTICLE` | 1 | 0.0% | Single external article |
| `FIX` / `REPORT` / `EVIDENCE` | **0** | **0.0%** | **Never used in GHSA Maven export** |

**Details-only URL recovery:** Parsing URLs from free-text `details` recovers only **4** additional commit URLs and **4** additional PR URLs not already in `references[]` (0 additional GitHub repos). `references[]` is nearly exhaustive—and beware malformed pseudo-URLs inside `details` (e.g., bracketed host placeholders that raise `ValueError: Invalid IPv6 URL` in Python's `urllib.parse.urlparse`).

### 3.2 Strict Commit, PR, and Actionability Funnel

Using strict host-and-path regexes (excluding non-source advisory repos and false-positive numeric query IDs such as `bugzilla.redhat.com/show_bug.cgi?id=1929479`, which occurred 471 times under naive hex-`id=` matching):

| Direct Fix Link Category | Links | Records | Share of 7,322 |
|---|---:|---:|---:|
| GitHub commit / PR-commit (`/commit/`, `/commits/`, `/pull/N/commits/`, incl. 3 `.patch`/`.diff`) | 5,750 | 3,515 | 48.0% |
| Apache SVN revision (`svn.apache.org/viewvc?...revision=N` or `/rN`) | 191 | 79 | 1.1% |
| Apache Gitbox / git-wip-us / git1-us-west (`?p=...;h=<sha>`, incl. `%3B`-encoded) | 21 | 15 | 0.2% |
| Bitbucket commit (`bitbucket.org/.../commits/<sha>`) | 16 | 14 | 0.2% |
| Gitee commit (`gitee.com/.../commit/<sha>`) | 6 | 5 | 0.1% |
| Eclipse / cgit commit (`git.eclipse.org/c/.../commit/?id=<sha>`) | 2 | 2 | 0.0% |
| GitLab commit (`gitlab.*/commit/<sha>`) | 1 | 1 | 0.0% |
| **Any direct commit / SVN rev (union)** | **5,987** | **3,567** | **48.7%** |
| GitHub / GitLab / Bitbucket / Gitee PR/MR (any record) | 1,234+ | 875 | 12.0% |
| GitHub compare URL (`/compare/A...B`) | 58 | 53 | 0.7% |
| Gerrit change URL | 11 | 3 | 0.0% |

**Mutually exclusive actionability tiers** (priority order T1 → T6):

| Tier | Resolution Path | All Records (7,322) | Active (7,200) | Clean Java/Kotlin (7,017) |
|---|---|---:|---:|---:|
| **T1** | Direct commit / SVN revision link | 3,567 (48.7%) | 3,539 (49.2%) | **3,427 (48.8%)** |
| **T2** | PR / MR / Compare / Gerrit link (no commit link) | 323 (4.4%) | 311 (4.3%) | **291 (4.1%)** |
| **T3** | Clean source repo + `fixed` version (no commit/PR) | 1,525 (20.8%) | 1,502 (20.9%) | **1,476 (21.0%)** |
| **T4** | Maven `groupId:artifactId` + `fixed` version only (no repo) | 873 (11.9%) | 853 (11.8%) | **836 (11.9%)** |
| **T5** | Clean source repo, **no** `fixed` version and no commit/PR | 728 (9.9%) | 698 (9.7%) | 694 (9.9%) |
| **T6** | Neither source repo nor `fixed` version nor commit/PR | 306 (4.2%) | 297 (4.1%) | 293 (4.2%) |
| **Total** | | **7,322 (100.0%)** | **7,200 (100.0%)** | **7,017 (100.0%)** |

### 3.3 Secondary Fix-Locating Signals for Tiers 3 & 4

For the **2,355 active T3+T4 records** that lack direct commit/PR links, OSV still provides rich indirect pointers:

| Secondary Signal in Active T3+T4 (n = 2,355) | Records | Share of T3+T4 | Pipeline Use |
|---|---:|---:|---|
| Both `versions[]` and `fixed` present → exact `(last_vuln_ver, fixed_ver)` pair | 2,167 | 92.0% | Diff git tags or Maven Central `-sources.jar` |
| Apache mailing list (`lists.apache.org` / `mail-archives.apache.org`) | 639 | 27.1% | Often cites commit SHA or Jira key in email body |
| Jenkins security advisory (`jenkins.io/security/advisory/...`) | 414 | 17.6% | Maps SECURITY-NNNN to fixed plugin release |
| GitHub repo security advisory (`/security/advisories/GHSA-*`) | 394 | 16.7% | May link private-fork fix PR/commit post-disclosure |
| Red Hat / Eclipse Bugzilla | 218 | 9.3% | Upstream patch links in comments |
| GitHub release / tag URL (`/releases/tag/...`) | 170 | 7.2% | Exact tag naming convention for repo diff |
| Spring / Pivotal / Tanzu advisory | 149 | 6.3% | Maps CVE to exact patch release & commit notes |
| `liferay.dev` advisory | 129 | 5.5% | Maps CVE to Liferay issue (`LPE`/`LPS`) and commit |
| Apache / XWiki / Jenkins Jira issue | 112 | 4.8% | Jira API / commit message prefix (`CAMEL-`, `XWIKI-`, etc.) |
| GitHub issue (`/issues/N`) | 99 | 4.2% | GitHub timeline API links closing PR/commit |

Across the entire dataset, **5,515 records (75.3%)** have both enumerated `versions[]` and a `fixed` event, and a strict check across **10,188** `(versions[], fixed)` pairs confirmed **0/10,188** cases where `fixed` appeared inside `versions[]`. Thus `affected[].versions` reliably enumerates only vulnerable releases, making `max(versions < fixed) -> fixed` well-defined for tag or Maven Central `-sources.jar` diffing.

### 3.4 Commit & Repository Hygiene Pitfalls

1. **Advisory-database repo pollution:** Naive extraction of `github.com/{owner}/{repo}` from `references[]` picks up non-code advisory repositories: `pypa/advisory-database` (62 records), `rubysec/ruby-advisory-db` (42), `cveproject/cvelist` (31), `google/osv.dev` (1), `github/advisory-database` (1). Maintain an explicit deny-list.
2. **Truncated 39-character and short GitHub SHAs:** Out of 5,749 GitHub commit URLs, **5,527** are 40-char SHAs, **143** (across **66** unique records, e.g., `apache/camel`, `spring-framework`, `apache/struts`) are **39-char SHAs**, 1 is 36-char, and 78 (across **51** records) are 7–12-char short SHAs. Always resolve SHAs via `git rev-parse` / GitHub commit API prefix resolution rather than requiring `len(sha) == 40`.
3. **Malformed `PACKAGE` references (8 records):** 8 `PACKAGE` URLs have no scheme/host—including bare `owner/repo` strings (`spring-projects/spring-security`, `apache/cayenne`, `apache/commons-configuration`), a raw Maven SCM string (`scm:git:git@nmp.app:snmp4j-agent.git`), and a CVSS vector accidentally pasted into `url` (`GHSA-449w-c77c-vmf6`).
4. **Commit repo ≠ `PACKAGE` repo (45 records):** Examples include org moves (`spring-projects/spring-retry` → `spring-attic/spring-retry`), repo splits (`apache/lucene-solr` → `apache/solr`), sub-libraries (`jenkinsci/jenkins` → `jenkinsci/stapler`, `wildfly/wildfly` → `wildfly-security/wildfly-elytron`, `infinispan/infinispan` → `infinispan/protostream`), and community forks (`apache/struts` → `kawasima/struts1-forever`). Always clone the **commit URL's repo** for T1 rather than assuming the `PACKAGE` repo holds the commit.
5. **Multi-commit advisories (backports + multi-part fixes):** Among the 3,427 clean Java/Kotlin T1 records, **2,306 (67.3%)** link 1 commit, while **1,121 (32.7%)** link ≥2 commits (590 with 2, 307 with 3, 107 with 4, up to 32 commits). Many are identical cherry-picks across maintenance branches (e.g., Tomcat 8.5 / 9.0 / 10.1 / 11.0; Camel 3.x / 4.x). Deduplicating by normalized diff content prevents oversampling multi-branch backports.
6. **Shared commits across multiple advisories:** **242** distinct GitHub commits are referenced by **≥2** clean T1 records, covering **425** unique records (e.g., `netty/netty@5b68c61f37aa` in 11 records; `jenkinsci/jenkins@63cde2daadc7` in 10; `fasterxml/jackson-databind@08fbfacf89a4` in 7). A single commit can fix multiple CVEs simultaneously—critical for both hunk-to-CVE attribution and split isolation.
7. **Link rot / archival:** **340 records (4.6%)** already rely on `web.archive.org` references (673 links total).

---

## 4. CWE & Severity Labels

### 4.1 CWE Coverage, Distribution, and Label Noise

- **Coverage:** **7,097** records (96.9%) have ≥1 CWE in `database_specific.cwe_ids`; **225** (3.1%) have none (209 active, 16 withdrawn). Cardinality: 1 CWE = 5,949 (81.2%), 2 CWEs = 1,030 (14.1%), 3+ CWEs = 118 (1.6%; max 8). Total distinct CWEs: **332**.
- **Coarse/generic CWE problem:** **870 records (11.9%)** are labeled *exclusively* with broad parent/pillar CWEs (`CWE-20`, `CWE-200`, `CWE-284`, `CWE-400`, `CWE-74`, `CWE-668`, `CWE-693`, `CWE-264`, `CWE-16`, `CWE-19`), which are too coarse as standalone review-category labels without hierarchy normalization.
- **Misclassified C/C++ memory-safety CWEs (129 records):** `CWE-787` (63), `CWE-119`, `CWE-125`, `CWE-121`, `CWE-122`, `CWE-190`, `CWE-476`, `CWE-416`, `CWE-120` appear on **129** records. Manual spot-checks show the vast majority are **not** C memory corruption—they are NVD misclassifications of Java `StackOverflowError` / `OutOfMemoryError` parser DoS on deeply nested JSON/XML (`jackson-databind`, `woodstox-core`, `jettison`, `parsson`, `hutool-json`, `elasticsearch`, `akka-http`, `jline`) that properly belong under `CWE-674` (Uncontrolled Recursion) or `CWE-770`/`CWE-400`. Only a small fraction (e.g., `netty-incubator-codec-ohttp-hpke-native-boringssl`) are genuine native pointer bugs.

| Rank | CWE | Description | All Records (7,322) | Share | Clean T1 (3,427) | T1 Share |
|---:|---|---|---:|---:|---:|---:|
| 1 | `CWE-79` | Cross-Site Scripting (XSS) | 979 | 13.4% | 459 | 13.4% |
| 2 | `CWE-502` | Deserialization of Untrusted Data | 419 | 5.7% | 199 | 5.8% |
| 3 | `CWE-862` | Missing Authorization | 392 | 5.4% | 180 | 5.3% |
| 4 | `CWE-352` | Cross-Site Request Forgery (CSRF) | 381 | 5.2% | 155 | 4.5% |
| 5 | `CWE-20` | Improper Input Validation *(generic)* | 370 | 5.1% | 199 | 5.8% |
| 6 | `CWE-22` | Path Traversal | 346 | 4.7% | 175 | 5.1% |
| 7 | `CWE-200` | Exposure of Sensitive Info *(generic)* | 343 | 4.7% | 149 | 4.3% |
| 8 | `CWE-611` | XXE (XML External Entity) | 288 | 3.9% | 145 | 4.2% |
| 9 | `CWE-400` | Uncontrolled Resource Consumption | 287 | 3.9% | 123 | 3.6% |
| 10 | `CWE-522` | Insufficiently Protected Credentials | 213 | 2.9% | 76 | 2.2% |
| 11 | `CWE-863` | Incorrect Authorization | 206 | 2.8% | 111 | 3.2% |
| 12 | `CWE-94` | Code Injection | 185 | 2.5% | 101 | 2.9% |
| 13 | `CWE-287` | Improper Authentication | 172 | 2.3% | 84 | 2.5% |
| 14 | `CWE-918` | SSRF | 153 | 2.1% | 69 | 2.0% |
| 15 | `CWE-770` | Allocation Without Limits | 146 | 2.0% | 76 | 2.2% |
| 16 | `CWE-89` | SQL Injection | 118 | 1.6% | 49 | 1.4% |
| 17 | `CWE-284` | Improper Access Control *(generic)* | 113 | 1.5% | 50 | 1.5% |
| 18 | `CWE-295` | Improper Certificate Validation | 112 | 1.5% | 46 | 1.3% |
| 19 | `CWE-74` | Injection *(generic)* | 105 | 1.4% | 52 | 1.5% |
| 20 | `CWE-601` | Open Redirect | 83 | 1.1% | 42* | 1.2% |

*\*In Clean T1, `CWE-285` (47, 1.4%) ranks ahead of `CWE-295` (46) and `CWE-601` (42).*

### 4.2 Severity & CVSS Vector Analysis

- **`database_specific.severity` (99.96% coverage):** `MODERATE` = 3,472 (47.4%), `HIGH` = 2,459 (33.6%), `CRITICAL` = 970 (13.2%), `LOW` = 418 (5.7%), absent = 3 (0.0%). Even when `severity[]` CVSS vectors are missing (**477** records, 6.5%), `database_specific.severity` is still present on **474/477**.
- **`severity[]` CVSS vectors (93.5% coverage):**
  - `CVSS_V3` only: **5,897** (80.5%)
  - `CVSS_V4` only: **518** (7.1%)
  - Both `CVSS_V3` + `CVSS_V4`: **430** (5.9%)
  - Neither: **477** (6.5%)
- **CVSS v3 Base Score distribution** (computed via FIRST spec across all 6,327 `CVSS_V3` entries: 5,202 v3.1 + 1,125 v3.0):
  - Min `0.0` | p10 `4.3` | p25 `5.4` | **Median `6.8`** | p75 `8.1` | p90 `9.8` | Max `10.0` | Mean `6.84`.
  - Exploitability profile: **92.9% Network** (`AV:N` = 5,880; `L` = 388; `A` = 55; `P` = 4), **85.4% Low Complexity** (`AC:L` = 5,404), **55.9% No Privileges** (`PR:N` = 3,535; `PR:L` = 2,520; `PR:H` = 272), **75.3% No User Interaction** (`UI:N` = 4,766), **17.6% Scope Changed** (`S:C` = 1,113).
- **CVSS v3 vs `database_specific.severity` disagreement (165 records):** 6,162 match; **126** mismatches occur because GitHub scored `database_specific.severity` from the co-present `CVSS_V4` vector instead of `CVSS_V3`, while **39** are manual GHSA severity overrides (including 4 records where CVSS v3 evaluates to `0.0`/`NONE` while `database_specific.severity` is `LOW`/`MODERATE`/`HIGH`). Use `CVSS_V4` → `CVSS_V3` → `database_specific.severity` consistently, and retain the vector metrics (`AV`, `PR`, `UI`, `C/I/A`) as auxiliary training signals.

---

## 5. Description Quality (`summary` & `details`)

### 5.1 Length & Structural Profile

| Field | Presence | Min | p10 | p25 | Median | p75 | p90 | p99 | Max | Mean |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `summary` (chars) | 100.0% | 12 | 38 | 48 | **63** | 80 | 98 | 139 | 245 | 66.3 |
| `details` (chars) | 100.0% | 47 | 177 | 246 | **371** | 655 | 1,448 | 5,899 | 33,906 | 719.5 |
| `details` (words) | 100.0% | 4 | 25 | 35 | **54** | 92 | 186 | 663 | 2,984 | 94.1 |

- **Length buckets (`details`):** `<150` chars: **441** (6.0%); `150–299`: **2,256** (30.8%); `300–599`: **2,610** (35.6%); `600–1,499`: **1,328** (18.1%); `1,500+`: **687** (9.4%). Only **8** records have `summary == details`.
- **Quality correlates with fixability:** Median `details` length is **428 chars** in T1 (direct commit) and **400 chars** in T3, dropping to **297 chars** in T4 and **271–272 chars** in unfixed T5/T6.

### 5.2 Style & Code-Grounding Signals

| Description Characteristic | Records | Share | Relevance to Training Pairs |
|---|---:|---:|---|
| Structured GHSA markdown (`### Impact`, `### Patches`, `### Workarounds`) | 1,019 | 13.9% | Highest quality; separable impact vs. remediation sections |
| Jenkins Security Advisory template (`Jenkins ... Plugin ...`) | 878 | 12.0% | Formulaic prose; high volume, repetitive phrasing |
| NVD-style single-paragraph prose | 2,039 | 27.8% | Concise but often lacks root-cause code mechanics |
| Withdrawn / duplicate stub text | 101 | 1.4% | Must exclude |
| Contains inline code (`` `...` ``) | 1,653 | 22.6% | Names parameters, endpoints, classes, or methods |
| Contains fenced code blocks (`` ``` ``) | 422 | 5.8% | Often PoCs, payloads, or vulnerable snippets |
| Mentions `.java` filename | 536 | 7.3% | Direct file-level localization anchor |
| Mentions `.kt` / `.kts` filename | 12 | 0.2% | Confirms extreme Kotlin sparsity |
| Mentions fully-qualified Java/JVM class name (`org.foo.Bar`) | 429 | 5.9% | Direct class-level localization anchor |
| Mentions method signature (`fooBar()`) | 474 | 6.5% | Direct method-level localization anchor |
| Mentions fix/patch version (`fixed in`, `patched in`, `upgrade to`) | 1,393 | 19.0% | Strip or separate if using `details` as PR-review problem statement |
| Embeds a 40-char commit SHA in `details` | 380 | 5.2% | Cross-check against `references[]` |
| Non-ASCII characters / CJK characters | 752 / 12 | 10.3% / 0.2% | Mostly quotes/dashes/names; 12 records contain Chinese text |

**Key takeaway:** Roughly **73%** of `details` are under 600 characters (NVD/Jenkins one-paragraph summaries that name the symptom and version range, not the vulnerable function). For method- and hunk-level review training, `details` alone is rarely a sufficient review comment; the model needs **synthesized/enriched explanations grounded in the actual diff hunk + commit message + `details` + CWE**.

---

## 6. Project Composition, Concentration, and Language Mix

### 6.1 Multi-Module vs. Multi-Branch Structure

Across all 7,322 records (`13,914` total `affected[]` entries; `3,336` unique Maven `groupId:artifactId` packages across `1,178` distinct `groupId`s):

| `affected[]` Structure (Maven entries) | Records | Share | Meaning |
|---|---:|---:|---|
| Single entry, single package | 4,591 | 62.7% | 1 artifact, 1 version range |
| Multiple entries, **same** package | 1,805 | 24.7% | Multi-branch maintenance (e.g., 2.x, 3.x, 4.x fixed separately) |
| Multiple entries, distinct packages (1 range each) | 464 | 6.3% | Multi-module Maven project (e.g., `tomcat-catalina` + `tomcat-coyote`) |
| Multiple entries, distinct packages **and** multi-branch | 462 | 6.3% | Multi-module + multi-branch (up to 36 entries, 18 unique artifacts) |

- **Fixed-version multiplicity:** Among the 6,166 records with a `fixed` event, **3,822** (62.0%) have 1 unique fixed version, while **2,344** (38.0%) have ≥2 unique fixed versions (p90 = 3, max = 13).
- **Introduced bounds:** 7,570 range entries (affecting 3,371 records, 46.0%) have a non-zero `introduced` version; 6,277 start at `"0"`.

### 6.2 Extreme Concentration by Project Family and Repository

Clean GitHub repository mapping resolves **6,090 records (83.2%)** to **1,573 unique GitHub repos** across **610 GitHub orgs**. Concentration is steep—and **even steeper inside Tier 1**:

| Top-K GitHub Repos | Records (of 6,090 repo-mapped) | Share of Mapped | Share of All 7,322 | Clean T1 Records (of 3,536 GH-mapped T1) | Share of T1 |
|---|---:|---:|---:|---:|---:|
| Top 5 repos | 1,159 | 19.0% | 15.8% | 840 | **23.8%** |
| Top 10 repos | 1,595 | 26.2% | 21.8% | 1,168 | **33.0%** |
| Top 20 repos | 1,982 | 32.5% | 27.1% | 1,431 | **40.5%** |
| Top 50 repos | 2,616 | 43.0% | 35.7% | 1,755 | **49.6%** |
| Top 100 repos | 3,156 | 51.8% | 43.1% | 2,071 | **58.6%** |
| Top 250 repos | 4,015 | 65.9% | 54.8% | 2,606 | **73.7%** |

**Major Project Families (record-level, mutually exclusive, bug-free commit counts):**

| Project Family | Records | Share | T1 Commit | T1 Rate | T2 PR Only | Has Clean Repo | Has `fixed` Ver | Notable Characteristics |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| **Jenkins** (`org.jenkins-ci.*`, `io.jenkins.*`, `hudson`) | 1,557 | 21.3% | 737 | 47.3% | 9 | 75.7% | 71.7% | **441 unfixed (28.3%)**; heavy Stapler/Jelly/CSRF/XSS/cleartext XML |
| **Apache (excl. Tomcat)** | 1,422 | 19.4% | 595 | 41.8% | 87 | 76.2% | 96.1% | Camel (84), Struts (97), ActiveMQ (71), CXF (51), NiFi (48), Solr (40) |
| **Liferay** (`com.liferay.*`) | 312 | 4.3% | 171 | 54.8% | 3 | 95.2% | 94.2% | Large monolith (`liferay-portal`), heavy JSP/JS/XSS; uses `release.*.bom` coords |
| **Spring** (`org.springframework.*`) | 279 | 3.8% | 119 | 42.7% | 2 | 85.3% | 98.2% | Very high fix rate; strong T3/T4 tag-diff upside |
| **XWiki** (`org.xwiki.*`) | 269 | 3.7% | 232 | **86.2%** | 4 | 99.6% | 99.3% | Exceptional commit coverage; mix of Java + Velocity/Groovy/wiki macros |
| **Keycloak** (`org.keycloak`) | 252 | 3.4% | 116 | 46.0% | 11 | 84.1% | 80.6% | Auth/OIDC/SAML specialist; also has JS/React/FreeMarker UI fixes |
| **Apache Tomcat** | 240 | 3.3% | 166 | **69.2%** | 0 | 85.0% | 91.2% | Core HTTP/Servlet/WebSocket Java; heavy multi-branch commits |
| **Netty** (`io.netty`) | 106 | 1.4% | 45 | 42.5% | 7 | 100.0% | 99.1% | HTTP smuggling, codec DoS; small subset is `tcnative`/BoringSSL |
| **Jackson / FasterXML** | 104 | 1.4% | 91 | **87.5%** | 7 | 99.0% | 100.0% | Dominated by `jackson-databind` gadget blocklist additions (repetitive diffs!) |
| **Eclipse** (`org.eclipse.*`) | 87 | 1.2% | 32 | 36.8% | 13 | 85.1% | 98.9% | Jetty (47), JGit, Parsson, etc. |
| **All Other** (~1,000+ projects) | 2,694 | 36.8% | 1,261 | 46.8% | 181 | 88.3% | 79.1% | Long tail of ~1,300+ repos; best diversity for generalization |

**Top 10 individual GitHub repos (by record count via `PACKAGE` ref):** `liferay/liferay-portal` (281), `xwiki/xwiki-platform` (228), `keycloak/keycloak` (195), `jenkinsci/jenkins` (186), `apache/tomcat` (184), `apache/struts` (90), `netty/netty` (89), `fasterxml/jackson-databind` (80), `apache/camel` (76), `spring-projects/spring-framework` (72).

### 6.3 Language & Stack Composition

| Inferred Primary Language / Stack (mutually exclusive, package-based) | Records | Share |
|---|---:|---:|
| Java (or unlabeled JVM Maven library) | 7,119 | 97.2% |
| Scala (`_2.11`/`_2.12`/`_2.13`/`_3`, `http4s`, `akka`, `spark`, `play`, `typesafe`, `circe`) | 95 | 1.3% |
| JS / CSS wrapped as Maven (`org.webjars*`, `org.mvnpm*`) | 47 | 0.6% |
| Native / C / C++ / JNI wrappers (`tcnative`, `sqlite-jdbc`, `rocksdb`, `snappy-java`, `zstd-jni`, `bytedeco`, `conscrypt`, etc.) | 25 | 0.3% |
| Kotlin (explicit package: `kotlin-stdlib`, `ktor`, `pubnub-kotlin`, etc.) | 13 | 0.2% |
| JRuby (`org.jruby:*` — Ruby runtime / bundled RubyGems) | 12 | 0.2% |
| Groovy (`org.codehaus.groovy`, `org.apache.groovy`, `org.grails`) | 9 | 0.1% |
| Clojure (`org.clojure:*`) | 2 | 0.0% |

*Note:* Expanding Kotlin detection to include JetBrains packages, `.kt`/`.kts` filename mentions, and text mentions of `kotlin` (capturing Kotlin-written libraries like `http4k`, `wire`, `reposilite`, `kaml`, `sentry-android`) yields only **37 records (0.5%)** total—and several of those are Java libraries (e.g., `junit`, `postgresql`, `netty`) that merely mention Kotlin in passing.

---

## 7. Records That Are Not Code-Level Java/Kotlin Fixes

### 7.1 Pre-Clone Exclusion Waterfall (Metadata-Detectable)

| Step | Exclusion Category (mutually exclusive) | Removed | % of 7,322 | Remaining |
|---:|---|---:|---:|---:|
| 0 | Raw `dataset/Maven` export | — | — | **7,322** |
| 1 | **Withdrawn advisories** (`withdrawn` timestamp set: 87 duplicates, 8 not-a-vuln/not-affected, 4 rejected/disputed, 23 other) | 122 | 1.7% | 7,200 |
| 2 | **Malware / malicious packages** (`MAL-2025-191470`, `MAL-2025-2552`) | 2 | 0.0% | 7,198 |
| 3 | **Pure WebJars / mvnpm** (`org.webjars*`, `org.mvnpm*` — upstream fix is JS/CSS, not Java/Kotlin; 49 records total, 8 already withdrawn/malware) | 41 | 0.6% | 7,157 |
| 4 | **Non-Java/Kotlin JVM languages** (Scala 95, JRuby 12, Groovy 9, Clojure 2 — diffs are `.scala`/`.rb`/`.groovy`/`.clj`) | 118 | 1.6% | 7,039 |
| 5 | **Native / C / C++ / JNI wrappers** (`tcnative`, `boringssl`, `sqlite-jdbc`, `rocksdb`, `snappy-java`, etc. — many fixes are C/C++ or native binary bumps) | 22 | 0.3% | 7,017 |
| 6 | **Unfixed & no commit/PR** (T5+T6: `last_affected`-only / open-ended / no-range, incl. **432** unfixed Jenkins plugins & EOL libraries like `commons-httpclient`, `soap:soap`) | 987 | 13.5% | **6,030** |

*Note on unfixed records:* Out of **1,156** records lacking a `fixed` event overall (1,111 `last_affected`-only, 23 open-ended `introduced`-only, 22 no-ranges), **45** are withdrawn, **150** actually have a direct commit reference (e.g., fixed on `main` without a Maven release yet), and **18** have a PR link—which is why Step 6 excludes only the **987** clean records with *neither* a `fixed` version *nor* a commit/PR.

### 7.2 Post-Clone / Diff-Level Non-Code-Fix Traps (Inside the Remaining 6,030)

These **cannot** be cleanly filtered from JSON alone without high false positives/negatives—they require inspecting the actual fetched diff:

| Trap Category | Metadata Signal Count (all 7,322) | Why JSON Alone Is Insufficient & What to Filter on Diff |
|---|---:|---|
| **Frontend / template-only fixes** (JSP, Jelly, JS/TS, Velocity, Freemarker, HTML, CKEditor/jQuery) | **623** (8.5%) text mentions; **979** `CWE-79` (XSS) + **381** `CWE-352` (CSRF) | Especially prevalent in Liferay, XWiki, Jenkins plugins, Vaadin, Keycloak. Filter diffs with 0 `.java`/`.kt` hunks (or route template hunks to a separate web-template bucket). |
| **Config / build / XML / deployment-only fixes** | **262** (3.6%) text mentions (`default configuration`, `web.xml`, `pom.xml`, `Dockerfile`, `Helm`) | Some are real Java fixes (e.g., Jenkins cleartext credentials: 203 records, 56 have commits—often changing `String` → `Secret` in Java + `.jelly`), while others only edit `pom.xml`/XML/YAML/Dockerfile. Require ≥1 non-test `.java`/`.kt` hunk. |
| **Transitive / bundled / shaded dependency bumps** | **350** (4.8%) cite another CVE in `details` (**86** combine another CVE with dependency/bundle wording); **151** (2.1%) span multiple ecosystems (`PyPI` 77, `npm` 68, `RubyGems` 47, `NuGet` 46) | Fix commits frequently touch *only* `pom.xml` / `build.gradle` / lockfiles (or update a bundled JS/Python/C asset). Cross-ecosystem records mix genuine polyglot repos (e.g., `aws-cdk`, `spark`, `h2o`) with wrapped JS libs (`jquery`, `bootstrap`, `ckeditor`). Diff-level file extension filtering catches all pom/gradle-only bumps cleanly. |
| **Release-engineering / supply-chain / credential leaks** | **22** (0.3%) (e.g., `GHSA-88m4-h43f-wx84`: GPG release key passphrase exposed on Maven Central; HTTP→HTTPS repo URLs in POMs) | Not source-code review bugs; excluded automatically by requiring `.java`/`.kt` source hunks. |
| **Incomplete-fix chains** | **79** (1.1%) overall (**46** with commit refs; **63** explicitly name the earlier CVE) | **Critical negative-label trap:** The "fixed" code of the *earlier* CVE is still vulnerable! Must detect via `details` + file/method overlap across CVEs in the same repo and never sample an earlier incomplete fix as a clean negative example. |
| **Blocklist-only / repetitive one-liner fixes** | **87** `jackson-databind` records (plus `xstream` 38) | Many `jackson-databind` CVEs are 1-line additions of a new gadget class name to `SubTypeValidator.DEFAULT_NO_DESER_CLASS_NAMES`. Valuable in moderation, harmful if un-capped because they teach memorization of class names rather than vulnerability reasoning. |
| **False-positive warning: BOM artifact coordinates** | **203** `com.liferay.portal:release.*.bom` records (**83** have direct commits in `liferay/liferay-portal`!) | **Do NOT blindly drop `-bom` artifacts!** Liferay uses its BOM coordinate as the umbrella Maven package even for real source-code commits in `liferay-portal`. Decide on the fetched diff, not the artifact suffix. |

---

## 8. Implications for the Pipeline

### Stage 1 — Ingestion & Sanitization (Untrusted Data Hygiene)
- **Hard-exclude upfront:** `withdrawn` (122), `MAL-*` / `CWE-506` (2), pure `org.webjars*`/`org.mvnpm*` (41), Scala/Groovy/Clojure/JRuby packages (118), and native/JNI-only artifacts (22) → leaves **7,017** clean Java/Kotlin candidates.
- **Defensive parsing:** Treat all JSON text strictly as untrusted data (never execute or prompt-interpolate unsanitized markdown into privileged contexts). Guard `urlparse()` against malformed URLs in `details` and handle the 8 malformed `PACKAGE` URLs (including bare `owner/repo` and non-URL strings).
- **Drop advisory-DB repos from URL extraction:** Maintain a deny-list (`pypa/advisory-database`, `rubysec/ruby-advisory-db`, `cveproject/cvelist*`, `github/advisory-database`, `google/osv.dev`, `ossf/malicious-packages`) so repo/commit parsers never treat advisory-DB entries as target source repos.
- **Ignore `references[].type == "FIX"` and `ranges[].type == "GIT"`:** Both are **0** in this dataset. Parse `references[].url` regardless of `type`.

### Stage 2 — Tiered Commit & Diff Acquisition (Maximize Yield per Engineering Dollar)
1. **Wave 1 — Tier 1 (3,427 clean records, ~49% of clean pool):** Fetch directly from commit URLs (`github.com` 3,515; `svn.apache.org` 79; Apache gitbox 15; Bitbucket 14; Gitee 5; cgit/GitLab 3).
   - Support `.patch`/`.diff` suffixes, URL-decoded `%3B` parameters, and **prefix SHA resolution** (66 records have 39-char SHAs; 51 have 7–12-char SHAs).
   - Always resolve against the **commit URL's repo**, not the `PACKAGE` repo (45 known mismatches).
   - For the **1,121** multi-commit T1 records, deduplicate cherry-picked backports by normalized hunk diff hash (prefer the primary/earliest branch commit; keep distinct multi-commit parts of a single fix together).
2. **Wave 2 — Tier 2 (291 clean records):** Expand GitHub PRs, GitLab MRs, `/compare/A...B` URLs, and Gerrit changes via API (1 hop to commits/diffs).
3. **Wave 3 — Tiers 3 & 4 (2,312 clean records: 1,476 T3 + 836 T4):**
   - **92.0%** (2,167/2,355 active T3+T4) have an exact computable `(last_vulnerable_version, fixed_version)` pair because `affected[].versions` strictly excludes `fixed`.
   - For **T3** (repo known, e.g., Spring, Apache, Netty, Tomcat, Liferay), search git log between the two version tags for the CVE ID, Jira key (from `references[]` or `details`), or security-advisory date; fall back to tag-to-tag diff only when the release is a targeted security patch (small diff).
   - For **T4** (no repo URL), resolve `<scm>` from the Maven Central POM for `groupId:artifactId:fixed` (or diff `-sources.jar` between `last_vuln` and `fixed` when the diff is tightly scoped).
   - Prioritize **Spring** (155 non-T1 fixed records), **Apache** (700+ non-T1 fixed records), and **Keycloak/Netty/Eclipse** where fix rates are 80–99% and commit messages reliably cite CVE/Jira IDs.
4. **Skip T5 & T6 (987 records):** Unfixed without commits/PRs (heavily abandoned Jenkins plugins and EOL libraries)—not worth scraping unless a separate negative/unpatched-vuln benchmark is desired.

### Stage 3 — Diff-Level Filtering for Java/Kotlin PR Review Granularity
- **Strict language gate on changed files:** Keep a commit only if it modifies ≥1 production `.java` or `.kt` file (exclude `src/test/**`, `*Test.java`, `pom.xml`, `build.gradle*`, lockfiles, `.jsp`/`.jelly`/`.vm`/`.ftl`/`.js`/`.ts`/`.xml`/`.properties`/docs). This single rule cleanly eliminates pom-only dependency bumps, frontend/template-only XSS/CSRF, config/Dockerfile edits, and release-key incidents without dropping valid `liferay` BOM records.
- **Diff-size & hunk sanity bounds:** Multi-CVE batch commits (242 shared SHAs covering 425 T1 records) and version-tag diffs often contain unrelated refactoring. Flag commits touching >N files or >M hunks for stricter hunk attribution (matching class/method/file names mentioned in `details`—present on 6–7% of records—or commit messages) or manual/LLM-verified isolation.
- **Method-level extraction:** Parse pre-commit (`parent`) and post-commit (`fix`) `.java`/`.kt` files with Tree-sitter/JavaParser to extract `(file_before, file_after)`, enclosing `(method_before, method_after)`, and exact diff hunks—preserving imports, class fields, and annotations (critical in Spring/Jenkins/Jakarta security where fixes are often `@PreAuthorize`, `@POST`, `@RequirePOST`, or filter-chain annotations rather than method-body edits).

### Stage 4 — Labels, Problem Statements & Negative Hygiene
- **CWE normalization:** Map the 332 CWEs into a curated PR-review taxonomy (~15–25 actionable classes). Explicitly audit/re-label the **129** C/C++ memory-safety CWE records (`CWE-787`/`121`/`122`/`125`/`119`)—most are Java recursion/memory DoS (`CWE-674`/`CWE-770`/`CWE-400`). Flag the **870** generic-only CWE records (`CWE-20`, `CWE-200`, `CWE-284`, `CWE-400`) and **209** active CWE-less records for secondary classification from the diff.
- **Severity:** Compute canonical severity from `CVSS_V4` → `CVSS_V3` → `database_specific.severity`; store parsed CVSS v3 vector components (`AV`, `AC`, `PR`, `UI`, `S`, `C/I/A`) for severity-weighted evaluation.
- **Problem statements:** Because median `details` is only 54 words and **19.0%** leak fix versions / **5.2%** leak commit SHAs, treat `details` as *raw provenance*, not as the direct review output. Strip fix-version sentences when constructing problem descriptions, and synthesize code-grounded review explanations tied to the exact vulnerable method/hunk.
- **Incomplete-fix & multi-CVE guard:** Track the **79** incomplete-fix records (and any file/method modified by multiple sequential CVEs in the same repo). Never use the `fixed` state of an earlier CVE as a "clean/safe" negative example if a later CVE patches the same method/file.

### Stage 5 — Deduplication, Splitting, and Balancing
- **Deduplicate across three keys:** (1) canonical CVE ID (collapsing the 9 active duplicate-CVE pairs), (2) `(repo, commit_sha)` (grouping the 425 records sharing 242 commits into single multi-label commit units), and (3) normalized diff-hunk hash (collapsing multi-branch backports across the 1,121 multi-commit records).
- **Split strictly by repository (or GitHub org), never by advisory ID:** Given that Top 20 repos hold **40.5%** of all T1 records, group all advisories from the same repo/org family into a single split (or hold out entire orgs/repos for validation/test) so the model is evaluated on unseen codebases rather than memorized Jenkins/Liferay/XWiki/Tomcat idioms.
- **Cap over-represented families & boilerplate patterns:** Downsample or cap `jenkinsci/*` (21.3% of dataset), `liferay-portal`, `xwiki-platform`, `apache/tomcat`, and repetitive `jackson-databind`/`xstream` blocklist additions during training so they do not dominate the loss.
- **Address the Kotlin gap explicitly:** With only **13** explicit Kotlin package records (**37** under broad text heuristics) in the entire 7,322-record Maven OSV export, **Maven OSV alone cannot train a Kotlin security reviewer**. Supplement with Android/Kotlin security advisories, Kotlin GitHub security commits/PRs, and/or verified Java→Kotlin security-pair translation (preserving idiomatic Kotlin constructs like null-safety, coroutines, Ktor routing, and Spring-Kotlin DSLs).
