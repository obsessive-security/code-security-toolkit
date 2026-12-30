# 03 — Labels, problem descriptions and dataset composition

Scope: what the "Problem" part of each training example can contain (CWE, severity, summary/details text), and whether the OSV Maven set is balanced and useful for training a Java/Kotlin security code-review model.

Source: `dataset/Maven/<id>/osv.json`, 7322 records (7320 GHSA, 2 MAL, 122 withdrawn). Unless stated otherwise, numbers below use the **7198 live GHSA records** (not withdrawn, not MAL).

Note on record shape: the reference `type` values in this export are only `WEB` (39408), `ADVISORY` (7399), `PACKAGE` (5366) and `ARTICLE` (1). There is no `FIX` type, so fix commits must be found by URL pattern, not by type.

## 1. CWE labels

Location: `database_specific.cwe_ids` (list of strings, always `CWE-<n>`; no `NVD-CWE-noinfo`/`Other` placeholders appear). The key is present in 7319 records.

### Coverage

| CWE ids per advisory | Advisories |
|---|---|
| 0 (empty list) | 207 (2.9%) |
| 1 | 5848 (81.2%) |
| 2 | 1026 (14.3%) |
| 3 | 101 |
| 4+ | 16 |

- 331 distinct CWEs. 203 of them have 5 or fewer advisories; 93 occur exactly once.
- Multi-CWE (1144 advisories, 15.9%) is mostly parent/child redundancy, not two different bugs:

| Most common CWE pairs | Count |
|---|---|
| CWE-256 + CWE-522 (plaintext credential storage) | 50 |
| CWE-400 + CWE-770 | 28 |
| CWE-94 + CWE-95 | 22 |
| CWE-285 + CWE-862 | 15 |
| CWE-79 + CWE-80 | 15 |
| CWE-203 + CWE-208 | 14 |
| CWE-20 + CWE-502 | 13 |
| CWE-400 + CWE-787 | 12 |
| CWE-20 + CWE-918 | 11 |
| CWE-285 + CWE-863 | 11 |

Missing-CWE examples: `GHSA-22v7-w6c5-v4rr` "Apache Ranger Access Restriction Bypass", `GHSA-26v6-w6fw-rh94` "Apache Camel can allow remote attackers to execute arbitrary commands", `GHSA-2g99-c67p-56hm` "XML Signature/Encryption Not Validated in Apache CXF". Most are old backfilled records. The summary is usually enough to assign a class with a text classifier.

### Top 40 CWEs (advisory count, live set incl. MAL)

| # | CWE | Name (short) | Count |
|---|---|---|---|
| 1 | CWE-79 | XSS | 967 |
| 2 | CWE-502 | Deserialization of untrusted data | 417 |
| 3 | CWE-862 | Missing authorization | 392 |
| 4 | CWE-352 | CSRF | 381 |
| 5 | CWE-20 | Improper input validation | 369 |
| 6 | CWE-22 | Path traversal | 344 |
| 7 | CWE-200 | Information exposure | 341 |
| 8 | CWE-400 | Uncontrolled resource consumption | 286 |
| 9 | CWE-611 | XXE | 285 |
| 10 | CWE-522 | Insufficiently protected credentials | 213 |
| 11 | CWE-863 | Incorrect authorization | 206 |
| 12 | CWE-94 | Code injection | 183 |
| 13 | CWE-287 | Improper authentication | 168 |
| 14 | CWE-918 | SSRF | 153 |
| 15 | CWE-770 | Allocation without limits | 143 |
| 16 | CWE-89 | SQL injection | 115 |
| 17 | CWE-295 | Improper certificate validation | 109 |
| 18 | CWE-284 | Improper access control | 109 |
| 19 | CWE-74 | Injection (generic) | 105 |
| 20 | CWE-601 | Open redirect | 81 |
| 21 | CWE-285 | Improper authorization | 80 |
| 22 | CWE-256 | Plaintext storage of password | 76 |
| 23 | CWE-269 | Improper privilege management | 73 |
| 24 | CWE-312 | Cleartext storage of sensitive info | 69 |
| 25 | CWE-532 | Sensitive info in log file | 65 |
| 26 | CWE-311 | Missing encryption | 60 |
| 27 | CWE-668 | Exposure of resource to wrong sphere | 60 |
| 28 | CWE-693 | Protection mechanism failure | 58 |
| 29 | CWE-444 | HTTP request smuggling | 58 |
| 30 | CWE-835 | Infinite loop | 57 |
| 31 | CWE-319 | Cleartext transmission | 56 |
| 32 | CWE-787 | Out-of-bounds write | 54 |
| 33 | CWE-732 | Incorrect permission assignment | 53 |
| 34 | CWE-78 | OS command injection | 53 |
| 35 | CWE-276 | Incorrect default permissions | 51 |
| 36 | CWE-434 | Unrestricted file upload | 48 |
| 37 | CWE-347 | Improper signature verification | 44 |
| 38 | CWE-917 | Expression language injection | 44 |
| 39 | CWE-639 | Authorization bypass via user-controlled key (IDOR) | 44 |
| 40 | CWE-95 | Eval injection | 42 |

Next: CWE-116 (39), CWE-209 (37), CWE-384 (36), CWE-203 (35), CWE-77 (34), CWE-1333 ReDoS (30), CWE-306 (30), CWE-327 (30), CWE-674 (29), CWE-346 (29), CWE-208 (29).

Vague "catch-all" CWEs (CWE-20, 74, 200, 284, 693, 668) appear in about 1100 advisories. They say little about the bug class.

### Practical vulnerability classes

Each advisory gets one **primary class**: the first matching class in the order below (specific classes before generic ones). "Any" counts advisories that have at least one CWE in the class. Severity column: CRITICAL/HIGH/MODERATE/LOW. Code-detectability is a judgment for a diff-level reviewer.

| Class | Primary | % | Any | Severity C/H/M/L | Detectable from code diff? |
|---|---|---|---|---|---|
| XSS / HTML injection (79, 80, 116...) | 1000 | 13.9 | 1012 | 62/182/716/40 | Yes for Java-side escaping. Many are in Jelly/JSP/FreeMarker/Velocity templates or JS, not `.java`. |
| Missing/incorrect authorization (862, 863, 285, 284, 639, 269, 732, 276) | 951 | 13.2 | 983 | 88/245/578/40 | Yes, if context is given (missing `checkPermission`, `@RequirePOST`, role check). Needs knowledge of the framework's permission model. |
| DoS / resource exhaustion / ReDoS (400, 770, 835, 674, 1333, 190...) | 547 | 7.6 | 601 | 2/315/214/16 | Partly: missing limits, recursion depth, regexes. Often in parsers or codecs (Netty, Jackson). |
| Path traversal / file access (22, 23, 59, 434, 552) | 466 | 6.5 | 495 | 70/165/206/25 | Yes. Classic sink plus missing normalization. |
| Info leak / logging / error messages (200, 209, 532, 668) | 417 | 5.8 | 522 | 13/93/271/40 | Mixed. Logging secrets is detectable. "Exposure to an unauthorized actor" is often really authz. |
| Deserialization (502) | 417 | 5.8 | 417 | 165/196/50/6 | Yes, but about 100 are Jackson/XStream gadget blocklist additions. Those diffs are list entries with low learning value. |
| CSRF (352) | 374 | 5.2 | 382 | 7/160/201/6 | Yes in Jenkins (`@RequirePOST`, `doXxx` methods). Elsewhere it is often framework config. |
| Credentials storage / exposure (522, 256, 312, 319, 798) | 352 | 4.9 | 364 | 9/63/193/87 | Yes, but repetitive: 223 are Jenkins plugins storing `String` instead of `Secret`. |
| Input validation, generic (20, 74, 184...) | 335 | 4.7 | 521 | 68/134/112/21 | Label is uninformative. Re-classify from text. |
| Crypto / TLS / signature / timing (295, 327, 347, 208...) | 320 | 4.4 | 343 | 26/99/164/31 | Yes (hostname verification off, weak algorithms, non-constant-time compare). |
| Authentication / session (287, 306, 384, 613, 346) | 318 | 4.4 | 351 | 62/118/121/17 | Partly. Logic bugs need wide context. |
| XXE / XML parser (611, 776) | 301 | 4.2 | 303 | 74/144/76/7 | Yes. Very learnable: factory without `FEATURE_SECURE_PROCESSING` / `disallow-doctype-decl`. |
| Expression/template/code injection (94, 95, 917, 1336) | 264 | 3.7 | 279 | 133/88/40/3 | Yes (SpEL, OGNL, Groovy, JEXL, MVEL sinks). Highest severity class. |
| Other / unmapped (311, 755, 459, 754...) | 245 | 3.4 | — | 19/81/114/31 | Mixed. |
| (no CWE) | 207 | 2.9 | — | — | Classify from text. |
| SSRF (918) | 137 | 1.9 | 153 | 21/52/57/7 | Yes. |
| SQL/NoSQL/LDAP/XPath injection (89, 90, 643, 943) | 134 | 1.9 | 134 | 55/47/29/3 | Yes. Very learnable. |
| HTTP smuggling / header / CRLF (444, 113, 93) | 84 | 1.2 | 87 | 9/25/47/3 | Code-level, but deep protocol parsing (Netty, Tomcat, Undertow, Jetty). Rare in app PRs. |
| OS command injection (77, 78, 88) | 82 | 1.1 | 87 | 26/46/10/0 | Yes. |
| Open redirect (601) | 75 | 1.0 | 81 | 1/10/59/5 | Yes. |
| Memory safety (787, 125, 416, 476...) | 71 | 1.0 | 97 | 9/27/34/1 | Mostly not Java code: native libraries, JNI, or "OOB" mislabels in Java parsers. Treat as low priority. |
| Misconfig / insecure default / design (1188, 693, 16, 1021) | 70 | 1.0 | 98 | 14/29/24/3 | Mostly config or default-value changes. Weak code signal. |
| Race / TOCTOU (362, 367) | 31 | 0.4 | 34 | 0/16/13/2 | Hard. |

Readings:
- Taint-style classes that a diff reviewer can learn well cover about 3500 advisories (≈49%): XSS, path traversal, deserialization, XXE, code/expression injection, SQLi, command injection, SSRF, open redirect, CSRF.
- Authorization and authentication logic is about 1270 advisories (≈18%). These are detectable, but only with framework context.
- Weakly labeled or code-hostile buckets are about 1200 advisories (≈17%): generic input validation, no CWE, unmapped, misconfig, memory safety, race.
- Class imbalance: XSS + authz are 27% of all advisories. SQLi (1.9%) and command injection (1.1%) are rare.

## 2. Severity

| Field | Values |
|---|---|
| `database_specific.severity` (GHSA label) | MODERATE 3409 (47%), HIGH 2420 (34%), CRITICAL 960 (13%), LOW 409 (6%), missing 2 (the MAL records) |
| `database_specific.github_reviewed` | `true` for all 7198 GHSA. Unreviewed GHSA are not in the OSV Maven export. |
| `severity[]` vector types | V3 only 5810, V4 only 516, V3+V4 416, none 458 (6.4%) |
| V3 sub-versions | CVSS:3.1 5104, CVSS:3.0 1122 |

CVSS v3 base score, computed from the 6226 v3 vectors with the v3.1 formula:

| Bucket | Count |
|---|---|
| 0 | 4 |
| Low (<4) | 274 |
| Medium (4–6.9) | 2837 |
| High (7–8.9) | 2175 |
| Critical (9+) | 936 |

Percentiles: p10 4.3, p25 5.4, p50 6.9, p75 8.1, p90 9.8. Mean 6.85.

Vector metrics (v3): AV:N 5791 (93%), AV:L 378. PR:N 3482, PR:L 2483, PR:H 261. UI:N 4692, UI:R 1534 (mostly XSS/CSRF).

Recommendation: use the GHSA label (always present) as the severity label. Keep the raw vector as optional metadata. Do not try to recompute CVSS v4 scores (948 records); the label already covers them.

## 3. Summary / details text

`summary` is always present. `details` is never empty.

| Metric | p10 | p25 | p50 | p75 | p90 | p99 |
|---|---|---|---|---|---|---|
| summary, chars | 38 | 48 | 63 | 80 | 97 | 139 |
| details, chars | 176 | 245 | 368 | 655 | 1457 | 5956 |
| details, words | 25 | 35 | 53 | 92 | 188 | 678 |

- 1081 details are shorter than 200 chars, and 105 are shorter than 100 chars. Typical example: a single NVD sentence of the form "X before Y allows Z".
- 1339 summaries (18.6%) are generic CWE-title text such as "Improper Neutralization of Input During Web Page Generation in Jenkins". Many are near-duplicates (see §4).
- 787 details follow the GHSA template (`### Impact` + `### Patches`/`### Workarounds`). These are maintainer-written and much richer.

### Signals useful for locating the vulnerable code (regex counts over `details`)

| Signal | Advisories | Example |
|---|---|---|
| Inline code in backticks | 1557 | `GHSA-2268-98wh-qfhf`: `` `GroovyEngine.execute` `` |
| Fenced code block (```` ``` ````) | 420 | PoC payloads, config snippets, Java snippets |
| `Class.method` without parentheses | 804 | `GHSA-3rhm-67j6-42jq`: `JsonWebToken.validate`, `GHSA-9wf2-fcgq-vxhq`: `ResultSet.getObject` |
| `Class.method(` | 367 | `GHSA-vjv5-gp2w-65vm`: `ContextHandler.getResource(` |
| `Class#method` | 117 | `GHSA-23r7-hf6g-qqqg`: `DescriptorImpl#doValidate` |
| `methodName()` | 384 | `GHSA-r4gv-qr8j-p3pg`: `getPath()` |
| Fully qualified class name | 507 | `GHSA-cm59-pr5q-cw85`: `org.springframework.boot.web.server.AbstractConfigurableWebServerFactory` |
| `*.java` / `*.kt` file name | 544 | `GHSA-2382-qx5h-rvqh`: `ExecuteCountQueryCommand.java` |
| **Any code locator** (union of the rows above, excluding plain CamelCase) | **1296 (18%)** | |
| ...of which Jenkins | 268 of 1690 Jenkins advisories (16%) | |
| Locator already in `summary` | 83 | |
| HTTP endpoint / URL path | 402 | `/xwiki/bin/view/Panels/PanelLayoutUpdate` |
| Config property | 272 | `` `backchannel.logout.url` `` |
| GitHub commit/PR URL inside text | 386 | `github.com/xwiki/xwiki-platform/commit/...` |
| Java stack trace | 8 | `at io.netty.buffer.PoolArena.allocateNormal(PoolArena.java:213)` |
| "workaround" mentioned | 841 (761 as a heading, 137 say "no workaround") | |
| `### Patches`/fix heading | 826 | |
| PoC / exploit / reproduce wording | 1125 (251 as a PoC heading) | `## Proof of Concept`, `## Steps to Reproduce` |
| Any URL in details | 1214 | |

Note: the plain CamelCase regex matches 2870 advisories, but it is noisy ("JavaScript", "DolphinScheduler"). It is not counted as a locator.

Implication: for about 18% of advisories the text names a class, method or file, which is a strong hint for method-level labeling. For the remaining ~82%, the vulnerable method must come from the fix diff alone. Jenkins advisories have well-structured text but rarely name methods.

Content to strip or keep out of the "Problem" field given to the model at review time:
- fix versions ("fixed in 2.3.4"), `### Patches` and `### Workarounds` sections, "upgrade to" sentences, and advisory/commit URLs. They leak the answer and do not exist at PR-review time.
- Keep: vulnerability description, impact, attacker precondition, the named sink or method (as a target label, not as model input, if the task is detection).

## 4. Composition

### Advisories per year

| Year | Published (GHSA date) | First CVE year (alias) |
|---|---|---|
| ≤2016 | 3 (2017 only) | 724 |
| 2017 | 3 | 295 |
| 2018 | 247 | 403 |
| 2019 | 157 | 558 |
| 2020 | 150 | 575 |
| 2021 | 390 | 533 |
| 2022 | 2977 | 879 |
| 2023 | 936 | 929 |
| 2024 | 531 | 534 |
| 2025 | 697 | 651 |
| 2026 | 1112 | 1020 |

The 2022 `published` spike is GitHub's backfill of old CVEs. Use the CVE year (or `nvd_published_at`) for any time-based train/test split. 724 advisories concern CVEs from 2016 or earlier: old code, old Java idioms, and often SVN-era history.

### Ecosystem families (advisory touches at least one package of the family)

| Family | Advisories | Share |
|---|---|---|
| Jenkins (core + plugins) | 1680 | 23.3% |
| Apache (`org.apache.*`) | 1653 | 23.0% |
| Liferay | 314 | 4.4% |
| Spring | 279 | 3.9% |
| XWiki | 269 | 3.7% |
| Keycloak | 211 | 2.9% |
| Netty | 105 | 1.5% |
| Jackson | 97 | 1.3% |
| Eclipse (Jetty etc.) | 85 | 1.2% |
| Elasticsearch, Undertow, BouncyCastle, XStream, JBoss | 37–49 each | |
| Other (long tail) | 2227 | 31% |

- Jenkins: 266 core advisories (`org.jenkins-ci.main`) plus about 1473 plugin advisories (`org.jenkins-ci.plugins` 1053, `io.jenkins.plugins` 119, `org.jvnet.hudson.plugins` 51, `org.jenkins-ci.plugins.workflow` 31, and others). Jenkins plugin advisories are dominated by four classes: authz 375, XSS 282, CSRF 245, credential storage 223.
- Top groupIds: `org.jenkins-ci.plugins` 1053, `org.jenkins-ci.main` 266, `org.xwiki.platform` 237, `org.apache.tomcat` 223, `com.liferay.portal` 218, `org.keycloak` 211, `com.liferay` 140, `io.jenkins.plugins` 119, `org.apache.struts` 96, `io.netty` 92, `com.fasterxml.jackson.core` 92.
- Top packages: `jenkins-core` 259, `org.apache.tomcat:tomcat` 168, `com.liferay.portal:release.portal.bom` 159, `release.dxp.bom` 125, `keycloak-services` 104, `jackson-databind` 86, `tomcat-embed-core` 82, `struts2-core` 73.
- Packages per advisory: 1 package in 6166 (86%), 2 in 664, 3+ in 370. BOM/parent packages (Liferay `*.bom`, `keycloak-parent`, `openmeetings-parent`) do not point to a source module.
- Kotlin: only 13 advisories have a Kotlin-looking package (`protobuf-kotlin*` 16 package hits, `kotlin-stdlib` 2, `ktor*` 6, `pubnub-kotlin`, `doktor`). 37 advisories mention Kotlin, `ktor`, `jetbrains` or `.kt` anywhere. Kotlin is under 1% of the set. Language must be detected from the fixed repository's file extensions, not from OSV.
- Not Java at all: 44 advisories involve `org.webjars`/`org.mvnpm` JS packages (jQuery, swagger-ui...). 58 involve only Scala artifacts (`_2.12`/`_2.13`/`_3`; 83 involve at least one). 22 involve Android packages.

### Aliases and duplicates

- CVE alias present in 7103 advisories (98.7%). 97 have no CVE. Other alias prefixes: BIT 516, PYSEC 90, SNYK 22, GHSA 21, GO 9.
- Same CVE in two live GHSA records: 9 CVEs (e.g. CVE-2021-29441/29442 in `GHSA-36hp-jr8h-556f` and `GHSA-xv5h-v7jh-p2qh`). `related` is set in 44 records.
- Identical summary text: 926 advisories share a summary with at least one other advisory (339 distinct texts). Same package + same summary: 715 advisories in 261 groups. Examples: "exposure of sensitive information to an unauthorized actor in jenkins" ×16, "xstream is vulnerable to an arbitrary code execution attack" ×15, "unsafe deserialization in jackson-databind" ×12, plus "jackson-databind mishandles the interaction between serialization gadgets and typing" ×12. These are distinct CVEs, but their "Problem" text is not distinctive, and for Jackson/XStream the fixes are near-identical blocklist edits.
- Same package + same set of fixed versions: 2571 advisories in 899 groups. These are likely fixed by the same release, and often by the same commit (e.g. Jenkins security-advisory batches, Tomcat releases). Expect many advisories to map to one fix commit. Deduplicate examples on the commit/hunk, not on the advisory.
- 76 advisories describe an incomplete fix or a bypass of an earlier fix. They are valuable as "hard negatives": the first fix looked correct but was not.

### Withdrawn and MAL

- 122 withdrawn records. 87 say "duplicate" in details; 35 say "not a vulnerability" or give another reason. Withdrawn dates span 2019–2026. **Exclude them.** Optionally keep the "not a vulnerability" ones as negative or false-positive examples after manual review.
- 2 MAL records: `MAL-2025-191470` (`org.mvnpm:posthog-node`) and `MAL-2025-2552` (`io.github.leetcrunch:scribejava-core`). They have no CWE, no severity and no fix. They describe malicious packages, not vulnerable code. **Exclude them** from the code-review set.
- No-fix advisories: 1109 (15.4%) have no `fixed` event in any range. No fixed version means no fixed code. Exclude them, or use them only as vulnerable-only examples.

## 5. Advisories that are likely not code-level fixes

GHSA Maven advisories are filed against the package that contains the bug. Pure "we ship a vulnerable dependency" advisories are therefore rare here. Text heuristics over summary + details:

| Heuristic | Hits | Comment |
|---|---|---|
| Dependency/transitive/bundled/"vulnerable version of" phrasing | 34 | e.g. `GHSA-26m2-9g2q-v45q` Spring Cloud Sleuth, `GHSA-q95j-488q-5q3p` "Apiman Manager API affected by Jackson denial of service", `GHSA-j7c3-96rf-jrrp` log4j in generated PEAR projects |
| "uses an outdated/vulnerable ..." | 15 | overlaps with the row above |
| bundles/shaded/vendored wording | 69 | noisy: "support bundle" or "bundleCache" are real code bugs |
| Mentions a CVE that is not its own alias | 347 | mostly "incomplete fix for CVE-X" or a related CVE. Only a small part is dependency-driven. |
| Insecure default / default changed (CWE-1188 19, text 29) | ~45 | e.g. Liferay `auth.login.prompt.enabled`, WildFly default init. The fix is often a default value or a properties file. |
| "by default" / "when configured" wording | 476 | broad. Most are real code bugs that only trigger under a certain config. |
| Misconfig/design class (CWE-16, 693, 1021, 1188...) | 70 primary | |
| Platform-only (Windows, macOS) | 54 | code-level, but environment-dependent |
| Docker / Helm / installer | 103 | mostly Jenkins plugin names. Few are image-only. |

Estimate:
- Clear dependency-bump-only advisories: about 40–80 (≈1%).
- Config/default-only fixes: about 50–100 (≈1–1.5%).
- Repackaged non-Java code (webjars/mvnpm JS): 44 (0.6%).
- Native/memory-safety issues unlikely to be Java diffs: about 70 (1%).
- Total "not a Java code fix" by text: **about 200–300 advisories (3–4%)**.
- Much larger groups are "code fix exists but is not usable": no fixed version (1109, 15%), BOM-only packages with no public source (Liferay, 284 package hits), and Jackson/XStream blocklist updates (about 100). Whether a fix commit exists at all is covered by other analyses. Expect that group to dominate attrition, not dependency bumps.

## 6. Recommendations for dataset labels and filtering

**Filtering**
1. Drop withdrawn (122), MAL (2) and no-fix (1109) records. Drop advisories whose only packages are `org.webjars*`/`org.mvnpm*` (44). Tag Scala-only (58) and Android (22) packages; keep them only if the fix diff contains `.java`/`.kt` files.
2. Decide language per example from the fix diff file extensions (`.java`, `.kt`, `.kts`, `.groovy`, `.jelly`, `.jsp`, `.ftl`, `.vm`, `.xml`, `.properties`). Keep template-language hunks for XSS: many Jenkins XSS fixes are likely in `.jelly` views (not measured here). Kotlin is under 1% of the set, so add Kotlin from other sources or accept the gap.
3. Mark diffs whose changed files are only `pom.xml`, `build.gradle*`, `*.properties`, `*.yml` or docs as `fix_kind=dependency|config`. Exclude them from method-level examples, and optionally keep them as negative or "not code-detectable" examples.
4. Down-sample near-duplicates:
   - Jackson-databind and XStream gadget-blocklist advisories (about 100): keep a few.
   - Jenkins "stores credentials in plain text" (223) and "CSRF / missing permission check" plugin advisories: cap per CWE×project, e.g. 1 per plugin, or N per class.
   - Deduplicate at the fix-commit/hunk level: 2571 advisories share a package + fixed-version set.
5. Split by CVE year and by project (groupId/repository), not randomly. Jenkins (23%) and Apache (23%) otherwise leak project idioms between train and test. Old CVEs (≤2016, 724) can go to train only.

**Labels per example**
6. `cwe_ids`: keep the raw list. Add `cwe_primary`: the most specific CWE, with parent/child pairs collapsed (e.g. 522→256, 400→770, 94→95 kept as one family). Add `vuln_class` from the 20-class mapping in §1 (about 22 values). Use the class as the main training label; raw CWE is too sparse (93 singletons). For the 207 advisories with no CWE and the about 335 with only CWE-20/74, assign the class from summary/details with a rule-based or LLM classifier, and flag it as `class_source=text`.
7. `severity`: GHSA label (always present) plus optional CVSS v3 score and vector. Keep `AV`, `PR` and `UI` as features: `PR:N` vs `PR:L` matters for authz findings.
8. `problem_text`: summary + details, with fix versions, `### Patches`, `### Workarounds`, `### References`, URLs and credits stripped. Keep the original text in a separate field. Generic CWE-title summaries (1339) carry little information, so prefer details when the summary is generic.
9. `code_hints`: extract class/method/file/FQCN/endpoint/config-property mentions (18% of advisories have at least one). Use them to rank candidate methods in the fix diff and to validate the "vulnerable method" label. Do not put them in the model input for detection tasks.
10. Extra flags: `has_poc` (1125), `has_workaround` (841), `incomplete_fix_of` (76; parse the referenced CVE), `is_jenkins`, `project_family`, `detectability` (taint-style / authz-logic / config / protocol-parser / native), and `kotlin` (from the diff).
11. Balance: XSS + authz are 27% and SQLi + command injection are 3%. Use class-weighted sampling, or cap the top classes (e.g. 300 per class per project family). Then report per-class metrics, so XSS/authz do not dominate.
