# 02 — Signals for locating the fixing code

Scope: `dataset/Maven/<id>/osv.json` as downloaded by `osv_dump.py` (7322 records). Offline analysis only: no network calls, nothing under `dataset/` was modified.

## Population

| Set | Count |
|---|---|
| All records | 7322 (7320 `GHSA-*`, 2 `MAL-*`) |
| Withdrawn (`withdrawn` set) | 122 |
| **Active** (not withdrawn, not MAL) | **7198** |

All percentages below use the active set (n = 7198) unless marked otherwise. Records have 7.1 references on average (median 5, max 257). No record has zero references.

Ranges: 13724 `ECOSYSTEM` and 123 `SEMVER` ranges. There are **0 `GIT` ranges**, so OSV never gives a fixed commit directly.

## 1. `references[]`

### 1.1 Reference `type` distribution (all 7322 records)

| type | refs | advisories |
|---|---|---|
| WEB | 39408 | 7304 |
| ADVISORY | 7399 | 7042 |
| PACKAGE | 5366 | 5366 |
| ARTICLE | 1 | 1 |
| FIX / REPORT / EVIDENCE / GIT | 0 | 0 |

The `type` field carries almost no information. Every commit, PR, issue and release link is typed `WEB`. `ADVISORY` is NVD (7049) or `github.com/advisories/GHSA-*` (327). `PACKAGE` is a source repo URL in 5299 of 5366 cases (github.com), plus gitee 17, bitbucket 13 and a few others. Classification must therefore use the URL, not the type.

### 1.2 URL kinds (all 7322 records)

| kind | refs | advisories | notes |
|---|---|---|---|
| nvd | 7052 | 7040 | `nvd.nist.gov` |
| vendor_advisory | 12145 | 4375 | redhat, oracle, netapp, jenkins.io, debian, ubuntu, snyk, spring.io, tomcat/struts/camel.apache.org pages, … |
| mailing_list | 10827 | 2881 | lists.apache.org (7323 refs), openwall, seclists, marc.info, mail-archives |
| gh_repo (bare `github.com/O/R`) | 5520 | 5451 | 5299 of these are the PACKAGE ref |
| **gh_commit** (`/commit/SHA`, `/commits/SHA`) | 5704 | 3486 | |
| gh_pr_commit (`/pull/N/commits/SHA`) | 48 | 42 | |
| other | 2743 | 1782 | wiki.jenkins-ci.org, jvn.jp, vaadin.com, gist, medium, project sites |
| gh_advisory_repo (`/O/R/security/advisories/GHSA`) | 1490 | 1441 | maintainer-published GHSA. Gives the repo. |
| gh_release (`/releases`, `/tags`) | 1259 | 806 | the fixed-release tag name |
| **gh_pull** | 1241 | 883 | 12 point to `github/advisory-review` (meta) |
| jira | 1089 | 963 | issues.apache.org, jira.xwiki.org, liferay.atlassian.net, issues.redhat.com |
| gh_issue | 820 | 695 | |
| archive (web.archive.org) | 673 | 340 | |
| gh_blob_tree (`/blob/`, `/tree/`, `/raw/`) | 551 | 446 | 117 in meta repos (pypa advisory-db, PoC repos). Some are pinned-SHA links to vulnerable lines. |
| gh_advisory_global (`github.com/advisories/…`) | 327 | 324 | |
| apache_svn_rev (`svn.apache.org/viewvc?…revision=N`, `/r/N`) | 213 | 86 | mostly old Tomcat, CXF, Struts |
| gh_other (wiki, discussions, milestone) | 86 | 75 | |
| gitlab_other / gitee_other / bitbucket_other / other_vcs | 68 / 58 / 44 / 67 | 46 / 40 / 19 / 45 | gitlab.eclipse.org is almost all security-tracker issues |
| **gh_compare** | 58 | 53 | `compare/A...B` between release tags |
| gh_misc (search, user-attachments, orgs) | 25 | 18 | |
| gh_commits_list (`/commits/<branch-or-tag>`) | 19 | 16 | not a single commit |
| apache_git_commit (gitbox / git-wip-us `;h=SHA`) | 17 | 12 | |
| bitbucket_commit | 16 | 14 | |
| gitee_commit / gitee_pr | 6 / 2 | 5 / 2 | |
| cgit_commit (`/commit/?id=SHA`) | 2 | 2 | git.eclipse.org, cgit.freebsd.org |
| gitlab_commit / gerrit_commit / gerrit_change | 1 / 1 / 2 | 1 / 1 / 1 | |

Commit SHAs in URLs: 5497 are full 40-hex and 230 are abbreviated (7–39). Abbreviated SHAs need `git rev-parse` after cloning.

### 1.3 URL regexes used (`classify.py`)

The first match wins, in the order listed. `HEX = [0-9a-fA-F]{7,40}`.

```
gh_pr_commit      ^https?://(?:www\.)?github\.com/([^/]+)/([^/#?]+)/pull/(\d+)/commits?/(HEX)
gh_commit         ^https?://(?:www\.)?github\.com/([^/]+)/([^/#?]+)/commits?/(HEX)(?:[/#?.]|$)
gh_pull           ^https?://(?:www\.)?github\.com/([^/]+)/([^/#?]+)/pulls?/(\d+)
gh_compare        ^https?://(?:www\.)?github\.com/([^/]+)/([^/#?]+)/compare/([^#?]+)
gh_advisory_global ^https?://(?:www\.)?github\.com/advisories/
gh_advisory_repo  ^https?://(?:www\.)?github\.com/([^/]+)/([^/#?]+)/security/advisories/
gh_release        ^https?://(?:www\.)?github\.com/([^/]+)/([^/#?]+)/(?:releases|tags)(?:/|$)
gh_issue          ^https?://(?:www\.)?github\.com/([^/]+)/([^/#?]+)/issues/\d+
gh_blob_tree      ^https?://(?:www\.)?github\.com/([^/]+)/([^/#?]+)/(?:blob|tree|raw)/
gh_commits_list   ^https?://(?:www\.)?github\.com/([^/]+)/([^/#?]+)/commits/
gh_repo           ^https?://(?:www\.)?github\.com/([^/]+)/([^/#?]+?)(?:\.git)?/?(?:[#?].*)?$
gh_other          ^https?://(?:www\.)?github\.com/([^/]+)/([^/#?]+)/
gitlab_commit     ^https?://(gitlab\.[^/]+)/(.+?)/-/commits?/(HEX)
gitlab_mr         ^https?://(gitlab\.[^/]+)/(.+?)/-/merge_requests/(\d+)
bitbucket_commit  ^https?://bitbucket\.org/([^/]+)/([^/]+)/commits?/(HEX)
bitbucket_pr      ^https?://bitbucket\.org/([^/]+)/([^/]+)/pull-requests/(\d+)
gitee_commit      ^https?://gitee\.com/([^/]+)/([^/]+)/commit/(HEX)
gitee_pr          ^https?://gitee\.com/([^/]+)/([^/]+)/pulls/(\d+)
apache_git_commit ^https?://(?:gitbox|git-wip-us|git)\.apache\.org/repos/asf\?p=([^;&]+?)(?:\.git)?;(?:.*;)?h=(HEX)
apache_svn_rev    ^https?://svn\.apache\.org/(?:viewvc|r)(?:\?.*(?:revision|rev)=|/)(\d+)
gerrit_commit     ^https?://[^/]*googlesource\.com/.+/\+/(HEX)
cgit_commit       ^https?://[^/]+/.*?/commit/?\?id=(HEX)
gerrit_change     ^https?://[^/]*(?:gerrit|review)[^/]*/.*(?:/c/|#/c/)\d+
```

GitHub "owners" that are not repos are excluded: `advisories, orgs, search, user-attachments, sponsors, settings, topics, marketplace, features, about`.

**Meta-repo filter.** These repos never hold the package's code. Matching repos are dropped as repo candidates.

```
(advisory-database|advisory-review|cve-db|^github/|securitylab|/cves?$|/cve-|disclosures|/poc|-poc|exploit|/vulnerabilit|/security-advisories|/advisories$|/bugbounty|/research$|/reports?$|/0day)
```

The filter hits 164 refs: pypa/advisory-database 62, assorted `*/CVE-*` PoC repos, victims-cve-db, github/advisory-review, spring-projects/security-advisories. None of the commit URLs points into a meta repo. The filter only matters for repo derivation.

## 2. Coverage per signal (active n = 7198)

| signal | advisories |
|---|---|
| Commit URL, any host (non-meta) | **3545 (49.2%)** |
| — GitHub commit URL | 3490 (48.5%) |
| — Apache SVN revision | 86 (1.2%) |
| PR/MR URL | 860 (11.9%) |
| — PR but no commit URL | 296 (4.1%) |
| — both commit and PR | 564 |
| compare URL | 53 (0.7%) |
| — compare as the only fix pointer | 14 (0.2%) |
| GitHub issue link | 667 (9.3%) |
| GitHub release/tag link | 794 (11.0%) |
| PACKAGE ref with a source repo | 5235 (72.7%) |
| Any source repo derivable from references | **6036 (83.9%)** |
| Repo only (no commit/PR/compare) | 2181 (30.3%) |
| No repo in refs, but package-name heuristic gives one | 882 (12.3%) static rules. The learned mapping below does better. |
| No repo from refs or static rules | 280 (3.9%) |

The commit-URL share differs a lot by publish year. 2022 (GitHub's bulk import of old CVEs): 1376/2977. 2023: 407/936. 2024: 308/531. 2025: 417/695. 2026: 644/1112. 2018–2021: about 20–50%.

### 2.1 Multiple commits / backports

Commit URLs per advisory, among the 3545 with any commit URL:

| commits | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | ≥10 |
|---|---|---|---|---|---|---|---|---|---|---|
| advisories | 2387 | 604 | 320 | 111 | 36 | 33 | 13 | 12 | 8 | 21 |

1158 advisories (32.7%) list more than one commit. These are usually backports to maintenance branches, multi-part fixes or test commits. Keep every commit as a separate fix sample and dedupe by patch-id. Commit repos per advisory: 1 repo = 3405, 2 = 104, 3 = 31, 5–6 = 5.

### 2.2 Commit repo differs from the package repo

2959 advisories have both a commit URL and a PACKAGE repo. In 159 of them, at least one commit is in another repo. In 64, **no** commit is in the PACKAGE repo. Typical causes:

- Old Apache SVN revisions vs the git mirror (tomcat 9, cxf 2, struts 1).
- gitbox `apache:karaf` vs `github.com/apache/karaf`. This is the same repo on another host. Normalize gitbox `p=X.git` to `github.com/apache/X`.
- Repo renames and splits: `apache/lucene-solr` vs `apache/solr`, `spring-projects/spring-retry` vs `spring-attic/spring-retry`, `eclipse/jetty.project` vs `jetty/jetty.project`.
- Fix in a dependency or sub-project: geoserver vs geowebcache, jenkins vs stapler, infinispan vs protostream, xwiki-commons vs xwiki-platform, vaadin vs flow-components.
- Forks and mirrors: github vs gitee (mcms, snail-job), linagora vs apache james.

Rule: use the commit's own repo for the commit. Use the PACKAGE repo only as the tag-diff and grep fallback.

586 advisories have a commit URL but no PACKAGE ref. For these, the commit URL is the only repo source.

## 3. Deriving the repo when no commit link exists

Sources, in priority order:

1. **PACKAGE ref** (5235 advisories, all resolve to github.com in our parse).
2. **Other GitHub links**: `security/advisories` (1441 advisories), issues, releases, PR, blob or tree links, after the meta-repo filter. Together with commits and PACKAGE these give **6036 advisories (83.9%)**.
3. **Learned package-to-repo map.** Build it from advisories that have exactly one affected package and exactly one repo (PACKAGE ref or commit repo). It covers 2077 package names and 876 groupIds (95 groupIds map to more than one repo). Apply it to the 1162 active advisories without a repo:
   - exact package name: 692
   - same groupId: 279. This is lower confidence, because a groupId can map to several repos, for example `org.apache.*`.
4. **Static groupId rules** (`coverage.py:gh_hint`). Examples:
   - `io.github.X` / `com.github.X` → `X/<artifactId>`
   - `org.jenkins-ci.plugins:A` / `io.jenkins.plugins:A` → `jenkinsci/A-plugin` or `jenkinsci/A`
   - `org.jenkins-ci.main` → `jenkinsci/jenkins`
   - `com.liferay*` → `liferay/liferay-portal`
   - `org.xwiki.<p>` → `xwiki/xwiki-<p>`
   - `org.apache.commons:A` → `apache/A`
   - `org.apache.<p>` → `apache/<p>`
   - `org.springframework.<p>` → `spring-projects/spring-<p>`
   - fixed maps for keycloak, netty, jetty, quarkus, opensearch, bouncycastle, undertow, hibernate, h2, micronaut, elasticsearch, wildfly, resteasy, xstream, jackson

   Validation on advisories that also have a PACKAGE repo: **3130 / 3502 (89.4%)** hit the right repo. Common misses are sub-projects, for example `apache/logging` vs `logging-log4j2`, `apache/activemq` vs `activemq-artemis`, `incubator-*` prefixes and `jetty.project` org moves. After the learned map, these rules add **54** more advisories.
5. **Left with no repo: 137 (1.9%).** Top groupIds: `mysql` 8, `hudson.plugins` 7, `info.magnolia` 5, `org.directwebremoting` 4, `com.caucho` 3, `org.webjars.npm` 3. These are mostly closed-source or non-GitHub projects.

Other ways to reduce this residue offline: the POM `<scm>` element from Maven Central (needs network, but deterministic), and Jenkins plugin names (`plugins.jenkins.io` → `jenkinsci/<name>-plugin`).

Clone budget: active advisories map to **1568 distinct primary repos**. The top 20 repos cover 1949 advisories and the top 100 cover 3137. 837 repos have only one advisory. Largest repos: liferay-portal 297, xwiki-platform 238, jenkinsci/jenkins 225, keycloak 183, apache/tomcat 148, netty 91, struts 90, jackson-databind 87, spring-framework 83, camel 79. Liferay, xwiki and tomcat are very large. Use a `--filter=blob:none` partial clone.

## 4. Version information for the tag-diff fallback

| advisory-level range shape | count |
|---|---|
| All affected entries have `fixed` | 5757 (80.0%) |
| Some entries `fixed`, others `last_affected` or open | 332 (4.6%) |
| No `fixed`, only `last_affected` | 1074 (14.9%) |
| No `fixed`, no `last_affected` (open / unpatched) | 35 (0.5%) |

- Affected entries: 13704. 11874 have an enumerated `versions[]`. 66 have no `ranges` at all. 2640 carry `database_specific.last_known_affected_version_range` (for example `<= 7.4.3.131`).
- `introduced` events: 13638, of which 6146 are `"0"`.
- `fixed` events: 11704. Per advisory: 0 → 1109, 1 → 3462, 2 → 1420, 3 → 604, 4 → 248, ≥5 → 355. Several fixed events mean several release lines, and each one is a separate tag-diff.
- For 10036 fixed events, a lower enumerated version exists in `versions[]` (Maven-ish ordering, `vkey.py`). That version is the last-vulnerable tag.
- **Advisories with at least one (last-vulnerable, first-fixed) pair: 5441 (75.6%).**
- `last_affected`-only advisories (1074) give the last-vulnerable version but no fix version. The next release must come from the tag list after cloning. Often no fix exists yet.

Shapes of `fixed` versions (11704 events):

| shape | count | examples |
|---|---|---|
| `x.y.z` | 8704 | `4.0.39`, `2.516.3` (Jenkins LTS) |
| `x.y` | 1081 | `2.528`, `0.18` |
| `.Final`/`.RELEASE`/`.GA`/`.SP` | 460 | `4.1.77.Final` |
| pre-release (alpha/beta/M/RC/CR) | 441 | `11.0.0-M3`, `16.10.0-rc-1` |
| `x.y.z.w+` | 431 | `7.4.3.132`, `2.0.6.1` |
| other | 415 | Liferay DXP `7.2.10.fp17`, `7.3.10.u4`, `7.4.3.112-ga112`; `15.0.0.Dev07`; `0.7.1-incubating` |
| Jenkins incrementals `N.vHASH` | 101 | `1184.v85d16b_d851b_3` |
| Liferay `202x.qN` | 39 | `2024.q1.13` |
| timestamped/pseudo `x.y.z-N…` | 20 | `4.0.0-20190419.052012-560` |
| bare integer | 12 | `20231013` |

Maven versions rarely equal git tags. Plan a tag-matching step that tries these forms:

- `v{V}`, `{V}`
- `{artifactId}-{V}`, `{project}-{V}`
- `rel/{project}-{V}`, `release-{V}`, `{project}-parent-{V}`
- for Jenkins, `jenkins-{V}`

Normalize `.Final` / `.RELEASE` and case for the comparison. Liferay DXP fix packs (`.fpN`, `.uN`) and Jenkins incrementals (the `.vHASH` suffix is itself an abbreviated commit SHA) need special handlers. The Jenkins incrementals hash gives the fixed commit directly in 101 cases.

`last_affected` shapes: `x.y.z` 1254, `x.y` 359, other 74, `x.y.z.w+` 46, Liferay quarterly 25, `.Final` 25, pre-release 18, incrementals 16.

## 5. Text fields (`summary` + `details`)

`details` is never empty (median 368 chars). Most advisories follow the GHSA template.

| pattern | advisories | regex (abridged) |
|---|---|---|
| any URL in text | 1212 (16.8%) | `https?://…` |
| `### Impact` header | 1160 (16.1%) | `(?im)^#+\s*impact\b` |
| fix description phrase | 811 (11.3%) | `the fix`, `the patch`, `by (adding\|validating\|escaping\|…)` |
| `### Patches` header | 765 (10.6%) | `(?im)^#+\s*patch(es)?\b` |
| "upgrade/update to vX.Y" | 762 (10.6%) | |
| `### Workarounds` header | 761 (10.6%) | |
| Java/Kotlin/XML file names | 654 (9.1%) | `\b[A-Z]\w+\.(java\|kt\|groovy\|scala\|jsp\|xml\|properties)\b` |
| "fixed/patched in … X.Y" | 573 (8.0%) | |
| code block | 448 (6.2%) | |
| FQCN | 318 (4.4%) | `\b(?:org\|com\|io\|net)\.[a-z0-9_]+(\.[a-z0-9_]+)+\.[A-Z]\w+` |
| `Class.method(` / `Class#method(` | 279 (3.9%) | |
| PR reference ("pull request #N", "PR 123", `/pull/N`) | 158 (2.2%) | |
| Jenkins `SECURITY-NNNN` | 99 (1.4%) | |
| bare 40-hex SHA | 65 (0.9%) | |
| "commit <7–39 hex>" | 51 (0.7%) | `(?i)\bcommits?\b[^.\n]{0,40}?([0-9a-f]{7,39})` |

URLs inside text, by kind: gh_commit 256, gh_pull 139, jira 281, gh_blob_tree 120, gh_repo 88. Text only adds a fix pointer in a few cases:

- 26 advisories have commit evidence (URL or hash) in the text but no commit reference.
- 4 of those have a full commit URL in the text.
- 4 more have a PR URL in the text but no commit or PR reference.

The text is more useful **after** a fix is located. File names, FQCNs and method names (about 10–13% of advisories) can rank which touched files or methods are security-relevant. `### Patches` gives the fixed versions as free text, which can cross-check `fixed` events.

## 6. Waterfall (active n = 7198, first strategy that applies)

| step | strategy | advisories | share | cumulative |
|---|---|---|---|---|
| 1 | `GIT` range fixed commit | 0 | 0.0% | 0.0% |
| 2a | commit URL in references | 3545 | 49.2% | 49.2% |
| 2b | commit URL in `details` | 4 | 0.1% | 49.3% |
| 2c | PR/MR URL in references (resolve to merge commit / PR commits) | 295 | 4.1% | 53.4% |
| 2d | PR URL in `details` | 4 | 0.1% | 53.5% |
| 2e | compare URL (tag..tag diff) | 14 | 0.2% | 53.7% |
| 3 | repo from references, then grep id / tag diff | 2174 | 30.2% | 83.9% |
| 4 | repo from package-name mapping, then grep id / tag diff | 1025 | 14.2% | 98.1% |
| 5 | nothing | 137 | 1.9% | 100% |

Breakdown:

- **2a**: GitHub 3490. Non-GitHub 55: svn, gitbox, bitbucket, gitee, gitlab, cgit. 1158 have more than one commit.
- **3**: (last-vuln, fixed) pair 1345. `last_affected` only 683. Open 146. Extra leads:
  - GitHub issue link: 222. The linked or closing PR is reachable via the API.
  - release/tag link: 174.
  - bare commit hash in text: 19.
  - PR number in text: 2.
- **4**: learned exact package 692, learned groupId 279, static rule 54. Pair 745, `last_affected` 240, open 40.
- **5**: pair 69, `last_affected` 52, open 16.

## Recommended strategy order and expected yield

The yield below says how many advisories can enter a strategy. It does not say how many produce a correct fix. Expect losses at each step: dead links, a commit that is only a test, a changelog or version bump, tag-name mismatches, huge release diffs.

1. **Commit URLs from references (GitHub, gitbox/git-wip, bitbucket, gitee, gitlab, cgit, googlesource).** Expected: ~3545 advisories (49%), ~5700 commits.
   - Keep all commits per advisory. 33% of these advisories have backports.
   - Expand abbreviated SHAs (230).
   - Map gitbox `p=X.git` to `github.com/apache/X`.
   - Drop meta repos.
   - Filter commits whose diff touches no `.java`/`.kt` main source.
2. **Apache SVN revisions** (86, mostly Tomcat). Resolve via the git mirror: `git log --grep='git-svn-id: .*@<rev> '`. These are already counted in step 1.
3. **Jenkins incrementals versions** (`N.vHASH`). The hash is the fixed commit: about 100 fixed events, mostly already covered.
4. **PR URLs** (296 advisories without commit URLs, plus 564 with both). Resolve with the GitHub API to the merge commit, or use `refs/pull/N/head` vs the merge base. Prefer the merge commit, because squash merges give a single clean diff. Also use the 4 text-only PR and commit URLs. Expected: about +300 advisories (4%).
5. **Compare URLs** (14 exclusive). Diff `A...B` directly. These are release-to-release diffs, so treat them like step 6b. Expected +14.
6. **Repo known, no fix pointer** (3199 = 2174 from references + 1025 from mapping, 44%):
   - **6a. `git log --all --grep`** for the GHSA id, CVE id, Jenkins `SECURITY-NNNN`, Jira keys from references, and the GitHub issue number (222 with issue links). Run it on the repo cloned with `--filter=blob:none`. The yield cannot be measured offline. It is likely 15–30% of this bucket, higher for xwiki, jenkins and keycloak, whose commit messages cite issue keys.
   - **6b. Tag diff, last-vulnerable vs first-fixed.** Pairs exist for 2090 of the 3199 (1345 + 745). The remaining 923 are `last_affected`-only and need "next tag after last_affected" from the repo (often no fix exists). 186 are open (no fix). Narrow the diff with text hints: file names, FQCNs and methods in about 10% of details, plus the CWE. Fall back to "commits between tags whose message mentions security/CVE/fix". Raw release diffs are too noisy to use directly as training samples.
   - Prefer references-derived repos (2174) over mapped ones (1025, about 89% accurate for static rules; the learned groupId map is weaker).
7. **Nothing: 137 (1.9%)**, plus about 1100 advisories without any `fixed` version across all buckets. Optionally use Maven Central POM `<scm>` to recover repos.

Expected final yield (rough):

- High-confidence fix commits: about 50–53% of active advisories (steps 1–5, about 3850).
- Medium-confidence fixes via id grep: maybe +7–10%.
- Low-confidence tag-diff candidates: up to +25%, which need filtering before use as training data.

Start step 6 with the top 100 repos. They hold 3137 advisories, and caching their clones pays off.
