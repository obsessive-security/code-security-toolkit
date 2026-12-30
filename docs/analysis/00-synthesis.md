# OSV Maven export: synthesis of 5 independent analyses

Date: 2026-12-13. Input: `dataset/Maven/*/osv.json`, 7322 records (osv.dev export).

Sources:
- `01-schema-inventory.md`: Claude Opus, schema and fields
- `02-fix-locating-signals.md`: Claude Opus, fix-locating signals
- `03-labels-and-content.md`: Claude Opus, labels and composition
- `04-agy-analysis.md`: agy (Gemini 4 Neon), full analysis
- `05-codex-analysis.md`: Codex (GPT-6.2-Sol), full analysis

All counts come from the JSON only; nothing was cloned or fetched. Where analyses differ, the
difference is in the base set (all 7322, 7198 live, or agy's 7017 "clean" set) or in the definition.

## 1. Headline numbers (cross-checked)

| Fact | Value | Agreement |
|---|---|---|
| Records / live (minus 122 withdrawn, 2 MAL) | 7322 / 7198 | all 5 |
| `FIX` references, `GIT` ranges | 0, 0 | all 5 |
| Advisories with a commit URL in `references` | ~49% (3427–3545 depending on base) | all 5 |
| Advisories with only a PR/MR link | ~4.1% (276–296) | 02, 04, 05 |
| No `fixed` version anywhere | ~15% (1109–1113 live) | 01, 03, 05 |
| CWE present / distinct CWEs | 96.9% / 331–332 | 01, 03, 04, 05 |
| Kotlin-identifiable packages | 13 (≤ 37 with text heuristics, < 1%) | 03, 04 |
| Jenkins + Apache share | ~44% (about 22–23% each) | 03, 04, 05 |

## 2. What the records give us

- **Fix links are only in `references[]`, all typed `WEB`.** Classify them by URL regex (patterns in 02).
- **One GHSA record = many package/version-line entries.** 31% list one package across several
  `affected[]` entries, and 2301 have more than one distinct fixed version. 1108–1158 link 2 or more commits (max 22),
  mostly backports.
- **Labels:** `database_specific.cwe_ids` (raw), the GHSA `severity` label (always present), and CVSS
  vectors as strings (v3, v4 or both; 458–477 have none).
- **Text:** `details` is Markdown. Median 368–371 chars; about 1100 are one-sentence NVD text.
  18% name a class, method or file, which helps pick the method. 19% leak fix versions (agy).
- **Hidden hint:** `affected[].database_specific.last_known_affected_version_range` (`< V`) gives a
  first-fixed version for 112 of the 120 open ranges (01).
- **Jenkins `N.vHASH` versions** embed the fix commit hash (101 versions) (02).

## 3. Fix-locating waterfall (agreed order)

| Step | Strategy | Yield (share of live) | Confidence |
|---|---|---|---|
| 1 | Commit URLs in references (keep all backports; map gitbox/SVN to GitHub mirrors) | ~49% | high |
| 2 | Jenkins `vHASH` versions | small, overlaps 1 | high |
| 3 | PR/MR to merge commit | +4.1% | high |
| 4 | Compare URLs | +0.2% | medium |
| 5 | Clone, then `git log --grep` for GHSA, CVE, `SECURITY-NNNN` and Jira ids | est. +7–10% | medium |
| 6 | Tag diff, last-vulnerable vs first-fixed, narrowed by description hints | up to +25% | low, needs agent filtering |
| 7 | Nothing | ~2% no repo, ~13–15% no fixed version | n/a |

- Expected high-confidence fixes: **~3400–3800 advisories (50–53%)**. The steps 5–6 figures are estimates.
- Codex's ready starting set: **3412** live advisories with both a commit link and a fixed version.
- Repo derivation: 83.9% from references, 98.1% adding a learned package-to-repo map plus groupId rules.
- Clone budget: 1568 repos; the top 100 cover 3137 advisories. Use `--filter=blob:none`.

## 4. Traps (the pipeline must handle these)

| Trap | Size | Handling |
|---|---|---|
| Advisory-DB / PoC repos in references (`pypa/advisory-database` 62, `rubysec` 42, `cvelist` 31) | ~164 refs | Denylist before repo selection |
| Abbreviated/truncated commit SHAs | 230 (66 are 39-char) | Expand after clone; reject if ambiguous |
| Commit repo differs from package repo | 45–159 (definition varies) | Allow; record both; dependency fixes (stapler, geowebcache) are real |
| Same commit shared by several advisories | 242 commits / 425 records | Dedupe at commit+hunk level; keep all advisory ids on the example |
| Near-duplicate advisories (same summary, or same package + fixed versions) | 926 / 2571 | Same as above |
| Withdrawn records still carry full data | 122 (77 have fixed versions) | Filter on `withdrawn` |
| Non-Java artifacts: webjars/mvnpm, Scala, Groovy, Clojure, JRuby, native/JNI | ~180–280 | Tag, and decide by the language of the fix diff |
| BOM/parent coordinates (Liferay `release.*.bom` ~200–284) | ~390 | Resolve to the real module via the fix diff |
| C/C++ memory-safety CWEs on Java StackOverflowError DoS | 129 | Relabel to DoS class |
| Generic CWEs (20/74/200/284/693/668) | 870–1100 | Classify from text |
| `modified` fractional seconds vary (0/3/6/9 digits) | all | Use a tolerant ISO parser |
| `published` skewed by GitHub's 2022 backfill | ~1940–3009 | Use the CVE year for time splits |
| One schema-1.7.3 record keeps CVSS/CWE inside `affected[]` | 1 | Fallback lookup |

## 5. Dataset implications

- **Class balance:** XSS 14% and authz 13% dominate. SQLi is 1.9% and command injection 1.1%. Cap per class and per project.
- **Detectability:** about 49% are injection-style bugs learnable from a diff, about 18% are authz logic needing
  context, and about 17% are weak or hard. Store a `detectability` flag.
- **Jenkins XSS often lives in `.jelly` views, not Java** (claimed in 03, not measured). Decide whether
  non-Java view files stay in the dataset.
- **Kotlin gap:** Maven OSV alone cannot train a Kotlin reviewer (0.5%). Kotlin needs other sources
  or transfer from Java.
- **Answer leakage:** remove the Patches/Workarounds sections, fixed versions and URLs from the model-facing problem text.
  Keep the raw `osv.json` for provenance (already done).
- **Splits:** group by repo and by CVE year. Keep backport families and all three granularities
  of one example in the same split.
- **Hard examples:** 76–79 incomplete-fix or bypass chains.

## 6. Proposed `manifest.json` additions (from the findings)

`fix_source` (commit_ref, vhash, pr, compare, log_grep, tag_diff), `confidence`, `repo`, `repo_source`,
`fix_commits[]` (with `branch_fixed_version`), `cwe_ids`, `cwe_primary`, `vuln_class`, `severity`,
`cvss_vectors`, `problem_text` (sanitized), `code_hints[]`, `language` (from diff),
`detectability`, `project_family`, `incomplete_fix_of`, `duplicate_group`, `cve_year`.

## 7. Decisions for the next stage (2026-12-13)

1. **Non-Java files in fix diffs (`.jelly`, `.xml`, `.properties`, etc.): keep them, and log them.**
   Each changed file gets `file_kind` (java, kotlin, view, config, build, test, other) in the manifest, and the
   advisory gets a summary of which kinds the fix touched. Method-level extraction applies only to
   Java/Kotlin; other kinds produce file and hunk records.
2. **Large diffs (tag diffs, big multi-file commits): the agent reads the diff and picks what is relevant.**
   It extracts only the files and hunks it judges to be part of the security fix, and records why
   (`selection_reason`) and what it dropped (`dropped_files` count or list) in the manifest.
3. **Kotlin source: undecided, deferred.** Stage 2 still detects Kotlin from the fix diff, so any `.kt`
   fixes are captured. Options to evaluate later: LLM translation of verified Java pairs to Kotlin;
   Kotlin-heavy projects outside OSV; relying on Java-to-Kotlin transfer in the model.
