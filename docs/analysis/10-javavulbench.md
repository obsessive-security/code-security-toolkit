# JavaVulBench: what their code does, and what to take from it

Paper: arXiv 2607.02825 (ASE'26, Szolnoki & Antal). Code and data read from Zenodo record 21353371
(2026-07-14, newer than the paper), unpacked locally (checkpoints deleted). Read-only study on
2026-12-13; nothing of theirs was run. Paths below are relative to the unpacked archive root.

## Their pipeline in one paragraph

NVD + GHSA (reviewed, Maven) + CVEfixes, merged by exact CVE id string. Only GitHub `/commit/<sha>`
URLs are used (`mining/commit_fetcher.py:17`; a PR regex exists in `nvd_miner.py:41` but is
unused). Every referenced commit counts as a fix; no selection. Three GitHub REST calls per commit
plus two per file. A commit is dropped if its message starts with "Merge", it has >20 files or
>2000 lines (all files counted), it has no Java, it is test-only, it is "formatting-only"
(comments/imports/package lines), or it has no deleted line in non-test Java (purely additive,
`filtering/noise_filter/heuristics.py:70`). Methods (tree-sitter, 3-500 lines) overlapping
removed lines are "vulnerable", methods overlapping added lines are "patched", computed
independently. Negatives are other methods of the fix-touched files. Splits: random, project,
time (CVE publication date), dedup, first-CWE.

## Defects found (do not copy)

Mining
- GHSA-only advisories keyed by GHSA id never merge; no alias handling.
- CVEfixes fix URLs built as repo x hash cartesian product (`cvefixes_reader.py:222-229`).
- A commit shared by several CVEs is credited to the first CVE only.
- Short-SHA and owner-case variants are separate keys. No per-stage loss counts are shipped.

Labels (measured on `data/processed/benchmark.jsonl`, 31,143 rows)
- `diff_parser.py:204-208` numbers removed lines ignoring context lines: line numbers shift by
  about 3 and multi-block hunks collapse. Method mapping and `vulnerable_lines` are wrong for a
  large share of samples. 14.5% of vulnerable lines point at a lone `}`, 9.2% at blank lines.
- Pairing is mostly broken: of 5,159 vulnerable and 4,972 patched `pair_id`s only 858 have both
  sides. In 509 of 1,234 shared (commit, file) keys the two sides name disjoint methods.
- `pair_id` = commit:path:method name, so overloads collide. Additions-only methods are never
  vulnerable and leak into negatives (334 negatives match a patched method).
- Diff-level fallback concatenates old lines then context lines: not code.

Negatives and splits
- "random_project" negatives come from fix-touched files of other CVEs (3,251 of 4,000) and
  inherit the anchor's repo, CVE, CWE and date, which pollutes the project and time splits.
- Dedup keeps the vulnerable sample of a near-duplicate group, deleting its patched twin.
- The dedup split is set-equal to random (dedup already ran globally).
- Random split leaks pairs and CVEs across train/test (360 pairs, 1,405 of 1,742 CVEs).
- CWE "family" = raw first CWE id; the family-match metric compares the first digit.
- Time split uses CVE publication, not fix date; undated samples go to train.

Evaluation
- Prompt asks for method-relative lines, ground truth is absolute file lines: localization scores
  are noise (4 overlaps in 1,411 true positives; 364 after shifting).
- `bool(data.get("vulnerable"))` turns "false" into True; API errors are scored as negatives.
- Prompts include file path and method name, a label hint for same-file negatives.
- RAG indexes only vulnerable training samples, with CVE ids; leaks under the random split.
- 200-sample probes have about 34 positives (recall CI about +/-16 pp).
- Leakage audit = CVE publication date vs hand-written model cutoffs; artifacts are stale.

## Where osvtool is already better

Candidate discovery (PR, SVN, vHASH, compare, log grep, tag diffs), local blobless clones instead
of REST, rename and fork canonicalisation, alias-aware advisory identity, LLM hunk selection
instead of dropping additive or large commits, correct interleaved line numbering
(`materialize._changed_lines`), signature pairing with side_status, Kotlin and non-Java files.

Found in our own code while comparing, fixed (commit "stop tagging neighbour methods"): pure
insertions/deletions tagged the method above the hunk as modified.

## To adopt later

Per method
- Store changed lines per method record, both absolute and method-relative, from the selected
  hunks only. Use one convention in prompts, targets and metrics.
- Cheap per-hunk pre-tags before the judge: whitespace-only, comment-only, import-only (tag,
  never drop at commit level).

Negatives (tiers)
1. The fixed twin of each vulnerable method (main hard negative).
2. Untouched methods of the same file, taken from the fixed snapshot.
3. Same repo, other modules, at the fix commit.
4. Maven projects with no OSV advisory.
Exclude methods touched by any selected or rejected hunk, overload siblings, and any method an
OSV advisory of the same package touches. Each negative keeps its own repo and date.

Splits
- Assign connected components, never samples: advisory + aliases + canonical repo/fork network +
  Maven groupId + near-duplicate clusters.
- Primary: temporal on fix-commit date with a gap of about 3 months; drop undated samples.
- Secondary: project-family holdout. CWE holdout via the CWE-1000/1003 hierarchy, by sample mass.
- Dedup once before assignment, never collapse vulnerable/fixed twins, assert zero cross-split
  near-duplicates and pair integrity.

Evaluation
- No path or class hints by default; strict JSON schema; parse failures and API errors in a
  separate invalid bucket.
- Pair-correct metric (vulnerable flagged and fixed cleared), localization on all positives,
  calibration from elicited probability, cluster bootstrap by advisory, McNemar for paired
  model comparisons, at least about 150 positives per slice.
- Contamination: fix-commit date vs model cutoff plus a memorisation probe.

Optional checks
- Agreement of our judged commits with CVEfixes for shared CVEs (a baseline, not ground truth).
- Before evaluating on JavaVulBench, dedupe their test set against our training data by
  CVE/GHSA id and commit SHA.
