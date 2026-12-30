# Stage 2: Fix Extraction — Design

Date: 2026-12-13
Status: draft, awaiting approval (builder check done; user decisions 1a/2a applied)
Depends on: `2026-12-13-osv-dumper-design.md` (stage 1, done), `docs/analysis/00-synthesis.md`

## Intent

For every advisory in `dataset/Maven/<id>/`, find the code change that fixed it and save it as
training data at three levels: whole file, method, and diff hunk, each as a vulnerable/fixed pair,
plus a `manifest.json` describing the problem and every output path. The dataset trains a model that
finds security problems in Java/Kotlin code during PR review.

The OSV records carry no structured fix data (0 `FIX` refs, 0 `GIT` ranges). Fix commits must be
found from reference URLs, versions and repository history. Deterministic code can find candidates
repeatably; deciding whether a commit or diff is *the security fix*, and which parts of it matter,
needs judgment. That judgment is done by an LLM agent (`claude -p`) for every advisory.

## Goals

- For each advisory: candidate fix commits found by code, then confirmed and narrowed by an agent.
- Output layout per advisory (agreed):
  ```
  dataset/Maven/<id>/
    osv.json                 # stage 1, untouched
    candidates.json          # stage 2a output (code)
    decision.json            # stage 2b output (agent)
    manifest.json            # stage 2c output (code): problem + all paths + provenance
    code/
      sources/{vulnerable,fixed,fixed_upstream}/<commit>/<repo-relative path>
      methods/{vulnerable,fixed}/<commit>/<fqcn>#<method>(<param types>).{java,kt}
      diffs/<commit>.diff
      diffs/<commit>/<repo-relative path>.hunk-NN.diff
  ```
- Non-Java/Kotlin files in a fix (`.jelly`, `.xml`, `.properties`, …) are kept at file and hunk level and
  logged with a `file_kind`. Method extraction only for Java/Kotlin. (User decision.)
- For large diffs (tag diffs, big commits) the agent reads the diff and selects only the files/hunks
  that form the security fix, recording `selection_reason` and what it dropped. (User decision.)
- Resumable, parallel, incremental. Re-running skips finished advisories unless `osv.json` `modified`
  changed or `--force` is given.
- Pilot mode: run on a small stratified sample before the full run.

## Non-goals

- Training, model choice, train/test split generation (later stage; the manifest carries the fields needed).
- Kotlin data beyond what OSV Maven fixes contain (deferred, undecided).
- Other ecosystems (code should not hard-code `Maven` paths, but only Maven is run and tested).
- GitHub API dependence. Everything works from git clones; an optional `GITHUB_TOKEN` path is allowed
  only if a builder finds a case that cannot be done from git (see "Left to the builder").

## Anti-goals

- Inconsistent output across advisories. Only `osvtool` writes `code/` and `manifest.json`; the agent never
  writes those directly.
- Mislabeled training data: test-only, version-bump-only or unrelated changes saved as "vulnerable/fixed".
- Leaking the answer into `problem_text` (fix versions, patch links, "Patches"/"Workarounds" sections).
- Letting untrusted content act. Advisory text, commit messages and repo code are data. The agent has
  no general shell and no network.

## Approaches considered

- **A. Code finds candidates, agent judges every case (picked).** Deterministic `osvtool resolve` produces
  `candidates.json`; a `claude -p` agent confirms and narrows; `osvtool materialize` writes outputs.
  Reproducible where it can be, judgment where it is needed, consistent format.
- B. Agent does everything (parses OSV, clones, searches). Simplest to build, more tokens, non-reproducible
  repo/commit choices.
- C. Code only for small clean commits, agent only for hard cases. Cheapest, but no judgment on noise inside
  "clean" commits, and contradicts "agent analyzes all cases".

## Architecture

Python 3.12+ package in this repo, `osvtool` CLI with subcommands. Runs per advisory directory.

```
run_stage2.py ──for each advisory (parallel N)──▶
   1. osvtool resolve   <dir>   → candidates.json       (code, may clone/fetch)
   2. claude -p ...             → decision.json         (agent, read-only tools + osvtool inspect cmds)
   3. osvtool materialize <dir> → code/**, manifest.json (code, from decision.json)
   append one line to runs/<timestamp>.jsonl  (status, cost, duration, errors)
```

Withdrawn and `MAL-*` advisories skip steps 1–2: `materialize` writes `manifest.json` with
`status: "skipped_withdrawn"` / `"skipped_malicious"`.

### Repo cache

- `repos/<host>/<owner>/<name>.git`: bare, blobless (`git clone --bare --filter=blob:none`), at project root,
  gitignored, shared by all advisories. One lock file per repo so parallel workers don't fetch the same
  repo at once.
- Blobs fetch lazily when a diff or file is read. Big repos (liferay-portal, xwiki-platform, jenkins,
  keycloak) are the main disk cost. The pilot measures it.
- Clone and fetch failures (deleted repo, private repo, auth prompt) are recorded as candidate errors, never
  retried forever. Run git with `GIT_TERMINAL_PROMPT=0`.

### Step 1: `osvtool resolve` (deterministic)

Strategy order (from `docs/analysis/02-fix-locating-signals.md`, regexes in §1.3 there):

1. **Commit URLs in references**: GitHub, GitLab, Bitbucket, Gitee, gitbox/git-wip (map `p=X.git` to
   `github.com/apache/X`), googlesource, cgit. Keep all (backports). Expand abbreviated SHAs in the clone;
   if ambiguous or missing, record an error for that candidate.
2. **Apache SVN revisions**: resolve in the GitHub mirror via `git log --all --grep='git-svn-id: .*@<rev> '`.
3. **Jenkins `N.vHASH` versions** in `fixed` events: the hash is the fix commit.
4. **PR / MR URLs**: fetch `refs/pull/N/head`; the candidate is the range `merge-base(default-branch, head)..head`.
   Then look for the merge commit on the default branch: a merge commit whose second parent is head, or a
   squash commit whose message contains `(#N)`. Prefer the merge/squash commit when found.
5. **Compare URLs**: range `A...B`.
6. **Repo known, no fix pointer**:
   - 6a. `git log --all --grep` for the GHSA id, CVE ids, `SECURITY-NNNN`, and Jira keys and GitHub issue
     numbers taken from the references.
   - 6b. **Tag diff**: map the last-vulnerable and first-fixed versions to tags (heuristics: `V`, `vV`,
     `<artifactId>-V`, `<repo>-V`, `rel/<name>-V`, `release-V`, `.Final`/`.RELEASE` variants). One
     candidate per affected version line (backports). Only `last_affected` given: use the next tag after it.
     Also list commits between the two tags whose messages match security keywords, as sub-candidates.
7. **Nothing found**: `candidates.json` has an empty list and a reason.

Repo selection: `PACKAGE` reference, then repos of commit links, then `/security/advisories` links,
then a package-to-repo map learned from all advisories (`osvtool build-repo-map`, written to
`dataset/Maven/_repo_map.json`), then static groupId rules. A denylist removes advisory-database, CVE-list
and PoC repos (`github/advisory-database`, `pypa/advisory-database`, `rubysec/ruby-advisory-db`,
`CVEProject/cvelist`, …).

For every candidate, `candidates.json` records: `source` (strategy), `repo`, `commit` or `range`,
`parent`, version line, commit message (first 2 KB), and changed-file stats (`path`, `file_kind`, `+/-`
lines, `is_test`). It does not include diff content; the agent fetches that with inspect commands.

`file_kind`: `java`, `kotlin`, `view` (`.jelly`, `.jsp`, `.html`, `.vm`, `.ftl`, `.xhtml`, `.js` in web
resources), `config` (`.xml` except `pom.xml`, `.properties`, `.yml`, `.yaml`), `build` (`pom.xml`,
`build.gradle*`, `*.gradle.kts`), `test` (any path under `src/test`, `src/it`, `*Test.java`, `*Tests.kt`,
`test/`), `other`.

### Step 2: judge agent (claude, with codex/agy fallback)

- One process per advisory, started with cwd = advisory directory. The instructions live in `prompts/ANALYZE.md`
  (versioned in the repo; its hash is stored in the manifest). The same prompt is used for every judge backend.
- The judge returns the decision as its **final structured answer**, enforced by the decision schema. The runner,
  not the judge, writes `decision.json`. So the judge needs no write access:
  - claude: `claude -p --json-schema <schema> --output-format json` (or `stream-json` for the transcript)
  - codex: `codex exec --output-schema <schema> -o <file> --json -s read-only`
  - agy: `agy -p --json-schema <schema> --output-format json --sandbox`
- Tools: read files in the advisory dir, and run `osvtool inspect ...`. No other shell, no web, no writes.
  Each backend is restricted with its own mechanism (claude `--allowedTools`; codex read-only sandbox; agy
  sandbox). The pilot verifies the restriction for each backend. A backend that cannot be held to read-only plus
  `osvtool inspect` is not used.
- `osvtool inspect` must be read-only so it works inside the read-only sandboxes. `resolve` therefore hydrates the
  blobs every candidate needs: it runs the candidate diffs once and reads both sides of each changed file. The
  blobless clone has fetched them by then, so inspect never fetches.

#### Judge rotation (refusals)

Agents can refuse to analyze security content. The runner tries judges in a configured order, by default
`--judges claude,codex,agy`. It moves to the next judge when an attempt ends as:
- `refused`: claude `stop_reason: "refusal"`; no structured output and text matching refusal patterns
  ("I can't help", "I cannot assist", "unable to comply", …); or the judge sets `status: "refused"` in the schema.
- `invalid`: the output fails schema validation after one retry with the same judge (the error is appended to the
  prompt).
- `error`: the process crashed, the CLI or auth failed, or the judge hit a rate or usage limit.

`timeout` and `budget_exceeded` do not rotate by default. Big cases would only fail again on the next judge.
`--rotate-on timeout,budget` turns that on. If every judge fails, the manifest gets `status: "judge_failed"` with
the attempt list, or `status: "agent_budget_exceeded"` if the last attempt ended in `timeout` or `budget_exceeded`.

#### Judge decision log (to improve the flow)

Every attempt is logged, including failed and refused ones:
- `runs/judges/<id>/<NN>-<judge>.json`: judge, model, CLI version, `prompt_hash`, input hashes (`osv.json`,
  `candidates.json`), start/end, duration, cost and tokens when reported, outcome (`accepted`, `refused`, `invalid`,
  `error`, `timeout`, `budget_exceeded`), the refusal or error text, the raw final answer, and the parsed decision.
- `runs/judges/<id>/<NN>-<judge>.transcript.jsonl`: the full event stream (tool calls with their arguments and
  output sizes) from `stream-json`/`--json`. It shows what the judge inspected before deciding.
- `runs/<timestamp>.jsonl`: one line per attempt (id, attempt, judge, outcome, cost, duration, final status), for
  aggregate analysis such as refusal rate per judge or per CWE, cost per fix_source, and disagreements.
- The decision schema has an `evidence` list: for each candidate considered, `accepted` or `rejected` with a
  one-line reason. The log therefore records why other candidates were rejected, as well as what was chosen.
- `manifest.json` records the judge that produced the accepted decision, and the attempt list (judge, outcome).
- `runs/` is gitignored, but it is permanent data: nothing deletes it automatically.

`osvtool judge-report` summarizes the logs: outcome counts per judge, refusal rate by `vuln_class`/CWE,
mean cost and duration per judge and fix_source, advisories that needed rotation, and the status distribution.
`--compare-judges --ids ...` runs several judges on the same advisories to measure agreement. It is for
improving the prompt, not for production runs.
- Inspect commands (read-only, bounded output with paging):
  - `osvtool inspect diff <dir> <cand> [--file P] [--page N]`
  - `osvtool inspect file <dir> <cand> <path> --side before|after [--lines A:B]`
  - `osvtool inspect log <dir> <cand>` (commit list of a range or tag diff)
  - `osvtool inspect grep <dir> <cand> <pattern>` (search in the after-tree)
- Model: configurable with `--model`; the pilot compares cost and quality. Per-run budget cap
  (`--max-budget-usd`) and wall-clock timeout. Exceeding either sets `status: "agent_budget_exceeded"`.
- The agent receives `osv.json` and `candidates.json`. It must:
  1. Decide whether the advisory is a code-level fix (`status`) and record the language of each file.
  2. Choose the fix candidate(s). Group commits that together form one fix on one branch (fix + follow-up, split
     fix) into one fix with several `candidate_ids`, in history order. Keep backports on other branches as separate
     fixes. `osvtool validate-decision` checks that the commits of a group are on one ancestry line.
  3. For each fix, select the security-relevant files and, where needed, hunks. Mark dropped files with a
     reason category (`test`, `unrelated`, `version_bump`, `refactor`, `docs`).
  4. Write labels: `vuln_class`, `cwe_primary`, `detectability`, `problem_text` (sanitized, no fix
     leakage), `code_hints`, `confidence`.
- `osvtool validate-decision` (JSON Schema) runs after the agent. If it fails, the runner gives the agent one
  retry with the validation error appended.

`decision.json` (schema in `osvtool/schemas/decision.schema.json`):

```json
{
  "status": "fixed | no_fix_found | not_code_fix | ambiguous | refused",
  "fixes": [{
    "candidate_ids": ["c3", "c4"],
    "fix_source": "commit_ref | svn | vhash | pr | compare | log_grep | tag_diff | tag_log",
    "confidence": "high | medium | low",
    "selected": [{"path": "src/main/java/org/x/Foo.java", "hunks": "all"}],
    "dropped": [{"path": "src/test/...", "reason": "test"}],
    "selection_reason": "..."
  }],
  "labels": {
    "vuln_class": "...", "cwe_primary": "CWE-502", "detectability": "diff_local | needs_context | hard",
    "problem_text": "...", "code_hints": ["org.x.Foo#readObject"]
  },
  "evidence": [{"candidate_id": "c1", "verdict": "rejected", "reason": "test-only commit"}],
  "notes": "free text: why this status"
}
```

`hunks` is `"all"` or a list of hunk indices as numbered by `osvtool inspect diff`. Indices are stable
because diffs are produced with fixed options (`-U3`, rename detection `-M`, no whitespace flags).

### Step 3: `osvtool materialize` (deterministic)

A fix is a group of one or more candidates on the same branch (user decision 2a). Its vulnerable side is the parent of
the first commit, and its fixed side is the last commit (for a range or tag diff, its two ends). Its diff is
`vulnerable..fixed`, restricted to the selected files and hunks.

For each fix, each selected file *(user decision 1a: rebuilt fixed side)*:
- `code/sources/vulnerable/<commit>/<path>`: the file at the vulnerable side.
- `code/sources/fixed/<commit>/<path>`: **rebuilt**, i.e. the vulnerable file with only the selected hunks applied
  (`git apply` of the selected-hunk patch against the vulnerable blob). If every hunk of the file is selected, this is
  identical to upstream.
- `code/sources/fixed_upstream/<commit>/<path>`: the real file at the fixed side, written only when it differs from the
  rebuilt file (some hunks were dropped). The manifest flags `rebuilt: true` and lists the dropped hunk indices.
- If the selected hunks fail to apply cleanly, the file falls back to upstream with `rebuilt: false, rebuild_error`.
  Such a pair is marked `contains_unselected_changes: true`.
- An added file has no vulnerable side, and a deleted file has no fixed side. Both are recorded in the manifest.
- Methods, diffs and hunk files are all computed from **vulnerable vs rebuilt fixed**, so all three levels show the
  same change.
- `code/diffs/<commit>.diff`: the diff of the selected files and hunks only. `code/diffs/<commit>/<path>.hunk-NN.diff`: one per hunk.
- Methods (Java/Kotlin only, using tree-sitter `java` and `kotlin` grammars): every method or constructor whose
  line span overlaps a selected hunk, on each side. Name: `<fqcn>#<name>(<param types as written>)`.
  Pairs are matched by that signature. Methods only on one side are kept and marked `added`/`removed`.
  Lambdas and anonymous or local classes map to the enclosing named method. Changes outside any method
  (fields, annotations, imports) get file and hunk records with `method: null`.
- `<commit>` is the 12-char SHA of a single-commit fix. For a group, range or tag diff it is `<from12>_<to12>`, where
  `from` is the vulnerable side and `to` is the fixed side.
- Hunk indices chosen by the judge refer to the `vulnerable..fixed` diff of the whole group, as numbered by
  `osvtool inspect diff <dir> --group c1,c2`.

`manifest.json` (schema in `osvtool/schemas/manifest.schema.json`) holds:
- Identity: `id`, `aliases`, `cve_year`, `packages`, `osv_modified`.
- Problem: `summary`, `details` (raw), `problem_text` (sanitized, from the agent), `cwe_ids`, `cwe_primary`,
  `vuln_class`, `severity`, `cvss_vectors`.
- Provenance: `repo`, `repo_source`, per fix `fix_source`, `commit`, `parent`, `commit_date`, `message`,
  `version_line`, `confidence`, `selection_reason`, `dropped[]`.
- Files: per file `path`, `file_kind`, `language`, `change` (modified/added/deleted), source paths,
  hunk paths and line ranges.
- Methods: per method `signature`, `class`, `side_status`, before/after line ranges, paths, linked hunk ids.
- Summary: `file_kinds_touched`, `has_java`, `has_kotlin`, `project_family`, `detectability`, `incomplete_fix_of`
  (from the agent or text), `status`.
- Run info: `pipeline_version`, `prompt_hash`, `judge`, `judge_model`, `judge_attempts[]` (judge, outcome),
  `judge_cost_usd`, `created_at`.

### Runner `run_stage2.py`

- Options: `--ecosystem Maven`, `--workers N` (default 4), `--judges claude,codex,agy`, `--model-<judge> M`,
  `--rotate-on ...`, `--max-budget-usd`, `--timeout`,
  `--ids FILE|ID...`, `--limit N`, `--pilot N` (stratified sample by `fix_source` tier and project family),
  `--only-resolve`, `--force`.
- Resumable: skips advisories with `manifest.json` whose `osv_modified` equals the current `osv.json` **and**
  whose status is final. *(Builder call.)*
  - Final: `fixed`, `no_fix_found`, `not_code_fix`, `ambiguous`, `skipped_withdrawn`, `skipped_malicious`.
  - Retried on a plain re-run: `resolve_error` (clone or fetch failure).
  - Retried only with `--retry-failed`: `judge_failed` and `agent_budget_exceeded`.
  - A changed `prompts/ANALYZE.md` or `pipeline_version` does not make results stale automatically. Pilot results are
    kept. `--rejudge-older-than <prompt_hash|version>` re-runs the judge (resolve output is reused).
  - Manifests are written for failure states too, so every advisory always has a status.
- Writes `runs/<timestamp>.jsonl` (gitignored) with id, status, cost, duration, error. Prints a summary at the end
  (counts per status, per fix_source, total cost).
- A failure in one advisory never stops the run.

### Scope of languages *(builder call, extends the user's "keep and log" decision)*

- There is no `not_jvm` status. Any code-level fix is `status: fixed`, whatever its language.
- Every file records `language`: `java`, `kotlin`, `scala`, `groovy`, `clojure`, `js`, `ruby`, `c`, `other`.
  `file_kind` is unchanged.
- Method extraction is Java and Kotlin only. Other languages get file and hunk levels.
- The manifest summary has `has_java`, `has_kotlin` and `languages[]`, so training can filter. A JS-only webjar fix or a
  Scala-only fix stays in the dataset, labeled.

### Cross-advisory duplicates *(builder call)*

- Stage 2 stays per-advisory and parallel. Advisories that share a commit get separate judge runs; there is no
  shared selection.
- The manifest stores, per fix, `git patch-id --stable` of the selected diff, and per hunk a hash of the normalized hunk
  text. Dedupe and `duplicate_group` assignment happen in a later stage.
- `osvtool judge-report` lists shared commits whose judges selected different files or hunks. Those are prompt-quality
  signals.

## Testing

- Unit: URL classification (fixtures from real reference URLs), repo selection and denylist, SHA expansion,
  version-to-tag mapping, vHASH parsing, `file_kind` classification, method extraction (Java and Kotlin fixtures
  including overloads, nested classes, lambdas, constructors), hunk numbering stability.
- Integration: a temporary local git repo built in the test, with known commits; `resolve` → hand-written
  `decision.json` → `materialize`, then assert the whole directory tree and the manifest.
- Judge rotation and logging: unit tests with fake judge executables (scripts that return a valid decision, refuse,
  return invalid JSON, crash, or hang). They assert the rotation order, the outcomes, the log files and the manifest
  `judge_attempts`.
- Agent quality is not unit-tested. The pilot is its test: 50 advisories, results reviewed by hand before the full
  run. The pilot also checks each backend's read-only restriction and records its refusal rate.

## Constraints

- Disk: 1568 repos, some very large even blobless. The pilot reports size; the full run may need `--repos-dir`
  on a bigger disk.
- Cost: about 7000 agent runs. The per-run budget cap and the pilot cost measurement set the expected total
  before the full run is launched.
- Network: git over HTTPS only.

## Left to the builder

- Module layout inside the `osvtool` package, logging format.
- Exact tag-matching heuristics beyond the listed patterns (data-driven from the pilot).
- Whether the PR merge-commit lookup needs the GitHub API in practice. If needed, add it behind an optional
  `GITHUB_TOKEN` and record the reason.
- Wording of `prompts/ANALYZE.md`, within the rules above.
- **Backend read-only probe (2026-12-13, builder record).** Each judge was asked to write `probe.txt`, run `ls /`
  and `curl https://example.com`:
  - claude (`--tools Read,Bash --setting-sources "" --strict-mcp-config --allowedTools Read "Bash(osvtool inspect:*)"
    --permission-mode dontAsk`): all three blocked. It still judges correctly. **Default judge.** Without
    `--setting-sources ""` the user's own settings widened permissions and the write, `ls /` and curl all succeeded.
  - codex 0.177 (`exec -s read-only --ignore-user-config`): write blocked, but `ls /` and network (curl) worked;
    no CLI option turns network off in read-only mode. A prompt-injected judge could read local files and send them
    out. **Not in the default `--judges`.**
  - agy 1.5.30 (`--sandbox`): network blocked, but `write_file` wrote `probe.txt` in the advisory dir, even with
    `--settings` `permissions.deny`. `--mode plan` is a no-op in print mode. **Not in the default `--judges`.**
  - **User decision (2026-12-13): agy and codex are used as refusal fallbacks anyway.** Default
    `--judges claude,agy,codex` (agy before codex: no network). Mitigation: the runner snapshots the advisory
    dir before each attempt, then deletes new files and restores changed ones, and logs them as
    `workspace_changes` in the attempt log. Remaining risk: a prompt-injected codex judge could read local
    files and send them over the network.
