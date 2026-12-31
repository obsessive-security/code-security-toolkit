# Validation of the priority cohort

Freeze [priority.csv](../audit/priority.csv). Check all 187 distinct (advisory_id, repo, commit) triples across 142 IDs against workspace/runs/comparison/baseline.jsonl. Require one matching fix and direct parent per triple. Preserve original keys, including repeated revisions across advisories. Record input digests. Audit published advisory metadata, release ancestry and mechanical export consistency only. Use read-only local snapshots and mirrors with lazy fetching, replacement objects, external diff and text conversion disabled. No upstream code execution, vulnerability discovery, exploit research, source snippets or sensitive details.

## Checks by source

1. **osv** — Independently extract explicit advisory IDs and aliases from local commit metadata and compare with pinned advisory records. Cross-check published issue, PR and tracker references against matching identifiers in the same repository or tracker namespace. Require exact token boundaries. Distinguish direct mentions, tracker matches, conflicts and unavailable evidence. Trace candidate selection via retained resolver inputs. Flag evidence already used or possibly used for selection. Repeating a selection signal cannot establish independent corroboration.
2. **ghsa** — For each affected package and release branch, map OSV fixed and explicitly affected versions to unambiguous local release tags. Record the version, tag, peeled commit and mapping basis. Test whether the selected commit is an ancestor of each tagged release, including equality. Keep fixed and affected checks separate. Distinguish missing tags, ambiguous mappings, incomplete history and conflicting results. Account for backports and package-specific tags. Do not infer safety from containment.
3. **reposvul** — Join export files, hunks and methods by their actual fix and file keys. Compare before and upstream-after text against parent and endpoint blobs, respecting renames, additions, deletions and unavailable content. Check side-specific coordinates, method associations and selected hunk consistency with the local diff and rebuilt text where applicable. Separate selected changes from the full upstream diff. Report tested, missing, incompatible and mismatched units with denominators. Mechanical consistency cannot verify security relevance.

Check original publisher metadata online, search earlier sources by alternate identifiers and join results. Retain contradictory observations and label dependency on original inputs. Do not assign correctness or novelty by majority vote.

## Delivery and review

Keep each REPORT.md and reproducible script in `validation/<source>/`. Write sorted CSVs under workspace/runs/comparison/validation/<source>/.

- results.csv starts with advisory_id,repo,commit,fix_id,status,reason followed by source-specific counts and flags. Exactly one row per frozen triple. Use observed, mixed, unavailable or unchecked with an explicit reason.
- evidence.csv starts with advisory_id,repo,commit,fix_id,source,locator,check,observed,outcome,reason,selection_dependency. Include one row per check or documented gap. Use stable public URLs, object IDs or local table keys. Record dependency as used, possible, independent or unknown with justification. Add structured fields as needed.

Assert exact key equality, no duplicate result keys and evidence coverage for every key. Replay offline and compare sorted output digests. Report counts by triple and advisory, distinguish untested cases and give traceable examples. Recheck denominators, evidence and interpretation.
