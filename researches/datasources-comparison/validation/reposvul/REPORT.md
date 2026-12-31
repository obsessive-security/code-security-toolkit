# Priority cohort: exported file and Git blob consistency

The frozen cohort has 187 unique advisory/repository/endpoint triples across 142 advisories. Each matched exactly one baseline fix with a recorded direct parent. Across 576 exported file rows, all 1,152 before/after side checks matched: 187 triples observed, none mixed, unavailable or unchecked. The two sides are checks, not independent fixes or advisories. See `workspace/runs/comparison/validation/reposvul/evidence.csv` for every path and object, and `results.csv` for the triple-level counts.

For each file, the checker uses `old_path` for the parent when present and `path` for the endpoint. It checks expected absence on the parent for additions and on the endpoint for deletions. Missing commits or blobs are unavailable; symlinks are incompatible; absent export text is missing rather than treated as empty. Before text is `vulnerable_code`. After text is `fixed_upstream_code` when present; otherwise it is `fixed_code` only where `contains_unselected_changes` is false. Comparisons are exact UTF-8 bytes. `git ls-tree` and `cat-file` run offline with lazy fetching and replacement objects disabled, no external diff, and no upstream code execution. No source snippets are emitted. Git mirror state is local and is not hashed as a whole; the evidence records the specific commit and paths.

Example: the first result and its associated evidence rows in the sorted CSV give the full advisory, fix, parent/endpoint paths and side outcomes without reproducing source text. These checks are mechanically dependent on the exported fix and selected files and do not establish security relevance. The evidence dependency field remains unknown because the history of candidate selection was not assessed here. File-level consistency does not test hunk application, line coordinates, method boundaries, completeness of selected files or security labels; those checks belong to the separate assignment.

Reproduce from repository root with the frozen baseline, export and local mirrors in place:

```sh
PYTHONPATH=. .venv/bin/python researches/datasources-comparison/validation/reposvul/check.py
```

A second offline run produced byte-identical sorted CSVs. The script asserts exact triple membership, unique result keys and evidence coverage. SHA-256 inputs: priority `b4670ae2a361a7eaf1055cb622f4a39fa02e73b746c99787ec7ac7fd11807913`; baseline `3be0681617b5575f4e4938fded54a8dbed8e5874a25c982c2a3e12c72b4b90be`; files archive `f5f4411593e0103a43f7ff3a8938545042fc16d541efc9e50d8e17e4f514ced2`. Output SHA-256: results `0d69e7b26b924195913c8f753378b8ef0107d3bde237fbd6a0226fb23821f342`; evidence `1bb8d472c7dc632f98c6df0d5f65df9a1a4f41d97bdb0e6ecfb6a4e53a15ee85`.
