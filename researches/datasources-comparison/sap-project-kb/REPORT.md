# SAP Project KB comparison — first observation

Status: **partial**. The pinned source archive was parsed in full; reconciliation is an exact endpoint comparison, not a history or patch comparison. Source statements have no reliable collection cutoff; the branch commit date is 2024-12-11, not a vulnerability coverage date. Publication-date eligibility and post-coverage counts are unknown.

The 1,297 statements contain 1,555 named fix groups and 1,885 distinct CVE/repository/hash triples. All 1,297 parsed; none were rejected. Notes contain 423 URL occurrences, which were excluded from fix links. The source also contains artifact identifiers and notes; these were not used to infer packages, fixes or dates. No source-specific file, method, or hunk fields were compared.

The baseline has 7,322 advisories: 963 fixed, 6,054 pending, and 305 other processed. Of the fixed, 949 have a CVE alias, 847 are Java and 8 Kotlin (languages overlap). These reproduce the expected counts. There are 724 local advisory/source-CVE pairs, including 88 fixed, 628 pending, and eight other processed; two pairs have ambiguous CVE aliases mapping to multiple local advisories. Common pairs have 32 identical endpoint sets, 24 partially overlapping, 29 disjoint, 636 with no local endpoint, and three with no source fix. Counts include non-fixed records, ambiguity and short hashes, and must not be interpreted as verified gains or misses. Across the common pairs there are 64 exact group-level rows, 1,216 external-only-or-unknown-history rows and 84 local-only-or-unknown-history rows. Duplicate fix-group rows remain separate, and local-only rows are per advisory/CVE pair. Non-common source and local links have not been reconciled.

The [CVE-2008-6505 statement](https://github.com/SAP/project-kb/blob/730d2192bfa9b909246e02bc051e4fad2958a6d9/statements/CVE-2008-6505/statement.yaml) contains separate `2.1.x` and `2.0.x` groups with commits `04fcefa44bae1263c7cad6986a9dafed67f0164` and `ff8b655c4b04cae41e5ad00df0a7482333e7a25`; both are preserved. For [CVE-2015-6524](https://github.com/SAP/project-kb/blob/730d2192bfa9b909246e02bc051e4fad2958a6d9/statements/CVE-2015-6524/statement.yaml), local GHSA-23cr-5hr4-rgwv and SAP name the same hash under different Apache repository URLs; this is unresolved, not a proven mismatch. For [CVE-2020-13941](https://github.com/SAP/project-kb/blob/730d2192bfa9b909246e02bc051e4fad2958a6d9/statements/CVE-2020-13941/statement.yaml), SAP's short hashes correspond to prefixes of local hashes, but remain unresolved pending unique evidence. These examples were selected as diagnostic cases, not a random discrepancy sample; systematic sample review remains outstanding.

Normalization lowercases and strips `.git` and trailing slash; it does not assert repository migrations. Exact matches require the entire hash and repository. Short hashes are not expanded. We did not verify ancestry, interior commits, diff equivalence, package conflicts, publication dates, or whether local evidence came from source references versus history. Thus non-equal endpoints may describe the same fix, and local ranges with non-ancestor bases cannot establish interior coverage. Withdrawals and first/last coverage are unknown. This is the first observed snapshot, not evidence of change or independent provenance.

## Replay

From the repository root, install PyYAML 6.0.3 into scratch and run:

```sh
uv pip install --python .venv/bin/python --target workspace/runs/comparison/20261230T231821Z/sap-project-kb/deps 'PyYAML==6.0.3'
PYTHONPATH=workspace/runs/comparison/20261230T231821Z/sap-project-kb/deps .venv/bin/python researches/datasources-comparison/sap-project-kb/compare.py > workspace/runs/comparison/20261230T231821Z/sap-project-kb/counts.json
```

The script reads the verified archive without extracting or executing it, uses `yaml.safe_load`, includes a two-group preservation assertion, and writes sorted `matches.csv` and `review.csv` in scratch. Replaying produced identical counts. Refresh by querying the branch head and fetching the archive at that exact SHA into a new timestamped scratch directory; verify gzip, paths, sizes and hash before updating the script's revision and input path. No second network refresh was performed.

## Review revision: distinct full-hash endpoints

The 963 fixed advisories contain 1,552 distinct local advisory/repository/full-SHA links. Of these, 88 advisories have a SAP CVE match and contain 148 local full-SHA links. Excluding ambiguous aliases leaves 146 eligible local links, compared with 110 distinct SAP full-SHA links: 63 exact, 83 local-only and 47 SAP-only endpoints. These differences remain unresolved for history and patch equivalence. Across all statuses, 536 distinct source rows with short hashes and two with ambiguous aliases are excluded from these endpoint comparisons. On the 305 other processed advisories, four distinct eligible SAP full-SHA candidate links occur on four advisories; they require review, not promotion to confirmed fixes. Group-level counts above remain secondary detail.

The script rerun reproduced byte-identical CSVs: `matches.csv` SHA-256 `e3ca642b6be756c5dcb09a718683111d70c8e2587c34e2f884df1610fb6b9a6b`, `review.csv` SHA-256 `ca8863982f816c537fca30a459faf50b92b58b8458a50d97ac5dbe64ee924bd6`. The repository mismatch and short-hash examples above are actual discrepancy rows; neither was counted as a confirmed missing fix. The script prints two successive JSON objects, for original group counts and revised distinct endpoint counts.

## Supplemental short-hash check

For unambiguous aliases among fixed advisories, 34 SAP short-hash group rows were checked against existing local mirrors. Eight lacked a matching mirror; 26 resolved uniquely among all local Git objects and were confirmed commit objects, including 22 additional exact local endpoints. No checked mirror returned an absent, ambiguous, or non-commit object. This supplement does not change the full-SHA table. It cannot resolve repository migrations or missing mirrors. Run `.venv/bin/python researches/datasources-comparison/sap-project-kb/short_hashes.py`; the script disables lazy fetch, includes a mirror-path assertion, and writes the verified expansions to scratch `short_hashes.csv`.
