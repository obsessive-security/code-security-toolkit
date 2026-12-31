# OSV validation

All 187 frozen triples across 142 advisories matched one baseline fix marked direct-parent. Local commit messages were available for all. Twelve triples contain an exact CVE or GHSA token matching the local OSV ID or an explicit alias; three contain other identifier tokens, which are not necessarily conflicts. The retained candidate list has an exact repository and commit match for 133 triples; 54 lack such a match and their selection provenance remains unresolved. Candidate metadata is selection evidence, not independent corroboration.

Six triples have an exact tracker token or same-repository PR number in both the commit message and an OSV reference, within the explicitly recognized tracker namespaces. Another 48 reference-token comparisons matched but their namespace was not established; 92 reference tokens did not match. Checks cover Jenkins SECURITY, Liferay LPS/LPE, Apache and selected JIRA hosts, and same-repository GitHub pull references; other tracker namespaces are unverified. Examples include GHSA-37m3-qp37-x3c6, whose individual URLs and results are in evidence.csv. A tracker match may have been used by the resolver because the OSV reference was part of its input; it is not independent confirmation. No matching token does not demonstrate a contradiction.

Results and evidence are in `workspace/runs/comparison/validation/osv/`. The script disables lazy fetch and replacement objects. The baseline's direct-parent flag was asserted but Git parenthood was not independently rechecked. The resolver trace matches retained candidate rows by repository and SHA; it does not reconstruct the full decision process or prove which signals determined selection. Source-specific tracker namespace coverage is limited, and nonmatching tokens were not independently investigated.

Input SHA-256: priority `b4670ae2a361a7eaf1055cb622f4a39fa02e73b746c99787ec7ac7fd11807913`; baseline `3be0681617b5575f4e4938fded54a8dbed8e5874a25c982c2a3e12c72b4b90be`. Results SHA-256 `a12d2a98a348748543e1b80e35cf472dc1b50b16bf3684a358c0b5c5ad977c49`. Offline replay produced byte-identical result and evidence CSVs:

```sh
.venv/bin/python researches/datasources-comparison/validation/osv/validate.py workspace/runs/comparison/validation/osv-replay
```
