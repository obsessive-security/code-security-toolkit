# MoreFixes excluded-link score audit

The 1,803 distinct MoreFixes keys in the SAP evidence all matched the verified local SQL dump. Maximum scores are below 65 for 1,802 keys and at least 65 for one: GHSA-35fr-h7jr-hh86 / CVE-2019-16771, line/armeria commit b597f7a865a527a84ee3d6937075cfbb4470ed20, score 1337, NVD_DIRECT_COMMIT. Its exclusion cannot be attributed to score; the shared comparison excluded it because CVE-2019-16771 maps to both GHSA-35fr-h7jr-hh86 and GHSA-24r8-fm9r-cpj2. Twenty keys have multiple relation types tied at their maximum score; the output retains all such types separated by semicolons. Scores alone do not establish link correctness.

Reproduce from repository root:

```
python3 researches/datasources-comparison/audit/morefixes/scores.py workspace/runs/comparison/audit/sap/evidence.csv workspace/runs/comparison/20261230T2322Z/morefixes/dump.zip workspace/runs/comparison/audit/morefixes/scores.csv
```

The script reads the compressed SQL as inert text, checks the COPY terminator and exact key coverage, normalizes repository case and trailing `.git` for matching, and sorts output. The alias check in exclusions.py accounts for the qualifying key. The dump SHA-256 verified in the source comparison is `5c6645d38a6953cf947e6c87da14637cea7c3f416f68340aad6faf104e0e1017`.
