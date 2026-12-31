# Excluded source rows

The [inventory](audit.py) keeps 1,825 external rows for the 405 fixed IDs outside the original matrix. It omits local-only rows. The [canonical comparison](../exclusions.py) applies the shared repository map, checks full SHA and history, and expands prefixes only when a single local object matches and its type is commit. A missing retained row does not establish absence from upstream.

| Source | Rows | Why excluded from original matrix |
|---|---:|---|
| MoreFixes | 1,803 | 1,802 below score 65 and one ambiguous CVE |
| GHSA | 11 | Short hashes, also present in OSV |
| SAP | 9 | Eight short hashes and one ambiguous CVE |
| CVEfixes | 1 | Ambiguous CVE |
| ReposVul | 1 | Ambiguous CVE |

All four ambiguous rows identify CVE-2019-16771, which maps to GHSA-35fr-h7jr-hh86 and GHSA-24r8-fm9r-cpj2. They point to the same local endpoint for the former. The frozen matrix excluded all four as required by its alias rule. In GHSA-2www-j5fx-7287 the two Apache Struts prefixes resolve to local endpoints. Both SAP prefixes for GHSA-2vgm-wxr3-6w2j resolved to commit objects without an endpoint or interior match.

The [score audit](../morefixes/REPORT.md) checks the source dump independently. For GHSA-22c3-whjv-hrfm, the matching CloudBees Folder Plugin SHA begins with 35af579c and has score 4. A lower threshold admits candidates and noise together.

Replay with the commands in the [audit README](../README.md). The retained CSVs cover evidence from the original imports. The pinned GHSA and OSV records receive a separate scan. Other sources may have omitted rows before these CSVs were built. No external alias registry or upstream code was queried.
