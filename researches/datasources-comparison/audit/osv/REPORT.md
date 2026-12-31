# OSV audit of frozen 405

All 405 have a pinned OSV record and matching local modified timestamp; none is marked withdrawn. Seven have no CVE alias in the local input. None has a full-SHA OSV commit URL under the project URL classifier. The pinned reviewed GHSA archive contains 404 exact IDs; the remaining ID is absent from the reviewed archive, not necessarily absent from all GHSA records. Reference classifications and range boundaries are retained in evidence.csv, including pull requests, releases and short commits. A URL classified `other` is not proof of no usable reference.

For example GHSA-223m-4rfp-646h has CVE-2025-59475, package org.jenkins-ci.main:jenkins-core and local fix source log_grep; the OSV record cites GitHub Advisory Database as input provenance. Its matching-snapshot publication date is 2025-09-17. Dates are descriptive and cannot establish CVE eligibility or historical dataset coverage. Detailed cutoff comparisons are not completed. No unmatched record is thereby a novel or incorrect fix.

The original baseline SHA-256 is `3be0681617b5575f4e4938fded54a8dbed8e5874a25c982c2a3e12c72b4b90be`, overlap SHA-256 `cf5fd7461c10927c50d49571bde2f0140897b028901da35c0ae926277c1e20ca`. Pinned inputs and hashes are in the prior OSV and GHSA manifests. The script asserts 963 fixed, 405 cohort IDs and 188 distinct unresolved triples, then writes sorted results and evidence. Reproduction:

```sh
.venv/bin/python researches/datasources-comparison/audit/osv/audit.py workspace/runs/comparison/audit/osv-replay
```

Both CSV files matched the first run byte-for-byte. Results SHA-256: `39c995b88627ca1135348ecb42ebad06793c4609e5ae0b3ee34221869bca7397`. References were classified mechanically; record-level version-only and unusable-reference conclusions, source cutoff analysis and individual validation of each reference remain incomplete. GHSA lookup is restricted to reviewed records. No network access or upstream code execution was used.
