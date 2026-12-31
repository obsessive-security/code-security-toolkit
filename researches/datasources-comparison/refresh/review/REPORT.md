# Second review of direct references

I checked all 300 sampled links across 285 advisory IDs using local advisory references, retained supplemental references and the publisher records indexed in [the earlier input manifest](../../validation/inputs.csv). Publisher records were available for 11 sampled IDs and supplied no exact link. The review used no commit messages, release checks or first-review decisions.

| Observation | Links |
|---|---:|
| Exact canonical repository and full SHA | 108 |
| Only other or abbreviated commit references | 68 |
| No recognized commit reference | 124 |

All 108 exact links across 107 IDs occur in the commit_ref stratum (108/120). The matching source was OSV for 97, retained Project KB references for six and retained NVD references for five. Each URL appears on a selected resolver candidate. These links support reference traceability and provide no independent confirmation. The other 192 links are inconclusive under this test. No explicit contradictory assertion was established. An alternative revision can represent a backport or part of a range.

Weighting by the eight population shares gives an estimated 43.8% with this form of direct reference (2,647/5,440 × 108/120). This measures reference availability and cannot establish precision. The other seven strata have zero observed exact references in the sample. Their population rates remain uncertain.

Replay from the repository root with `PYTHONPATH=. .venv/bin/python researches/datasources-comparison/refresh/review/check.py`. Inputs are the frozen baseline, sample, workspace/dataset/Maven metadata, repository map and cached publisher files. The script checks snapshot dates, publisher digests and candidate IDs. Two offline runs produced identical results.

| File | SHA-256 |
|---|---|
| baseline.jsonl | 9bbd3ba82b37d694cfe16d10fd5d7e953e452c59db46a27032dea04034404370 |
| sample.csv | a7e24f08e0ecdcd0bf040c5281c3959126226fe1a78a091e4be4e096df972a4a |
| results.csv | ab64e85204b45ec94b557b1dd4e7bfcf4e2a883df6b95b7d3a15a983a870c5e8 |
