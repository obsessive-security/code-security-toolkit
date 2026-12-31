# Resolver exposure and evidence review

I checked [the full cohort](../cohort.csv) and [sample](../sample.csv) against the manifest fix identified by patch ID, advisory, repository and commit. The [full results](all.csv) contain 2,072 unique rows across 1,682 patch IDs. [Sample results](exposure.csv) retain the 300 specified representative rows. Both key sets exactly match the corresponding inputs. I converted timestamps to UTC before taking calendar dates. All 2,072 rows agree with the cohort, including unknown dates.

## Selection inputs

I joined manifest candidate IDs to retained candidate records and compared their URLs with the corresponding OSV and supplemental references, ignoring trailing slashes. Full and abbreviated hashes must refer to the same canonical repository. A prefix in this inventory is a string comparison. The [source review](../sources/REPORT.md) documents separately verified expansions. Eight rows have mismatched snapshot timestamps. I withheld attribution on these rows. An empty input flag on a mismatched row means unknown.

| Selected evidence | All rows | Sample representatives |
|---|---:|---:|
| Exact repository and full commit URL | 49 | 10 |
| Repository and commit prefix | 137 | 18 |
| Other retained reference URL | 178 | 42 |
| No URL on selected candidates | 1,700 | 227 |
| Mismatched snapshots | 8 | 3 |

The 49 exact references cover 39 patch IDs. They come from 43 NVD and six Project KB reference rows. Of the 300 representatives, nine had exact NVD URLs and one had an exact Project KB URL. All ten appear on selected candidates. A selected URL records input exposure. It cannot establish why the selection was made.

## Cross-checks

The broader source inventory has evidence on at least one row of 161 patch IDs. For the other 1,521 IDs, 184 have a selected candidate with a retained reference, six have a snapshot mismatch and 1,331 lack either observed signal. The last group can still have other evidence, including tracker associations. I found no shared explicit baseline alias between the competing local advisory IDs on the full-commit matches. A shared revision cannot by itself resolve those IDs.

The [reference check](../corroboration/REPORT.md) reports 62 sample representatives with reused inputs. Ten have exact URLs and another 52 have scoped tracker or pull request associations. Among the 62, 35 have no URL on the selected candidate, so a URL-only audit would miss their associations. These observations can use metadata available to the resolver. They cannot establish independent confirmation. The retained publisher index covers 35 representatives by alias. There was no additional exact publisher link in that limited comparison. The other 238 inconclusive verdicts do not imply incorrect attribution.

## Replay

From the repository root run `PYTHONPATH=. .venv/bin/python researches/datasources-comparison/refresh/gap/review/exposure.py`. The inputs include local Maven advisory, manifest, candidate and supplemental reference metadata and the repository map. Offline replay reproduced the output digests.

| File | SHA-256 |
|---|---|
| cohort.csv | ba06ffddceb74600cf2aa2f151bcc1b105970afd3e5f8dcfe85d732eafa2471b |
| sample.csv | 3cf3b747562e8357afd556f2543b239cd5f03e97efb770f5e78e16c211f0f17e |
| all.csv | b8f8b62f5128893308ab27d5693550f7702d2d623d24cd6f315ccd582f0d79b0 |
| exposure.csv | 0ebcdb72fbcf5bf5aa8de5557616e842099e3bea783cd0d0d2009e7ced605445 |
