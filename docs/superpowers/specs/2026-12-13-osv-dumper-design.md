# OSV Maven Dumper — Design

Date: 2026-12-13
Status: approved

## Intent

First stage of a pipeline that builds a training dataset (problem / vulnerable code / fixed code)
for a model that finds security issues in Java/Kotlin code during PR review.

This stage only downloads advisories from osv.dev and lays them out one directory per vulnerability.
Later stages (fix discovery, cloning, method extraction, agent analysis via `claude -p`) read these
directories. They are out of scope here.

## Goals

- Download all OSV advisories for the JVM ecosystem (`Maven`).
- Create `dataset/<ecosystem>/<osv-id>/osv.json` (folder per ecosystem; `Maven` = JVM) per advisory, containing the full OSV record unchanged.
- Re-runnable: a second run updates only advisories whose `modified` changed and adds new ones.

## Non-goals

- No GitHub calls, no cloning, no diffs, no `code/` folders, no `manifest.json`.
- No analysis or filtering of advisory content.

## Anti-goals

- Altering OSV records (reformatting, dropping fields). Later stages and training must see the original.
- Writing outside `dataset/` because of a crafted advisory id.

## Approaches considered

1. **Bulk export zip (picked).** `https://osv-vulnerabilities.storage.googleapis.com/Maven/all.zip`,
   public GCS, one JSON per advisory. One download, no API pagination, no rate limits.
2. **osv.dev REST API** (`/v1/query`, `/v1/vulns/{id}`). Needs a list of ids first and one request per
   advisory. Slower, no benefit.
3. **GCS bucket listing per file.** Allows true per-file incremental fetch, but thousands of requests;
   the zip is small enough that re-downloading is cheaper.

## Design

- Language: Python 3, stdlib only (`urllib`, `zipfile`, `json`). Builder's call; matches the ML side.
- CLI: `python osv_dump.py [--out dataset] [--ecosystem Maven] [--zip PATH]`
  - `--zip` uses a local zip instead of downloading (offline runs, tests).
- Flow:
  1. Download `all.zip` to a temp file (streamed).
  2. For each `*.json` entry: parse, read `id` and `modified`.
  3. Validate `id` against `^[A-Za-z0-9][A-Za-z0-9._:-]*$`; skip and report otherwise. Zip content is untrusted.
  4. If `dataset/<ecosystem>/<id>/osv.json` exists with the same `modified`: skip. Else write the entry's original
     bytes (not re-serialized) atomically (temp file + rename).
  5. Print summary: new, updated, unchanged, invalid, and ids on disk that are no longer in the export
     (reported only, never deleted).
- Withdrawn advisories (`withdrawn` field) are kept as-is; later stages decide.

## Testing

pytest with a small fabricated zip: new / updated / unchanged / invalid id / path-traversal id /
missing-from-export cases.

## Left to the builder

File/module layout, logging format, progress output.
