# Fixed-tag follow-up

Nine triples have only negative or incomplete tested fixed-tag checks; unavailable tags do not enter selection. All nine selected messages contain tracker-like identifiers, all nine have at least one reachable commit with a matching token, eight have a sibling priority fix reaching a tested tag, and five have an equal stable patch ID among checked reachable tracker commits. These are row counts, not independent fixes or correctness findings.

| Advisory | Selected commit | Tracker | Sibling reaches | Reachable tracker commits | Equal patch commits |
|---|---|---|---:|---:|---:|
| GHSA-244r-fcj3-ghjq | `2f7c0aeee6a50e74660b18441166f8a42e58e13c` | RESTEASY-2843 | 2 | 2 | 0 |
| GHSA-244r-fcj3-ghjq | `358777a3d31763ba62402dae2b24ab0e81dbc10d` | RESTEASY-2843 | 2 | 2 | 1 |
| GHSA-244r-fcj3-ghjq | `aef542c7d74e93079751f3241bb4174609320be5` | RESTEASY-2843 | 2 | 2 | 0 |
| GHSA-8c82-9rgp-4qvr | `66c29452932a52ad3a42062e89736729e27095d6` | SLING-7041 | 0 | 1 | 1 |
| GHSA-c9jj-3wvg-q65h | `be36ef01842885b556a4e7b40b5e2e8e7b1d2816` | PDFBOX-4505 | 1 | 1 | 0 |
| GHSA-gx96-vgf7-hwfg | `ea7d321b6e23cf017437846bcee4de19784cf6c8` | PDFBOX-4071 | 2 | 179 | 0 |
| GHSA-m3c3-9qj7-7xmx | `2bbbcfa698bae27b50e2b8b5f3f3e610493eab7c` | XWIKI-20447;XWIKI-20449 | 2 | 3 | 1 |
| GHSA-m3c3-9qj7-7xmx | `e052da46b428e4c2b03a1aa4415d4edba94f6079` | XWIKI-20447;XWIKI-20449 | 2 | 3 | 1 |
| GHSA-r32r-3977-cgc3 | `ed895ce02d398dc0a1c87bf7a39965da6c8b82ff` | KEYCLOAK-699 | 1 | 1 | 1 |

Full tag, sibling and candidate object IDs are in `workspace/runs/comparison/validation/ghsa/supplement.csv`. For GHSA-8c82-9rgp-4qvr, reachable commit `868a2cfc96fe0498b43f6a69a2141ad2cbf80594` has the same stable patch ID as the selected commit. Equal IDs suggest similar diffs, not security relevance.

Tracker search uses exact token boundaries for uppercase tracker-like prefixes and at least three digits, excluding CVEs. Other token forms are unchecked. Only the first 20 lexically sorted reachable tracker commits per row receive patch comparisons; Git calls time out after three seconds and missing patch IDs can reflect unavailable blobs, merges, empty or binary diffs, or timeout. Thus absence of equality is not a negative finding. Git history may be incomplete. Sibling results are unioned over tested tags, with tag and commit IDs retained in the CSV; the pairwise relationship is not retained.

Replay: `PYTHONPATH=. .venv/bin/python researches/datasources-comparison/validation/ghsa/supplement.py`. A repeat run matched the CSV byte-for-byte. The existing main validation outputs were not changed.
