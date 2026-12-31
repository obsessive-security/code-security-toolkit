# Refreshed source evidence

The six tables were rebuilt from retained source inputs against `workspace/runs/comparison/refresh/baseline.jsonl`. Run `PYTHONPATH=. .venv/bin/python researches/datasources-comparison/refresh/sources/run.py` from the repository root; the SAP parser uses its retained offline PyYAML dependency. The source parsers accept baseline and output overrides while retaining their previous defaults. The six `matches.csv` files had identical SHA-256 digests on repeat execution. OSV additionally requires its `review.csv` and `candidates.csv` for non-endpoint links. The tables are raw evidence, not the deduplicated reconciliation: they can include local-only rows, short hashes, ambiguous aliases, pending records and repository conflicts. Those must be filtered according to the shared matching rules. GHSA and OSV extraction is exact-ID based, so alias-only source records remain unexamined.

| Source | Raw matches rows | Scope and limitations |
|---|---:|---|
| GHSA | 9,229 | Pinned reviewed Maven archive; withdrawn omitted. Direct references and local-only rows are mixed. |
| OSV | 2,177 | Pinned Maven archive; `matches.csv` is endpoint rows only; include review and candidates for other evidence. |
| SAP Project KB | 1,771 | Pinned statement archive; partial interpretation, aliases and short SHAs require filtering. |
| CVEfixes | 5,786 | Partial retained byte range containing fixes table, not a fully verified archive; file and method coverage unavailable. |
| MoreFixes | 2,549 | Retained fixes table, score ≥65; patch archive unavailable. |
| ReposVul | 886 | Partial Java input; unmatched records and locally non-Java or unknown-language rows require exclusion. Split and date coverage remain unknown. |

Row counts are not distinct advisories, links, or measurements of source completeness. Source revisions, input hashes, licenses, collection limits and retrieval details remain in the six original manifests. Reconciliation must use exact IDs or unambiguous aliases, canonical repositories and full hashes, enforce Java compatibility for ReposVul, and report endpoint, verified interior and unresolved separately. OSV, GHSA and the local pipeline are dependent. Pending and other processed records must remain separate from fixed comparisons; available evidence is not proof of correctness or novelty.
