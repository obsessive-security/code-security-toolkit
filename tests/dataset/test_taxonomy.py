from __future__ import annotations

from osvtool.dataset.taxonomy import CANONICAL_CLASSES, RAW_TO_CANONICAL, canonicalize_vuln_class


def test_all_aliases_map_to_canonical_classes():
    for raw, target in RAW_TO_CANONICAL.items():
        assert target in CANONICAL_CLASSES, f"{raw} -> {target}"
        assert canonicalize_vuln_class(raw) == target


def test_keyword_and_cwe_fallbacks():
    assert canonicalize_vuln_class("custom_spel_injection_variant") == "code_injection"
    assert canonicalize_vuln_class("novel_regex_backtracking_dos") == "redos"
    assert canonicalize_vuln_class("totally_unrecognized_xyz", "CWE-611") == "xxe"
    assert canonicalize_vuln_class("totally_unrecognized_xyz", "CWE-99999") == "input_validation_and_other"
    assert canonicalize_vuln_class(None, "CWE-89") == "sql_injection"
    assert canonicalize_vuln_class(None, None) is None
