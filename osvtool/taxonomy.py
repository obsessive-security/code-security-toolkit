"""Canonical vulnerability-class taxonomy for dataset export.

LLM judges emit free-text snake_case `vuln_class` values (178 distinct values across the first
963 fixes, 106 singletons). This module maps `(vuln_class_raw, cwe_primary)` deterministically to
a fixed 28-class vocabulary suited for Java/Kotlin PR security review, while export keeps the
original value in `vuln_class_raw`.

Mapping order:
  1. Exact canonical class name or alias table (`RAW_TO_CANONICAL`).
  2. Keyword rules on the normalized raw string (for unseen future judge outputs).
  3. Primary CWE fallback (`CWE_TO_CANONICAL`).
  4. `"other"` if nothing matches.
"""
from __future__ import annotations

import re

CANONICAL_CLASSES: tuple[str, ...] = (
    "xss",
    "missing_authorization",
    "authentication_bypass",
    "path_traversal",
    "deserialization",
    "xxe",
    "code_injection",
    "command_injection",
    "sql_injection",
    "ldap_injection",
    "other_injection",
    "csrf",
    "ssrf",
    "open_redirect",
    "http_request_smuggling",
    "denial_of_service",
    "redos",
    "information_disclosure",
    "credential_management",
    "tls_certificate_validation",
    "cryptographic_weakness",
    "sandbox_bypass",
    "insecure_file_handling",
    "web_security_misconfiguration",
    "race_condition",
    "memory_and_integer_safety",
    "integrity_and_supply_chain",
    "input_validation_and_other",
)

# Explicit aliases observed across v0.1 advisories (and obvious equivalents).
RAW_TO_CANONICAL: dict[str, str] = {
    # xss
    "xss": "xss",
    "cross_site_scripting": "xss",
    "html_injection": "xss",
    "html_injection_dos": "xss",
    # missing_authorization
    "missing_authorization": "missing_authorization",
    "authorization_bypass": "missing_authorization",
    "improper_authorization": "missing_authorization",
    "incorrect_authorization": "missing_authorization",
    "privilege_escalation": "missing_authorization",
    "privilege_escalation_privileged_action": "missing_authorization",
    "idor": "missing_authorization",
    "access_control_bypass": "missing_authorization",
    "improper_access_control": "missing_authorization",
    "improper_tenant_isolation": "missing_authorization",
    "dls_bypass": "missing_authorization",
    "user_impersonation_by_display_name": "missing_authorization",
    # authentication_bypass
    "authentication_bypass": "authentication_bypass",
    "improper_authentication": "authentication_bypass",
    "missing_authentication": "authentication_bypass",
    "authentication_bypass_spoofing": "authentication_bypass",
    "ip_spoofing_auth_bypass": "authentication_bypass",
    "improper_encoding_auth_bypass": "authentication_bypass",
    "session_fixation": "authentication_bypass",
    "session_confusion": "authentication_bypass",
    "insufficient_session_expiration": "authentication_bypass",
    "session_not_invalidated": "authentication_bypass",
    "improper_token_validation": "authentication_bypass",
    "signature_verification_bypass": "authentication_bypass",
    "improper_signature_verification": "authentication_bypass",
    "saml_signature_wrapping": "authentication_bypass",
    "claim_injection": "authentication_bypass",
    "improper_attestation_verification": "authentication_bypass",
    # path_traversal
    "path_traversal": "path_traversal",
    "directory_traversal": "path_traversal",
    "zip_slip": "path_traversal",
    "arbitrary_file_read": "path_traversal",
    "arbitrary_file_write": "path_traversal",
    "symlink_attack": "path_traversal",
    "path_normalization_bypass": "path_traversal",
    "untrusted_search_path": "path_traversal",
    # deserialization
    "deserialization": "deserialization",
    "unsafe_deserialization": "deserialization",
    "jndi_injection": "deserialization",
    # xxe
    "xxe": "xxe",
    "xml_external_entity": "xxe",
    "xml_entity_expansion": "xxe",
    "xml_entity_expansion_dos": "xxe",
    # code_injection
    "code_injection": "code_injection",
    "expression_language_injection": "code_injection",
    "el_injection": "code_injection",
    "spel_injection": "code_injection",
    "ognl_injection": "code_injection",
    "template_injection": "code_injection",
    "ssti": "code_injection",
    "unsafe_reflection": "code_injection",
    # command_injection
    "command_injection": "command_injection",
    "os_command_injection": "command_injection",
    "argument_injection": "command_injection",
    # sql_injection
    "sql_injection": "sql_injection",
    "sqli": "sql_injection",
    "query_injection": "sql_injection",
    "cypher_injection": "sql_injection",
    "sparql_injection": "sql_injection",
    "jdbc_parameter_injection": "sql_injection",
    "jdbc_property_injection": "sql_injection",
    # ldap_injection
    "ldap_injection": "ldap_injection",
    # other_injection
    "other_injection": "other_injection",
    "header_injection": "other_injection",
    "http_header_injection": "other_injection",
    "host_header_injection": "other_injection",
    "crlf_injection": "other_injection",
    "http_response_splitting": "other_injection",
    "log_injection": "other_injection",
    "xml_injection": "other_injection",
    "csv_injection": "other_injection",
    "json_injection": "other_injection",
    "format_string": "other_injection",
    "prototype_pollution": "other_injection",
    "mass_assignment": "other_injection",
    "improper_output_encoding": "other_injection",
    # csrf
    "csrf": "csrf",
    "cross_site_request_forgery": "csrf",
    "cross_site_websocket_hijacking": "csrf",
    # ssrf
    "ssrf": "ssrf",
    "server_side_request_forgery": "ssrf",
    # open_redirect
    "open_redirect": "open_redirect",
    # http_request_smuggling
    "http_request_smuggling": "http_request_smuggling",
    "http_response_desynchronization": "http_request_smuggling",
    # denial_of_service
    "denial_of_service": "denial_of_service",
    "dos": "denial_of_service",
    "uncontrolled_resource_consumption": "denial_of_service",
    "resource_exhaustion": "denial_of_service",
    "xml_resource_exhaustion": "denial_of_service",
    "uncontrolled_recursion": "denial_of_service",
    "infinite_loop": "denial_of_service",
    "infinite_loop_dos": "denial_of_service",
    "denial_of_service_infinite_loop": "denial_of_service",
    "decompression_bomb": "denial_of_service",
    "memory_leak": "denial_of_service",
    "memory_leak_dos": "denial_of_service",
    "memory_exhaustion": "denial_of_service",
    "uncontrolled_memory_allocation": "denial_of_service",
    "resource_leak": "denial_of_service",
    "unbounded_cache": "denial_of_service",
    # redos
    "redos": "redos",
    "regex_dos": "redos",
    # information_disclosure
    "information_disclosure": "information_disclosure",
    "information_exposure": "information_disclosure",
    "sensitive_data_exposure": "information_disclosure",
    "sensitive_information_exposure": "information_disclosure",
    "sensitive_information_disclosure": "information_disclosure",
    "sensitive_info_in_logs": "information_disclosure",
    "sensitive_information_in_logs": "information_disclosure",
    "sensitive_info_in_log": "information_disclosure",
    "sensitive_data_logging": "information_disclosure",
    "sensitive_data_in_logs": "information_disclosure",
    "sensitive_data_exposure_in_logs": "information_disclosure",
    "sensitive_info_in_process_args": "information_disclosure",
    "sensitive_data_caching": "information_disclosure",
    "user_enumeration": "information_disclosure",
    "credential_leak_on_redirect": "information_disclosure",
    "cache_key_collision": "information_disclosure",
    # credential_management
    "credential_management": "credential_management",
    "plaintext_credential_storage": "credential_management",
    "plaintext_password_storage": "credential_management",
    "cleartext_storage": "credential_management",
    "cleartext_storage_of_credentials": "credential_management",
    "cleartext_storage_of_secret": "credential_management",
    "cleartext_storage_of_private_key": "credential_management",
    "cleartext_credential_storage": "credential_management",
    "cleartext_password_exposure": "credential_management",
    "cleartext_transmission": "credential_management",
    "cleartext_secret_exposure": "credential_management",
    "missing_encryption": "credential_management",
    "encryption_bypass": "credential_management",
    "credential_exposure": "credential_management",
    "credentials_exposure": "credential_management",
    "credential_disclosure": "credential_management",
    "credential_leak": "credential_management",
    "hardcoded_credentials": "credential_management",
    "hardcoded_cryptographic_key": "credential_management",
    "weak_cryptographic_key": "credential_management",
    # tls_certificate_validation
    "tls_certificate_validation": "tls_certificate_validation",
    "improper_certificate_validation": "tls_certificate_validation",
    "improper_hostname_verification": "tls_certificate_validation",
    "weak_tls_protocol": "tls_certificate_validation",
    "tls_downgrade": "tls_certificate_validation",
    "man_in_the_middle": "tls_certificate_validation",
    # cryptographic_weakness
    "cryptographic_weakness": "cryptographic_weakness",
    "timing_attack": "cryptographic_weakness",
    "timing_side_channel": "cryptographic_weakness",
    "user_enumeration_timing": "cryptographic_weakness",
    "padding_oracle": "cryptographic_weakness",
    "decryption_oracle": "cryptographic_weakness",
    "weak_crypto_mode": "cryptographic_weakness",
    "weak_crypto_tampering": "cryptographic_weakness",
    "weak_secret_generation": "cryptographic_weakness",
    "predictable_session_id": "cryptographic_weakness",
    "predictable_multipart_boundary": "cryptographic_weakness",
    # sandbox_bypass
    "sandbox_bypass": "sandbox_bypass",
    "sandbox_escape": "sandbox_bypass",
    "security_manager_bypass": "sandbox_bypass",
    "agent_to_controller_bypass": "sandbox_bypass",
    # insecure_file_handling
    "insecure_file_handling": "insecure_file_handling",
    "insecure_temp_file": "insecure_file_handling",
    "insecure_temporary_file": "insecure_file_handling",
    "insecure_file_permissions": "insecure_file_handling",
    "insecure_default_permissions": "insecure_file_handling",
    "unrestricted_file_upload": "insecure_file_handling",
    # web_security_misconfiguration
    "web_security_misconfiguration": "web_security_misconfiguration",
    "cors_misconfiguration": "web_security_misconfiguration",
    "clickjacking": "web_security_misconfiguration",
    "insecure_cookie": "web_security_misconfiguration",
    "insecure_http_methods": "web_security_misconfiguration",
    "content_spoofing": "web_security_misconfiguration",
    "idn_homograph_spoofing": "web_security_misconfiguration",
    "security_constraint_bypass": "web_security_misconfiguration",
    # race_condition
    "race_condition": "race_condition",
    "toctou": "race_condition",
    "race_condition_toctou": "race_condition",
    # memory_and_integer_safety
    "memory_and_integer_safety": "memory_and_integer_safety",
    "integer_overflow": "memory_and_integer_safety",
    "integer_overflow_dos": "memory_and_integer_safety",
    "integer_sign_conversion": "memory_and_integer_safety",
    "out_of_bounds_memory_access": "memory_and_integer_safety",
    "out_of_bounds_write": "memory_and_integer_safety",
    "out_of_bounds_read": "memory_and_integer_safety",
    "buffer_overflow_dos": "memory_and_integer_safety",
    # integrity_and_supply_chain
    "integrity_and_supply_chain": "integrity_and_supply_chain",
    "integrity_check_bypass": "integrity_and_supply_chain",
    "missing_integrity_check": "integrity_and_supply_chain",
    "insecure_dependency_resolution": "integrity_and_supply_chain",
    "dependency_locking_bypass": "integrity_and_supply_chain",
    # input_validation_and_other
    "input_validation_and_other": "input_validation_and_other",
    "improper_input_validation": "input_validation_and_other",
    "input_validation_bypass": "input_validation_and_other",
    "improper_cookie_parsing": "input_validation_and_other",
    "uri_parsing_differential": "input_validation_and_other",
    "improper_error_handling": "input_validation_and_other",
    "improper_resource_reinitialization": "input_validation_and_other",
    "insecure_default": "input_validation_and_other",
    "item_duplication": "input_validation_and_other",
}

# Fallback substring rules for unseen future free-text vuln_class values.
_KEYWORD_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bxss\b|cross_site_script|html_inject"), "xss"),
    (re.compile(r"\bxxe\b|xml_entity|external_entit"), "xxe"),
    (re.compile(r"\bcsrf\b|xsrf|websocket_hijack"), "csrf"),
    (re.compile(r"\bssrf\b|server_side_request"), "ssrf"),
    (re.compile(r"open_redirect|unvalidated_redirect"), "open_redirect"),
    (re.compile(r"request_smuggl|response_desync"), "http_request_smuggling"),
    (re.compile(r"deserializ|jndi"), "deserialization"),
    (re.compile(r"sql_inject|\bsqli\b|cypher_inject|sparql_inject|jdbc_.*inject|query_inject"), "sql_injection"),
    (re.compile(r"ldap_inject"), "ldap_injection"),
    (re.compile(r"command_inject|argument_inject|os_cmd"), "command_injection"),
    (re.compile(r"code_inject|expression_lang|\bel_inject|spel_inject|ognl|template_inject|ssti|reflect"), "code_injection"),
    (re.compile(r"path_travers|dir.*travers|zip_slip|symlink|arbitrary_file|search_path"), "path_traversal"),
    (re.compile(r"redos|regex.*dos|backtrack"), "redos"),
    (re.compile(r"sandbox|security_manager|agent_to_controller"), "sandbox_bypass"),
    (re.compile(r"certificat|hostname_verif|tls_|ssl_|mitm|man_in_the_middle"), "tls_certificate_validation"),
    (re.compile(r"timing|side_channel|padding_oracle|decryption_oracle|weak_crypto|weak_secret|predictable_|prng|nonce"), "cryptographic_weakness"),
    (re.compile(r"cleartext|plaintext|hardcoded_.*(cred|pass|key|secret)|credential_(expos|disclos|leak)|missing_encrypt"), "credential_management"),
    (re.compile(r"authz|authoriz|privilege_esc|\bidor\b|access_control|tenant_isolat|impersonat"), "missing_authorization"),
    (re.compile(r"authn|authenticat|session_|token_valid|signature_verif|signature_wrap|saml_"), "authentication_bypass"),
    (re.compile(r"header_inject|crlf|response_split|log_inject|xml_inject|csv_inject|json_inject|format_string|prototype_pollut|mass_assign"), "other_injection"),
    (re.compile(r"temp.*file|file_perm|file_upload"), "insecure_file_handling"),
    (re.compile(r"cors|clickjack|insecure_cookie|http_method|spoofing"), "web_security_misconfiguration"),
    (re.compile(r"race_cond|toctou"), "race_condition"),
    (re.compile(r"integer_over|integer_under|out_of_bounds|buffer_over|sign_conver"), "memory_and_integer_safety"),
    (re.compile(r"integrity|dependency_|supply_chain"), "integrity_and_supply_chain"),
    (re.compile(r"denial_of_service|\bdos\b|exhaust|resource_consum|recursion|infinite_loop|decompression_bomb|memory_leak|resource_leak|unbounded"), "denial_of_service"),
    (re.compile(r"info.*disclos|info.*expos|sensitive_.*(data|info)|user_enum|cache_key"), "information_disclosure"),
]

# Primary CWE fallback when raw vuln_class is missing or unrecognized.
CWE_TO_CANONICAL: dict[str, str] = {
    "CWE-79": "xss", "CWE-80": "xss",
    "CWE-862": "missing_authorization", "CWE-863": "missing_authorization", "CWE-285": "missing_authorization",
    "CWE-639": "missing_authorization", "CWE-269": "missing_authorization", "CWE-284": "missing_authorization",
    "CWE-270": "missing_authorization",
    "CWE-287": "authentication_bypass", "CWE-306": "authentication_bypass", "CWE-288": "authentication_bypass",
    "CWE-290": "authentication_bypass", "CWE-345": "authentication_bypass", "CWE-347": "authentication_bypass",
    "CWE-384": "authentication_bypass", "CWE-613": "authentication_bypass", "CWE-636": "authentication_bypass",
    "CWE-22": "path_traversal", "CWE-23": "path_traversal", "CWE-59": "path_traversal",
    "CWE-73": "path_traversal", "CWE-426": "path_traversal",
    "CWE-502": "deserialization",
    "CWE-611": "xxe", "CWE-776": "xxe",
    "CWE-94": "code_injection", "CWE-95": "code_injection", "CWE-917": "code_injection",
    "CWE-470": "code_injection", "CWE-1336": "code_injection",
    "CWE-78": "command_injection", "CWE-88": "command_injection",
    "CWE-89": "sql_injection", "CWE-943": "sql_injection",
    "CWE-90": "ldap_injection",
    "CWE-93": "other_injection", "CWE-113": "other_injection", "CWE-117": "other_injection",
    "CWE-91": "other_injection", "CWE-1236": "other_injection", "CWE-134": "other_injection",
    "CWE-1321": "other_injection", "CWE-915": "other_injection", "CWE-116": "other_injection",
    "CWE-346": "other_injection",
    "CWE-352": "csrf", "CWE-1385": "csrf",
    "CWE-918": "ssrf",
    "CWE-601": "open_redirect",
    "CWE-444": "http_request_smuggling", "CWE-696": "http_request_smuggling",
    "CWE-400": "denial_of_service", "CWE-770": "denial_of_service", "CWE-789": "denial_of_service",
    "CWE-674": "denial_of_service", "CWE-835": "denial_of_service", "CWE-409": "denial_of_service",
    "CWE-401": "denial_of_service", "CWE-772": "denial_of_service", "CWE-460": "denial_of_service",
    "CWE-1333": "redos",
    "CWE-200": "information_disclosure", "CWE-209": "information_disclosure", "CWE-212": "information_disclosure",
    "CWE-532": "information_disclosure", "CWE-204": "information_disclosure", "CWE-214": "information_disclosure",
    "CWE-525": "information_disclosure", "CWE-524": "information_disclosure",
    "CWE-256": "credential_management", "CWE-312": "credential_management", "CWE-319": "credential_management",
    "CWE-522": "credential_management", "CWE-798": "credential_management", "CWE-321": "credential_management",
    "CWE-311": "credential_management", "CWE-549": "credential_management",
    "CWE-295": "tls_certificate_validation", "CWE-297": "tls_certificate_validation",
    "CWE-757": "tls_certificate_validation", "CWE-322": "tls_certificate_validation",
    "CWE-208": "cryptographic_weakness", "CWE-203": "cryptographic_weakness", "CWE-327": "cryptographic_weakness",
    "CWE-330": "cryptographic_weakness", "CWE-338": "cryptographic_weakness", "CWE-353": "cryptographic_weakness",
    "CWE-693": "sandbox_bypass",
    "CWE-377": "insecure_file_handling", "CWE-378": "insecure_file_handling", "CWE-379": "insecure_file_handling",
    "CWE-276": "insecure_file_handling", "CWE-732": "insecure_file_handling", "CWE-434": "insecure_file_handling",
    "CWE-942": "web_security_misconfiguration", "CWE-1021": "web_security_misconfiguration",
    "CWE-614": "web_security_misconfiguration", "CWE-650": "web_security_misconfiguration",
    "CWE-451": "web_security_misconfiguration", "CWE-1007": "web_security_misconfiguration",
    "CWE-177": "web_security_misconfiguration",
    "CWE-367": "race_condition", "CWE-362": "race_condition",
    "CWE-190": "memory_and_integer_safety", "CWE-681": "memory_and_integer_safety",
    "CWE-119": "memory_and_integer_safety", "CWE-120": "memory_and_integer_safety",
    "CWE-125": "memory_and_integer_safety", "CWE-787": "memory_and_integer_safety",
    "CWE-195": "memory_and_integer_safety",
    "CWE-354": "integrity_and_supply_chain", "CWE-494": "integrity_and_supply_chain",
    "CWE-829": "integrity_and_supply_chain",
    "CWE-20": "input_validation_and_other", "CWE-184": "input_validation_and_other",
    "CWE-754": "input_validation_and_other", "CWE-755": "input_validation_and_other",
    "CWE-665": "input_validation_and_other", "CWE-1188": "input_validation_and_other",
}


def canonicalize_vuln_class(raw: str | None, cwe_primary: str | None = None) -> str | None:
    """Map raw judge `vuln_class` (and optional `cwe_primary`) to one of `CANONICAL_CLASSES`.

    Returns None when both `raw` and `cwe_primary` are absent (e.g. non-fixed advisories).
    """
    if not raw and not cwe_primary:
        return None
    if raw:
        key = re.sub(r"[\s-]+", "_", raw.strip().lower())
        if key in RAW_TO_CANONICAL:
            return RAW_TO_CANONICAL[key]
        for rx, canon in _KEYWORD_RULES:
            if rx.search(key):
                return canon
    if cwe_primary:
        cwe = cwe_primary.strip().upper()
        if cwe in CWE_TO_CANONICAL:
            return CWE_TO_CANONICAL[cwe]
    return "input_validation_and_other"
