import json

from osvtool.review.decision import DECISION_SCHEMA_PATH


def test_decision_schema_has_no_meta_schema_key():
    # claude --json-schema rejects "$schema": ".../draft/2020-12/schema" ("no schema with key or ref")
    assert "$schema" not in json.loads(DECISION_SCHEMA_PATH.read_text())


def test_decision_schema_is_strict_compatible():
    # codex --output-schema (OpenAI strict mode): every object lists all properties as required
    def walk(node):
        if isinstance(node, dict):
            if node.get("type") == "object":
                assert node.get("additionalProperties") is False
                assert set(node.get("required", [])) == set(node.get("properties", {}))
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)
    walk(json.loads(DECISION_SCHEMA_PATH.read_text()))
