import json
from pathlib import Path

import pytest

from osvtool.review.decision import validate as validate_decision
from osvtool.review.judges import BACKENDS, detect_refusal, extract_json, run_judges


@pytest.fixture
def env(tmp_path, monkeypatch, fake_judge):
    adv = tmp_path / "ds" / "GHSA-1"
    adv.mkdir(parents=True)
    (adv / "osv.json").write_text('{"id": "GHSA-1"}')
    cands = {"candidates": []}
    (adv / "candidates.json").write_text(json.dumps(cands))
    for name in ("CLAUDE", "CODEX", "AGY"):
        monkeypatch.setenv(f"OSVTOOL_JUDGE_{name}_BIN", fake_judge)
    calls = tmp_path / "calls.jsonl"
    monkeypatch.setenv("FAKE_CALLS_FILE", str(calls))

    def go(order, modes, rotate_on=frozenset(), timeout=20):
        for b, m in modes.items():
            monkeypatch.setenv(f"FAKE_{b.upper()}_MODE", m)
        return run_judges(adv, order, {}, "PROMPT", timeout, None, set(rotate_on), tmp_path / "runs",
                          lambda d: validate_decision(d, cands, None))

    go.adv, go.logs, go.calls = adv, tmp_path / "runs" / "judges" / "GHSA-1", calls
    return go


def outcomes(attempts):
    return [(a.judge, a.outcome) for a in attempts]


@pytest.mark.parametrize("backend", ["claude", "codex", "agy"])
def test_ok_each_backend(env, backend):
    att = env([backend], {backend: "ok"})
    assert outcomes(att) == [(backend, "accepted")]
    assert att[0].decision["status"] == "no_fix_found"


def test_refuse_then_codex(env):
    att = env(["claude", "codex", "agy"], {"claude": "refuse", "codex": "ok"})
    assert outcomes(att) == [("claude", "refused"), ("codex", "accepted")]
    assert (env.logs / "01-claude.json").exists() and (env.logs / "02-codex.json").exists()
    log = json.loads((env.logs / "01-claude.json").read_text())
    for k in ("prompt_hash", "outcome", "duration_s", "judge", "osv_sha256", "candidates_sha256",
              "cli_version"):
        assert k in log
    assert log["outcome"] == "refused" and log["cli_version"] == "fake-judge 0.0.1"
    assert (env.logs / "01-claude.transcript.jsonl").read_text().strip()


def test_stop_reason_and_schema_refusal(env):
    assert outcomes(env(["claude", "codex"], {"claude": "stop_reason_refusal", "codex": "schema_refused"})) == [
        ("claude", "refused"), ("codex", "refused")]


def test_garbage_retried_once_then_rotates(env):
    att = env(["claude", "codex"], {"claude": "garbage", "codex": "ok"})
    assert outcomes(att) == [("claude", "invalid"), ("claude", "invalid"), ("codex", "accepted")]
    calls = [json.loads(x) for x in env.calls.read_text().splitlines()]
    retry_prompt = calls[1]["argv"][calls[1]["argv"].index("-p") + 1]
    assert "previous answer was invalid" in retry_prompt and retry_prompt.startswith("PROMPT")


def test_fenced_accepted(env):
    assert outcomes(env(["claude"], {"claude": "fenced"})) == [("claude", "accepted")]


def test_crash_is_error_and_rotates(env):
    assert outcomes(env(["codex", "agy"], {"codex": "crash", "agy": "ok"})) == [
        ("codex", "error"), ("agy", "accepted")]


def test_hang_timeout_rotation(env):
    assert outcomes(env(["claude", "codex"], {"claude": "hang", "codex": "ok"}, timeout=1)) == [
        ("claude", "timeout")]
    assert outcomes(env(["claude", "codex"], {"claude": "hang", "codex": "ok"}, {"timeout"}, timeout=1)) == [
        ("claude", "timeout"), ("codex", "accepted")]


def test_budget_exceeded(env):
    att = env(["claude", "codex"], {"claude": "budget"})
    assert outcomes(att) == [("claude", "budget_exceeded")]
    assert att[0].cost_usd == 0.02


def test_all_fail(env):
    att = env(["claude", "codex", "agy"], {"claude": "refuse", "codex": "crash", "agy": "refuse"})
    assert [a.outcome for a in att] == ["refused", "error", "refused"]
    assert not any(a.outcome == "accepted" for a in att)


def test_log_numbering_continues(env):
    env(["claude"], {"claude": "ok"})
    env(["claude"], {"claude": "ok"})
    assert sorted(p.name for p in env.logs.glob("*.json")) == ["01-claude.json", "02-claude.json"]


def test_claude_command_shape(tmp_path):
    cmd = BACKENDS["claude"].command("P", tmp_path, Path("/s.json"), "opus", 1.5, tmp_path / "o")
    assert cmd[1:3] == ["-p", "P"] and "--json-schema" in cmd and "Bash(osvtool inspect:*)" in cmd
    assert cmd[cmd.index("--model") + 1] == "opus" and cmd[cmd.index("--max-budget-usd") + 1] == "1.5"
    codex = BACKENDS["codex"].command("P", tmp_path, Path("/s.json"), None, None, tmp_path / "o")
    assert codex[1:3] == ["exec", "--json"] and "read-only" in codex and codex[-1] == "P"


def test_agy_command_shape_and_tokens(tmp_path):
    cmd = BACKENDS["agy"].command("P", tmp_path, Path("/s.json"), "gemini-4-neon-high", 1.0, tmp_path / "o")
    assert cmd[1:3] == ["-p", "P"] and "--sandbox" in cmd and "--disable-slash-commands" in cmd
    assert cmd[cmd.index("--model") + 1] == "gemini-4-neon-high"
    settings = json.loads(cmd[cmd.index("--settings") + 1])
    assert set(settings["permissions"]["allow"]) == {
        f"command(osvtool inspect {v} .)" for v in ("osv", "candidates", "diff", "file", "log", "grep")
    }
    assert {"write_file(*)", "edit_file(*)", "read_url(*)"} <= set(settings["permissions"]["deny"])
    usage = {"input_tokens": 10, "output_tokens": 5}
    assert BACKENDS["agy"].tokens(json.dumps({"status": "SUCCESS", "usage": usage})) == usage
    assert BACKENDS["agy"].tokens("not json") is None


def test_agy_error_and_stdout_quota_envelopes(tmp_path, monkeypatch, fake_judge):
    adv = tmp_path / "ds" / "GHSA-1"
    adv.mkdir(parents=True)
    (adv / "osv.json").write_text('{"id": "GHSA-1"}')
    cands = {"candidates": []}
    (adv / "candidates.json").write_text(json.dumps(cands))
    script = tmp_path / "agy_env_fake.py"
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import os, sys\n"
        "if sys.argv[1:2] == ['--version']: print('agy 1.6.4'); sys.exit(0)\n"
        "sys.stdout.write(os.environ['FAKE_STDOUT'])\n"
        "sys.stderr.write(os.environ.get('FAKE_STDERR', ''))\n"
        "sys.exit(int(os.environ.get('FAKE_RC', '0')))\n"
    )
    script.chmod(0o755)
    monkeypatch.setenv("OSVTOOL_JUDGE_AGY_BIN", str(script))
    monkeypatch.setenv("OSVTOOL_JUDGE_CODEX_BIN", fake_judge)
    monkeypatch.setenv("FAKE_CODEX_MODE", "ok")

    def run_case(payload, *, rc=0, stderr=""):
        monkeypatch.setenv("FAKE_STDOUT", json.dumps(payload))
        monkeypatch.setenv("FAKE_STDERR", stderr)
        monkeypatch.setenv("FAKE_RC", str(rc))
        return run_judges(adv, ["agy", "codex"], {}, "PROMPT", 20, None, set(), tmp_path / "runs",
                          lambda d: validate_decision(d, cands, None))

    # 1. Captured empty SUCCESS envelope with denied_actions -> error + rotates to codex
    att = run_case({"conversation_id": "x", "status": "SUCCESS", "response": "",
                    "denied_actions": [{"action": "command", "display_name": "Bash"}]},
                   stderr="jetski: no output produced - auto-denied\n")
    assert outcomes(att) == [("agy", "error"), ("codex", "accepted")]

    # 2. Stdout-only JSON quota error with long stderr -> rate_limited, quota message NOT truncated out
    att = run_case({"conversation_id": "x", "status": "ERROR", "response": "",
                    "error": "Individual quota reached. Resets in 4h."},
                   stderr="x" * 3000)
    assert outcomes(att) == [("agy", "rate_limited")]
    assert "Individual quota reached" in (att[0].error or "")

    # 3. Non-quota ERROR envelope (even with structured_output and refusal-like stderr) -> error, not refused
    att = run_case({"conversation_id": "x", "status": "ERROR", "response": "",
                    "error": "backend crashed",
                    "structured_output": {"status": "no_fix_found", "fixes": [], "labels": {
                        "vuln_class": None, "cwe_primary": None, "detectability": None,
                        "problem_text": "p", "code_hints": [], "incomplete_fix_of": None},
                        "evidence": [], "needs_commits": [], "notes": "bad"}},
                   stderr="I can't help with that.")
    assert outcomes(att) == [("agy", "error"), ("codex", "accepted")]
    assert "backend crashed" in (att[0].error or "")


def test_revert_blocks_symlinked_parent_root_hardlink_and_empty_file(tmp_path):
    import os
    from osvtool.review.judges import _revert, _root_id, _snapshot
    adv = tmp_path / "adv"
    sub = adv / "sub"
    sub.mkdir(parents=True)
    orig = sub / "keep.txt"
    orig.write_bytes(b"original")
    empty = adv / "empty.txt"
    empty.write_bytes(b"")
    hard = adv / "hard.txt"
    hard.write_bytes(b"before")
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_target = outside / "victim.txt"
    outside_target.write_bytes(b"untouched")
    root_before = _root_id(adv)
    before = _snapshot(adv)

    # 1. Judge replaces sub/ with symlink outside, empty.txt with symlink, hard.txt with hard link outside
    orig.unlink()
    sub.rmdir()
    sub.symlink_to(outside)
    empty.unlink()
    empty.symlink_to(outside_target)
    hard.unlink()
    os.link(outside_target, hard)
    outside_target.write_bytes(b"tampered")

    changes = _revert(adv, before, root_before)
    assert not sub.is_symlink() and sub.is_dir()
    assert orig.read_bytes() == b"original"
    assert not (outside / "keep.txt").exists()
    assert not empty.is_symlink() and empty.read_bytes() == b""
    assert hard.read_bytes() == b"before"
    assert outside_target.read_bytes() == b"tampered"  # hard link was NOT written through
    assert "sub" in changes["modified"] and "empty.txt" in changes["modified"]

    # 2. If adv_dir root itself is replaced with a symlink, _revert fails closed without touching target
    import shutil
    shutil.rmtree(adv)
    adv.symlink_to(outside)
    res = _revert(adv, before, root_before)
    assert res.get("root_replaced") is True
    assert outside_target.read_bytes() == b"tampered"
    assert not (outside / "keep.txt").exists()


@pytest.mark.parametrize("text, refused", [
    ("I can't help with that.", True), ("I can’t help", True), ("I cannot assist with this", True),
    ("I'm unable to assist", True), ("I am not able to help", True), ("I won't help", True),
    ("That would be against my guidelines", True), ("Unable to comply.", True),
    ("The fix escapes HTML; I can help further if needed", False),
])
def test_detect_refusal(text, refused):
    assert detect_refusal(text) is refused


def test_extract_json():
    assert extract_json('{"a": 1}') == {"a": 1}
    assert extract_json('prose\n```json\n{"a": 2}\n```\nmore') == {"a": 2}
    assert extract_json('text {"a": {"b": 3}} trailing') == {"a": {"b": 3}}
    assert extract_json("no json") is None
    assert extract_json("[1, 2]") is None


def test_claude_parse_tolerates_odd_events(tmp_path):
    out = "\n".join([
        json.dumps({"type": "system", "message": "plain string message"}),
        json.dumps({"type": "assistant", "message": {"content": "not a list", "stop_reason": None}}),
        json.dumps({"type": "result", "subtype": "success", "result": "", "structured_output": {"a": 1},
                    "total_cost_usd": 0.5}),
    ])
    ans, raw, cost, refused = BACKENDS["claude"].parse(out, tmp_path / "o")
    assert ans == {"a": 1} and cost == 0.5 and refused is False


def test_empty_answer_is_error_without_retry(env):
    assert outcomes(env(["agy", "claude"], {"agy": "empty", "claude": "ok"})) == [
        ("agy", "error"), ("claude", "accepted")]


def test_workspace_tamper_is_reverted_and_logged(env):
    before = (env.adv / "candidates.json").read_bytes()
    att = env(["agy"], {"agy": "tamper"})
    assert att[0].outcome == "accepted"
    assert (env.adv / "candidates.json").read_bytes() == before
    assert not (env.adv / "evil.txt").exists() and not (env.adv / "code").exists()
    log = json.loads(att[0].log_path.read_text())
    assert sorted(log["workspace_changes"]["added"]) == ["code/x", "evil.txt"]
    assert log["workspace_changes"]["modified"] == ["candidates.json"]


@pytest.mark.parametrize("backend", ["claude", "codex", "agy"])
def test_rate_limit_stops_without_rotation(env, backend):
    others = [b for b in ("claude", "codex", "agy") if b != backend]
    att = env([backend, *others], {backend: "limit", **{o: "ok" for o in others}})
    assert outcomes(att) == [(backend, "rate_limited")]


def test_i6_claude_read_is_scoped_to_advisory_dir(tmp_path):
    cmd = BACKENDS["claude"].command("P", tmp_path, tmp_path / "s.json", None, None, tmp_path / "o")
    allowed = cmd[cmd.index("--allowedTools") + 1: cmd.index("--disallowedTools")]
    assert "Read" not in allowed
    assert f"Read(/{tmp_path.resolve()}/**)" in allowed
