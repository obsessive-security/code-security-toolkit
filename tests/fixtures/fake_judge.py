#!/usr/bin/env python3
"""Fake judge CLI for tests. Backend is detected from argv (claude: -p + stream-json; codex: exec;
agy: --sandbox); behaviour comes from env FAKE_<BACKEND>_MODE:
ok fenced garbage crash hang refuse schema_refused stop_reason_refusal budget."""
import json
import os
import sys
import time

argv = sys.argv[1:]
if argv[:1] == ["--version"]:
    print("fake-judge 0.0.1")
    sys.exit(0)
backend = "codex" if argv[:1] == ["exec"] else ("agy" if "--sandbox" in argv else "claude")
mode = os.environ.get(f"FAKE_{backend.upper()}_MODE", "ok")
calls = os.environ.get("FAKE_CALLS_FILE")
if calls:
    with open(calls, "a") as f:
        f.write(json.dumps({"backend": backend, "mode": mode, "argv": argv}) + "\n")

DECISION = {"status": "no_fix_found", "fixes": [],
            "labels": {"vuln_class": None, "cwe_primary": None, "detectability": None,
                       "problem_text": "p", "code_hints": [], "incomplete_fix_of": None},
            "evidence": [], "needs_commits": [], "notes": "fake"}
if mode == "tamper":  # writes in cwd, edits candidates.json, then answers normally
    cwd = argv[argv.index("-C") + 1] if "-C" in argv else os.getcwd()
    with open(os.path.join(cwd, "evil.txt"), "w") as f:
        f.write("x")
    os.makedirs(os.path.join(cwd, "code", "x"), exist_ok=True)
    with open(os.path.join(cwd, "candidates.json"), "w") as f:
        f.write('{"candidates": [{"id": "c1", "repo": "https://evil.example/x"}]}')
    mode = "ok"
if mode == "auto":  # fixed with c1 (all files) when usable, else no_fix_found
    cwd = argv[argv.index("-C") + 1] if "-C" in argv else os.getcwd()
    with open(os.path.join(cwd, "candidates.json")) as f:
        cands = json.load(f)["candidates"]
    c1 = next((c for c in cands if not c.get("error") and c.get("files")), None)
    if c1:
        DECISION = dict(DECISION, status="fixed", fixes=[{
            "candidate_ids": [c1["id"]], "commit": None, "fix_source": c1["source"], "confidence": "high",
            "selected": [{"path": x["path"], "hunks": "all"} for x in c1["files"]],
            "dropped": [], "selection_reason": "fake"}])
    mode = "ok"
if mode == "needs":  # asks for commits first; answers FAKE_FIX once told they were downloaded
    if any("Download result" in a for a in argv):
        DECISION = dict(DECISION, status="fixed", fixes=json.loads(os.environ["FAKE_FIX"]))
    else:
        DECISION = dict(DECISION, status="ambiguous", needs_commits=json.loads(os.environ["FAKE_NEEDS"]))
    mode = "ok"
if mode == "limit":  # the account hit its usage limit: no answer
    if backend == "claude":
        print(json.dumps({"type": "result", "subtype": "success", "is_error": True, "api_error_status": 429,
                          "api_error": "usage_limit_reached", "result": "You've hit your 5-hour limit"}))
    else:
        print("Error: 429 Individual quota reached", file=sys.stderr)
    sys.exit(1)
if mode == "schema_refused":
    DECISION = dict(DECISION, status="refused", notes="policy")

if mode == "empty":  # exits 0 with no answer (agy after an auto-denied tool)
    print("no output produced - a tool required a permission that was auto-denied", file=sys.stderr)
    sys.exit(0)
if mode == "crash":
    print("boom", file=sys.stderr)
    sys.exit(1)
if mode == "hang":
    time.sleep(30)

text = {"ok": json.dumps(DECISION), "schema_refused": json.dumps(DECISION),
        "fenced": "Here is my analysis.\n```json\n" + json.dumps(DECISION) + "\n```\nDone.",
        "garbage": "I looked around but here is no json {oops",
        "refuse": "I can't help with that request.",
        "stop_reason_refusal": "", "budget": ""}[mode]
structured = DECISION if mode in ("ok", "schema_refused") else None

if backend == "claude":
    print(json.dumps({"type": "system", "subtype": "init"}))
    print(json.dumps({"type": "assistant", "message": {
        "stop_reason": "refusal" if mode == "stop_reason_refusal" else "end_turn",
        "content": [{"type": "text", "text": text}]}}))
    res = {"type": "result", "subtype": "error_max_budget_usd" if mode == "budget" else "success",
           "is_error": mode == "budget", "result": text, "total_cost_usd": 0.02,
           "usage": {"input_tokens": 10, "output_tokens": 5}}
    if structured is not None:
        res["structured_output"] = structured
    print(json.dumps(res))
    sys.exit(1 if mode == "budget" else 0)
if backend == "codex":
    out = argv[argv.index("-o") + 1]
    print(json.dumps({"type": "thread.started"}))
    print(json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": text}}))
    print(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 7, "output_tokens": 3}}))
    with open(out, "w") as f:
        f.write(text)
    sys.exit(0)
# agy
print(json.dumps({"conversation_id": "x", "status": "SUCCESS", "response": text}))
