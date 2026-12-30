"""Query live Codex CLI weekly usage quota via `codex app-server --stdio`."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import select
import subprocess
import sys
import time
from typing import Any

WEEKLY_MIN_DURATION_MINS = 10080  # 7 days
EXIT_BELOW_THRESHOLD = 10


def _pick_rate_limits_obj(payload: dict[str, Any]) -> dict[str, Any] | None:
    """Return the primary Codex rateLimits object from an RPC result payload."""
    result = payload.get("result") if isinstance(payload.get("result"), dict) else payload
    if not isinstance(result, dict):
        return None
    rl = result.get("rateLimits")
    if isinstance(rl, dict):
        return rl
    by_id = result.get("rateLimitsByLimitId")
    if isinstance(by_id, dict):
        codex = by_id.get("codex")
        if isinstance(codex, dict):
            return codex
        for v in by_id.values():
            if isinstance(v, dict):
                return v
    return None


def _window_mins(win: dict[str, Any]) -> int | None:
    for key in ("windowDurationMins", "window_minutes"):
        val = win.get(key)
        if isinstance(val, (int, float)):
            return int(val)
    return None


def _used_percent(win: dict[str, Any]) -> float | None:
    for key in ("usedPercent", "used_percent"):
        val = win.get(key)
        if isinstance(val, (int, float)):
            return float(val)
    return None


def _resets_at(win: dict[str, Any]) -> int | None:
    for key in ("resetsAt", "resets_at"):
        val = win.get(key)
        if isinstance(val, (int, float)):
            return int(val)
    return None


def extract_weekly_quota(payload: dict[str, Any]) -> dict[str, Any] | None:
    """Extract weekly quota metrics from `account/rateLimits/read` response.

    Supports both multi-window plans (e.g. Plus, where `primary` is 5h and
    `secondary` is the 10080-minute weekly window) and single-window plans
    (e.g. ProLite, where `primary` is the 10080-minute weekly window and
    `secondary` is null).
    """
    rl = _pick_rate_limits_obj(payload)
    if not rl:
        return None

    windows = [w for w in (rl.get("primary"), rl.get("secondary")) if isinstance(w, dict)]
    if not windows:
        return None

    weekly = None
    for w in windows:
        mins = _window_mins(w)
        if mins is not None and mins >= WEEKLY_MIN_DURATION_MINS:
            weekly = w
            break
    if weekly is None:
        weekly = rl.get("secondary") if isinstance(rl.get("secondary"), dict) else windows[0]

    used = _used_percent(weekly)
    if used is None:
        return None

    remaining = max(0.0, min(100.0, round(100.0 - used, 2)))
    resets_ts = _resets_at(weekly)
    resets_iso = (
        datetime.fromtimestamp(resets_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if resets_ts is not None
        else None
    )
    return {
        "used_percent": round(used, 2),
        "remaining_percent": remaining,
        "window_minutes": _window_mins(weekly),
        "resets_at": resets_ts,
        "resets_at_utc": resets_iso,
        "plan_type": rl.get("planType") or rl.get("plan_type"),
        "limit_id": rl.get("limitId") or rl.get("limit_id"),
    }


def _fetch_once(codex_bin: str, timeout: float) -> dict[str, Any]:
    proc = subprocess.Popen(
        [codex_bin, "app-server", "--stdio"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None
    req = (
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"clientInfo": {"name": "osvtool-quota", "version": "0.1"}},
            }
        )
        + "\n"
        + json.dumps({"jsonrpc": "2.0", "method": "initialized", "params": {}})
        + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "account/rateLimits/read", "params": {}})
        + "\n"
    )
    try:
        proc.stdin.write(req)
        proc.stdin.flush()
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"codex app-server timed out after {timeout:.1f}s")
            ready, _, _ = select.select([proc.stdout], [], [], remaining)
            if not ready:
                raise TimeoutError(f"codex app-server timed out after {timeout:.1f}s")
            line = proc.stdout.readline()
            if not line:
                break
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if isinstance(msg, dict) and msg.get("id") == 2:
                if "error" in msg:
                    raise RuntimeError(f"codex RPC error: {msg['error']}")
                return msg
        raise RuntimeError("codex app-server closed before returning rate limits")
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
                proc.wait(timeout=2)
            except Exception:
                pass


def fetch_weekly_quota(
    codex_bin: str = "codex",
    timeout: float = 20.0,
    retries: int = 1,
) -> dict[str, Any]:
    """Fetch live Codex weekly quota via `codex app-server --stdio`."""
    last_err: Exception | None = None
    for attempt in range(retries + 1):
        try:
            msg = _fetch_once(codex_bin, timeout)
            quota = extract_weekly_quota(msg)
            if quota is None:
                raise RuntimeError("missing weekly rate limit fields in codex response")
            return quota
        except Exception as exc:
            last_err = exc
            if attempt < retries:
                time.sleep(2.0)
    raise RuntimeError(f"failed to fetch codex weekly quota: {last_err}") from last_err


def _cmd(args: argparse.Namespace) -> int:
    try:
        quota = fetch_weekly_quota(codex_bin=args.codex_bin, timeout=args.timeout, retries=args.retries)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(quota))
    else:
        print(
            f"weekly_remaining={quota['remaining_percent']:.1f}% "
            f"(used={quota['used_percent']:.1f}%, window={quota['window_minutes']}m, "
            f"plan={quota['plan_type']}, resets={quota['resets_at_utc']})"
        )

    if args.min_remaining is not None and quota["remaining_percent"] < args.min_remaining:
        return EXIT_BELOW_THRESHOLD
    return 0


def add_cli(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("codex-quota", help="Check live Codex CLI weekly usage quota")
    p.add_argument(
        "--min-remaining",
        type=float,
        default=None,
        help=f"exit with code {EXIT_BELOW_THRESHOLD} if weekly remaining %% is below this threshold",
    )
    p.add_argument("--json", action="store_true", help="print quota payload as JSON")
    p.add_argument("--timeout", type=float, default=20.0, help="RPC timeout in seconds")
    p.add_argument("--retries", type=int, default=1, help="retry count on transient failure")
    p.add_argument("--codex-bin", default="codex", help="codex CLI binary name or path")
    p.set_defaults(func=_cmd)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="osvtool codex-quota")
    p.add_argument("--min-remaining", type=float, default=None)
    p.add_argument("--json", action="store_true")
    p.add_argument("--timeout", type=float, default=20.0)
    p.add_argument("--retries", type=int, default=1)
    p.add_argument("--codex-bin", default="codex")
    return _cmd(p.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
