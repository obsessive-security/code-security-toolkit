from __future__ import annotations

from unittest.mock import patch

from osvtool.review import codex_quota


def test_extract_weekly_prolite_primary_window():
    payload = {
        "id": 2,
        "result": {
            "rateLimits": {
                "limitId": "codex",
                "primary": {
                    "usedPercent": 40,
                    "windowDurationMins": 10080,
                    "resetsAt": 1799253232,
                },
                "secondary": None,
                "planType": "prolite",
            }
        },
    }
    q = codex_quota.extract_weekly_quota(payload)
    assert q is not None
    assert q["used_percent"] == 40.0
    assert q["remaining_percent"] == 60.0
    assert q["window_minutes"] == 10080
    assert q["plan_type"] == "prolite"
    assert q["resets_at"] == 1799253232
    assert q["resets_at_utc"] is not None


def test_extract_weekly_plus_secondary_window():
    payload = {
        "result": {
            "rateLimits": {
                "limitId": "codex",
                "primary": {"usedPercent": 85, "windowDurationMins": 300, "resetsAt": 1798593739},
                "secondary": {"usedPercent": 72.5, "windowDurationMins": 10080, "resetsAt": 1799105788},
                "planType": "plus",
            }
        }
    }
    q = codex_quota.extract_weekly_quota(payload)
    assert q is not None
    assert q["used_percent"] == 72.5
    assert q["remaining_percent"] == 27.5
    assert q["window_minutes"] == 10080
    assert q["plan_type"] == "plus"


def test_extract_weekly_clamps_bounds():
    payload = {
        "result": {
            "rateLimits": {
                "primary": {"usedPercent": 105, "windowDurationMins": 10080},
            }
        }
    }
    q = codex_quota.extract_weekly_quota(payload)
    assert q is not None
    assert q["remaining_percent"] == 0.0


def test_cli_exit_codes(capsys):
    sample = {
        "used_percent": 71.0,
        "remaining_percent": 29.0,
        "window_minutes": 10080,
        "resets_at": 1799253232,
        "resets_at_utc": "2027-01-06T15:13:52Z",
        "plan_type": "prolite",
        "limit_id": "codex",
    }
    with patch.object(codex_quota, "fetch_weekly_quota", return_value=sample):
        # Below 30% -> exit 10
        assert codex_quota.main(["--min-remaining", "30"]) == codex_quota.EXIT_BELOW_THRESHOLD
        out = capsys.readouterr().out
        assert "weekly_remaining=29.0%" in out

        # Exactly at 29% -> exit 0 (strictly less than triggers stop)
        assert codex_quota.main(["--min-remaining", "29"]) == 0

        # No threshold -> exit 0
        assert codex_quota.main([]) == 0
