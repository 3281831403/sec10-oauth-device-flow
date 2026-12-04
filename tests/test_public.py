"""Public smoke tests for the device authorization grant."""

from __future__ import annotations

import pytest

from devflow import (
    STAGES,
    approve,
    client_profile,
    issue,
    normalize_code,
    poll,
    redeem,
    run_flow,
)


def test_client_profile_reports_both_kinds() -> None:
    public = client_profile()
    assert (public["kind"], public["interval"], public["expires_in"]) == ("public", 5, 600)
    assert public["code_len"] == 8
    confidential = client_profile("confidential")
    assert (confidential["interval"], confidential["expires_in"]) == (2, 1800)
    with pytest.raises(ValueError):
        client_profile("machine")


def test_user_code_is_regrouped_upper_case_only() -> None:
    assert normalize_code("bcdf-ghjk") == "BCDF-GHJK"
    assert normalize_code("BCDFGHJK") == "BCDF-GHJK"
    assert normalize_code("bcdf ghjk") == "BCDF-GHJK"
    for bad in ("BCDF-GHJI", "BCDF-GHJ", "BCDF-GHJKX", "BC1F-GHJK"):
        with pytest.raises(ValueError):
            normalize_code(bad)


def test_grant_windows_follow_the_client_kind() -> None:
    public = issue("cli-1", "BCDF-GHJK", "public", now=100)
    assert public["expires"] == 700
    assert public["state"] == "pending" and public["interval"] == 5
    confidential = issue("cli-1", "BCDF-GHJK", "confidential", now=100)
    assert confidential["expires"] == 1900
    assert len(public["device_code"]) == 32
    assert issue("cli-1", "BCDF-GHJK", "public", now=100)["device_code"] == public["device_code"]


def test_poll_respects_interval_and_expiry() -> None:
    grant = issue("cli-1", "BCDF-GHJK", "public", now=0)
    first = poll(grant, grant["device_code"], 10)
    assert first["status"] == "authorization_pending"
    assert first["last_poll"] == 10
    slow = poll(first["grant"], grant["device_code"], 12)
    assert slow["status"] == "slow_down"
    assert slow["interval"] == 10
    assert slow["grant"]["last_poll"] == 10
    approved = approve(first["grant"], "BCDF-GHJK", 10)
    on_time = poll(approved, grant["device_code"], 15)
    assert on_time["status"] == "ready"
    assert poll(grant, grant["device_code"], 600)["status"] == "expired_token"


def test_flow_settles_once_and_refuses_a_second_redeem() -> None:
    done = run_flow("cli-1", "bcdf-ghjk")
    assert done["state"] == "accepted"
    assert done["stage"] == "settle"
    assert done["stages"] == list(STAGES)
    assert done["token"]["kind"] == "public"
    assert len(done["token"]["access_token"]) == 24
    assert done["grant"]["state"] == "redeemed"
    again = redeem(done["grant"], 40)
    assert again["status"] == "invalid_grant"
    assert again["token"] is None
    broken = run_flow("cli-1", "BCDF-GHJI")
    assert broken["state"] == "rejected"
    assert broken["stage"] == "parse"
    assert broken["stages"] == ["parse"]
    assert broken["token"] is None and broken["grant"] is None