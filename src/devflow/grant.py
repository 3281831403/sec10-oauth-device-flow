"""Device authorization grants with one time user codes.

A user code is eight characters out of a twenty letter alphabet that leaves
out vowels and look alikes, written as two groups of four with one hyphen.
Polling walks expiry, device code, interval and state in that order: an expired
grant wins over everything, a wrong device code changes nothing, a poll that
comes too soon asks the client to slow down and grows the interval by five
seconds without moving the last poll stamp, and a poll exactly one interval
after the last one is on time.  A full flow walks parse, issue, charge, poll,
redeem and settle; a stage that refuses keeps the stage list at the stages
already walked and hands back no token and no grant.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid device grant"
STAGES = ("parse", "issue", "charge", "poll", "redeem", "settle")
PROFILES = {
    "public": {"interval": 5, "expires_in": 600},
    "confidential": {"interval": 2, "expires_in": 1800},
}
DEFAULT_KIND = "public"
ALPHABET = "BCDFGHJKLMNPQRSTVWXZ"
CODE_LEN = 8
GROUP = 4
SLOW_STEP = 5
TOKEN_TTL = 300
STATUSES = (
    "authorization_pending",
    "slow_down",
    "access_denied",
    "expired_token",
    "ready",
    "invalid_grant",
    "ok",
)


def _profile(kind):
    if kind not in PROFILES:
        raise ValueError(ERROR)
    return PROFILES[kind]


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _digest(label, parts):
    joined = "|".join([label] + [str(item) for item in parts])
    return hashlib.sha256(joined.encode("ascii")).hexdigest()


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["status"] = reason
    result["token"] = None
    result["grant"] = None
    return result


def client_profile(kind=DEFAULT_KIND):
    """Report the poll interval and lifetime a client kind is given."""
    entry = _profile(kind)
    return {
        "kind": kind,
        "interval": entry["interval"],
        "expires_in": entry["expires_in"],
        "code_len": CODE_LEN,
    }


def normalize_code(text):
    """Write a user code in its canonical upper case grouped form.

    Lower case letters, spaces and hyphens in the input are normalized away;
    anything that is not eight letters of the alphabet, or not on it, is a
    malformed code.
    """
    raw = str(text).replace("-", "").replace(" ", "").upper()
    if len(raw) != CODE_LEN or any(char not in ALPHABET for char in raw):
        raise ValueError(ERROR)
    return raw[:GROUP] + "-" + raw[GROUP:]


def issue(client_id, user_code, kind=DEFAULT_KIND, now=0):
    """Create a pending grant with a stable device code."""
    entry = _profile(kind)
    code = normalize_code(user_code)
    client = _text(client_id, 64)
    now = int(now)
    device = _digest("device", [client, code, now])[:32]
    return {
        "client_id": client,
        "user_code": code,
        "device_code": device,
        "kind": kind,
        "interval": entry["interval"],
        "issued": now,
        "expires": now + entry["expires_in"],
        "state": "pending",
        "last_poll": None,
    }


def approve(grant, user_code, now):
    """Charge an approved grant to the user code that asked for it."""
    code = normalize_code(user_code)
    if grant["state"] != "pending":
        raise ValueError(ERROR)
    if code != grant["user_code"]:
        raise ValueError(ERROR)
    if int(now) >= grant["expires"]:
        return dict(grant, state="expired")
    return dict(grant, state="approved", approved=int(now))


def poll(grant, device_code, now):
    """Answer one poll, respecting expiry, device code, interval and state.

    The order is fixed: expiry first, then the device code, then the polling
    interval, and only then the grant state.
    """
    now = int(now)
    verdict = {
        "status": "authorization_pending",
        "grant": dict(grant),
        "interval": int(grant["interval"]),
        "last_poll": grant.get("last_poll"),
    }
    # 1. Expiry: reaching the lifetime ends the grant whatever its state is.
    if now >= grant["expires"]:
        verdict["status"] = "expired_token"
        verdict["grant"] = dict(grant, state="expired")
        return verdict
    # 2. Device code: byte for byte, case sensitive, changes nothing on miss.
    if device_code != grant["device_code"]:
        verdict["status"] = "invalid_grant"
        return verdict
    # 3. Interval: a poll short of one full interval asks for a slow down and
    #    grows the interval by five seconds without moving the last poll stamp.
    last = grant.get("last_poll")
    if last is not None and now - last < grant["interval"]:
        grown = int(grant["interval"]) + SLOW_STEP
        verdict["status"] = "slow_down"
        verdict["interval"] = grown
        verdict["grant"] = dict(grant, interval=grown)
        return verdict
    # Exactly one interval after the last poll is on time and stamps the grant.
    verdict["last_poll"] = now
    verdict["grant"] = dict(grant, last_poll=now)
    # 4. State.
    state = grant["state"]
    if state == "approved":
        verdict["status"] = "ready"
    elif state == "denied":
        verdict["status"] = "access_denied"
    elif state == "redeemed":
        verdict["status"] = "invalid_grant"
    else:
        verdict["status"] = "authorization_pending"
    return verdict


def redeem(grant, now):
    """Hand the token over once, only from an approved grant."""
    now = int(now)
    out = {"status": "invalid_grant", "token": None, "grant": dict(grant)}
    if grant["state"] != "approved":
        return out
    if now >= grant["expires"]:
        out["status"] = "expired_token"
        out["grant"] = dict(grant, state="expired")
        return out
    out["status"] = "ok"
    out["token"] = {
        "access_token": _digest("token", [grant["client_id"], grant["device_code"]])[:24],
        "expires": now + TOKEN_TTL,
        "kind": grant["kind"],
        "client_id": grant["client_id"],
    }
    out["grant"] = dict(grant, state="redeemed", redeemed=now)
    return out


def run_flow(client_id, user_code, kind=DEFAULT_KIND, issued_at=0,
             approve_at=10, polled_at=20, redeem_at=30):
    """Walk parse, issue, charge, poll, redeem and settle once."""
    _profile(kind)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "status": "",
        "token": None,
        "grant": None,
    }
    try:
        code = normalize_code(user_code)
    except ValueError:
        return _reject(result, "parse", "malformed_user_code")
    grant = issue(client_id, code, kind, issued_at)
    charged = approve(grant, code, approve_at)
    if charged["state"] != "approved":
        return _reject(result, "charge", "expired")
    verdict = poll(charged, charged["device_code"], polled_at)
    if verdict["status"] != "ready":
        return _reject(result, "poll", verdict["status"])
    done = redeem(verdict["grant"], redeem_at)
    if done["status"] != "ok":
        return _reject(result, "redeem", done["status"])
    result["state"] = "accepted"
    result["stage"] = "settle"
    result["reason"] = ""
    result["stages"] = list(STAGES)
    result["status"] = "ok"
    result["token"] = dict(done["token"])
    result["grant"] = dict(done["grant"])
    return result
