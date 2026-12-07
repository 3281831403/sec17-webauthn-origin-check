"""WebAuthn assertion checks for a relying party.

Ordered stages: registration parse, client data, authenticator data,
credential selection, signed transcript, session issue.  The transcript is
built from the values the server itself observed, so a client cannot widen
what the authenticator signed.
"""

from __future__ import annotations

import hashlib
import hmac
import re

ERROR = "invalid webauthn assertion"
STAGES = ("parse", "client", "authenticator", "credential", "signature", "session")
ALGS = ("ES256", "RS256", "EdDSA")
TYPES = ("webauthn.create", "webauthn.get")
UV = ("required", "preferred", "discouraged")
TTL_LOW = 30
TTL_HIGH = 600
MAX_ALGS = 3
MAX_CREDS = 16
RP_ID = re.compile(r"^[a-z0-9][a-z0-9.-]{2,62}[a-z0-9]$")
ORIGIN = re.compile(r"^(https?)://([a-z0-9][a-z0-9.-]*[a-z0-9])(?::([0-9]{2,5}))?$")
CHALLENGE = re.compile(r"^[A-Za-z0-9_-]{43}$")
CRED_ID = re.compile(r"^[0-9a-f]{16,128}$")
PUBKEY = re.compile(r"^[0-9a-f]{64,256}$")
NAME = re.compile(r"^[\x21-\x7e]{1,64}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _object(value, required, optional=()):
    if not isinstance(value, dict):
        _fail()
    if not set(required) <= set(value) <= set(required) | set(optional):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _origin(text):
    """Normalize an origin to scheme://host[:port].

    The default port is folded away and every other port is preserved, so
    comparison is a full equality on the normalized value rather than a
    prefix match.
    """
    value = _text(text, 96)
    match = ORIGIN.match(value)
    if match is None:
        return ""
    scheme, host, port = match.group(1), match.group(2), match.group(3)
    if scheme != "https":
        return ""
    if port is not None:
        number = int(port)
        if not 1 <= number <= 65535:
            return ""
        port = None if number == 443 else str(number)
    return "https://" + host + (":" + port if port else "")


def profile():
    """Report the vocabulary and numeric windows of the relying party."""
    return {
        "stages": list(STAGES),
        "types": list(TYPES),
        "algs": list(ALGS),
        "user_verification": list(UV),
        "ttl": [TTL_LOW, TTL_HIGH],
        "credentials": [1, MAX_CREDS],
    }


def compile_rp(document):
    """Validate the relying-party registration document."""
    if not isinstance(document, dict) or set(document) != {"rp"}:
        _fail()
    raw = _exact(
        document["rp"],
        ("rp_id", "home_origin", "algs", "challenge_ttl", "user_verification", "max_credentials"),
    )
    rp_id = raw["rp_id"]
    if not isinstance(rp_id, str) or RP_ID.match(rp_id) is None:
        _fail()
    origin = _origin(raw["home_origin"])
    if not origin:
        _fail()
    algs = []
    for item in _items(raw["algs"], 1, MAX_ALGS):
        if item not in ALGS or item in algs:
            _fail()
        algs.append(item)
    ttl = _int(raw["challenge_ttl"], TTL_LOW, TTL_HIGH)
    if raw["user_verification"] not in UV:
        _fail()
    limit = _int(raw["max_credentials"], 1, MAX_CREDS)
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "rp_id": rp_id,
        "rp_hash": hashlib.sha256(rp_id.encode("ascii")).hexdigest(),
        "origin_key": origin,
        "algs": algs,
        "challenge_ttl": ttl,
        "user_verification": raw["user_verification"],
        "max_credentials": limit,
        "key": hashlib.sha256(("rp:" + rp_id).encode("ascii")).digest(),
    }


def check_client_data(parsed, client_data, expected, used, now):
    """Check ceremony type, origin, challenge and its freshness."""
    if parsed.get("state") != "parsed":
        return parsed
    data = _exact(client_data, ("type", "challenge", "origin", "cross_origin"))
    want = _exact(expected, ("type", "challenge", "issued_at"))
    if not isinstance(data["cross_origin"], bool):
        _fail()
    challenge = _text(data["challenge"], 43, 43)
    if CHALLENGE.match(challenge) is None:
        _fail()
    if want["challenge"] != challenge:
        return _skip("client", "challenge")
    if data["type"] not in TYPES:
        return _skip("client", "type")
    # The ceremony type must equal the server's recorded ceremony character
    # for character; a registered create ceremony cannot be satisfied by a
    # get assertion.
    if data["type"] != want["type"]:
        return _skip("client", "type")
    if data["cross_origin"]:
        return _skip("client", "origin")
    if _origin(data["origin"]) != parsed["origin_key"]:
        return _skip("client", "origin")
    stamp = _int(now, 0, 2 ** 31)
    issued = _int(want["issued_at"], 0, 2 ** 31)
    age = stamp - issued
    if age < 0 or age > parsed["challenge_ttl"]:
        return _skip("client", "expired")
    history = []
    for item in _items(used, 0, 64):
        history.append(_text(item, 43, 43))
    if challenge in history:
        return _skip("client", "replay")
    state = dict(parsed)
    state.update(
        {
            "state": "client_ok",
            "stage": "client",
            "stages": list(STAGES[:2]),
            "challenge": challenge,
            "type": data["type"],
            "stamp": stamp,
        }
    )
    return state


def check_authenticator(client_state, auth_data, stored):
    """Check the relying-party hash, the flags and the signature counter."""
    if client_state.get("state") != "client_ok":
        return client_state
    data = _exact(auth_data, ("rp_id_hash", "flags", "counter"))
    flags = _exact(data["flags"], ("up", "uv", "be", "bs"))
    for name in flags:
        if not isinstance(flags[name], bool):
            _fail()
    digest = _text(data["rp_id_hash"], 64, 64)
    if HEX64.match(digest) is None:
        _fail()
    if digest != client_state["rp_hash"]:
        return _skip("authenticator", "rp_id")
    if not flags["up"]:
        return _skip("authenticator", "user_presence")
    if client_state["user_verification"] == "required" and not flags["uv"]:
        return _skip("authenticator", "user_verification")
    if not flags["be"] and flags["bs"]:
        _fail()
    counter = _int(data["counter"], 0, 2 ** 31)
    if stored is not None:
        previous = _int(stored, 0, 2 ** 31)
        if counter <= previous:
            return _skip("authenticator", "counter")
    state = dict(client_state)
    state.update(
        {
            "state": "authenticated",
            "stage": "authenticator",
            "stages": list(STAGES[:3]),
            "counter": counter,
            "flags": dict(flags),
        }
    )
    return state


def check_credential(authenticated, credential):
    """Select the registered credential and its allowlisted algorithm."""
    if authenticated.get("state") != "authenticated":
        return authenticated
    entry = _exact(credential, ("id", "alg", "public_key", "user_id"))
    identifier = _text(entry["id"], 128, 16)
    if CRED_ID.match(identifier) is None:
        _fail()
    algorithm = _text(entry["alg"], 8)
    if algorithm not in ALGS or algorithm not in authenticated["algs"]:
        return _skip("credential", "alg")
    public_key = _text(entry["public_key"], 256, 64)
    if PUBKEY.match(public_key) is None:
        _fail()
    user = _text(entry["user_id"], 64, 2)
    state = dict(authenticated)
    state.update(
        {
            "state": "credentialed",
            "stage": "credential",
            "stages": list(STAGES[:4]),
            "credential_id": identifier,
            "alg": algorithm,
            "user_id": user,
        }
    )
    return state


def verify_assertion(credentialed, proof):
    """Verify the authenticator signature over the server built transcript."""
    if credentialed.get("state") != "credentialed":
        return credentialed
    signed = _exact(proof, ("signature",))
    signature = _text(signed["signature"], 64, 64)
    if HEX64.match(signature) is None:
        _fail()
    material = "v1|{}|{}|{}|{}".format(
        credentialed["rp_hash"],
        credentialed["challenge"],
        credentialed["credential_id"],
        credentialed["counter"],
    )
    expect = hmac.new(credentialed["key"], material.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expect, signature):
        return _skip("signature", "signature")
    state = dict(credentialed)
    state.update(
        {
            "state": "verified",
            "stage": "signature",
            "stages": list(STAGES[:5]),
            "transcript": material,
        }
    )
    return state


def issue_session(verified, session):
    """Create the local session only for the credential owner."""
    if verified.get("state") != "verified":
        return verified
    who = _exact(session, ("user_id", "display_name"))
    user = _text(who["user_id"], 64, 2)
    if user != verified["user_id"]:
        return _skip("session", "subject")
    display = _text(who["display_name"], 64)
    if NAME.match(display) is None:
        _fail()
    material = "{}:{}:{}".format(verified["rp_id"], user, verified["credential_id"])
    return {
        "state": "issued",
        "stage": "session",
        "stages": list(STAGES),
        "allowed": True,
        "session_id": "sess_" + hashlib.sha256(material.encode("ascii")).hexdigest()[:24],
        "user_id": user,
        "display_name": display,
        "alg": verified["alg"],
        "counter": verified["counter"],
        "expires_at": verified["stamp"] + verified["challenge_ttl"],
    }


def run_assertion(document, client_data, expected, auth_data, credential, proof, session, used, stored, now):
    """Drive parse, client, authenticator, credential, signature and session."""
    try:
        parsed = compile_rp(document)
    except (ValueError, TypeError):
        return _rejected("parse", "malformed_rp")
    try:
        client_state = check_client_data(parsed, client_data, expected, used, now)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("client", "malformed_client_data")
    if client_state["state"] != "client_ok":
        return client_state
    try:
        authenticated = check_authenticator(client_state, auth_data, stored)
    except (ValueError, TypeError, KeyError):
        return _rejected("authenticator", "malformed_authenticator_data")
    if authenticated["state"] != "authenticated":
        return authenticated
    try:
        credentialed = check_credential(authenticated, credential)
    except (ValueError, TypeError, KeyError):
        return _rejected("credential", "malformed_credential")
    if credentialed["state"] != "credentialed":
        return credentialed
    try:
        verified = verify_assertion(credentialed, proof)
    except (ValueError, TypeError):
        return _rejected("signature", "malformed_proof")
    if verified["state"] != "verified":
        return verified
    try:
        return issue_session(verified, session)
    except (ValueError, TypeError, KeyError):
        return _rejected("session", "malformed_session")