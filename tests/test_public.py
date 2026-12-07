"""Public acceptance tests for WebAuthn assertion checks."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from webauthnrp import (
    STAGES,
    check_authenticator,
    check_client_data,
    check_credential,
    compile_rp,
    issue_session,
    profile,
    run_assertion,
    verify_assertion,
)

RP = "rp.example"
ORIGIN = "https://rp.example"
CHALLENGE = "c" * 43
CRED = "a1" * 16
PUB = "b0" * 40


def rp(**over):
    raw = {
        "rp_id": RP,
        "home_origin": ORIGIN,
        "algs": ["ES256"],
        "challenge_ttl": 120,
        "user_verification": "required",
        "max_credentials": 8,
    }
    raw.update(over)
    return {"rp": raw}


def key():
    return hashlib.sha256(("rp:" + RP).encode("ascii")).digest()


def rp_hash():
    return hashlib.sha256(RP.encode("ascii")).hexdigest()


def client_data(**over):
    raw = {"type": "webauthn.get", "challenge": CHALLENGE, "origin": ORIGIN, "cross_origin": False}
    raw.update(over)
    return raw


def expected(**over):
    raw = {"type": "webauthn.get", "challenge": CHALLENGE, "issued_at": 1000}
    raw.update(over)
    return raw


def auth_data(**over):
    raw = {
        "rp_id_hash": rp_hash(),
        "flags": {"up": True, "uv": True, "be": False, "bs": False},
        "counter": 7,
    }
    raw.update(over)
    return raw


def credential(**over):
    raw = {"id": CRED, "alg": "ES256", "public_key": PUB, "user_id": "user-1"}
    raw.update(over)
    return raw


def transcript(counter=7):
    return "v1|{}|{}|{}|{}".format(rp_hash(), CHALLENGE, CRED, counter)


def proof(counter=7):
    return {"signature": hmac.new(key(), transcript(counter).encode("ascii"), hashlib.sha256).hexdigest()}


def parsed(**over):
    return compile_rp(rp(**over))


def client_ok(**over):
    return check_client_data(parsed(**over), client_data(), expected(), [], 1000)


def authenticated(**over):
    return check_authenticator(client_ok(), auth_data(**over), None)


def credentialed(**over):
    return check_credential(authenticated(), credential(**over))


def test_rp_windows_and_vocabulary():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["ttl"] == [30, 600]
    assert compile_rp(rp(challenge_ttl=600))["challenge_ttl"] == 600
    with pytest.raises(ValueError):
        compile_rp(rp(challenge_ttl=601))
    with pytest.raises(ValueError):
        compile_rp(rp(algs=["ES256", "ES256"]))


def test_client_data_type_and_origin_must_match_exactly():
    assert client_ok()["state"] == "client_ok" and client_ok()["stages"] == ["parse", "client"]

    wrong = check_client_data(parsed(), client_data(type="webauthn.create"), expected(), [], 1000)
    assert wrong["state"] == "skipped" and wrong["reason"] == "type"

    suffix = check_client_data(parsed(), client_data(origin="https://rp.example.evil"), expected(), [], 1000)
    assert suffix["reason"] == "origin"

    port = check_client_data(parsed(), client_data(origin="https://rp.example:8443"), expected(), [], 1000)
    assert port["reason"] == "origin"

    assert check_client_data(parsed(), client_data(origin="https://rp.example:443"), expected(), [], 1000)["state"] == "client_ok"


def test_authenticator_hash_flags_and_presence():
    assert authenticated()["state"] == "authenticated"

    wrong_hash = check_authenticator(client_ok(), auth_data(rp_id_hash="0" * 64), None)
    assert wrong_hash["state"] == "skipped" and wrong_hash["reason"] == "rp_id"

    absent = check_authenticator(client_ok(), auth_data(flags={"up": False, "uv": True, "be": False, "bs": False}), None)
    assert absent["reason"] == "user_presence"

    unverified = check_authenticator(client_ok(), auth_data(flags={"up": True, "uv": False, "be": False, "bs": False}), None)
    assert unverified["reason"] == "user_verification"

    with pytest.raises(ValueError):
        check_authenticator(client_ok(), auth_data(flags={"up": True, "uv": True, "be": False, "bs": True}), None)


def test_counter_must_increase_on_every_assertion():
    assert check_authenticator(client_ok(), auth_data(counter=8), 7)["state"] == "authenticated"
    replay = check_authenticator(client_ok(), auth_data(counter=7), 7)
    assert replay["state"] == "skipped" and replay["reason"] == "counter"
    stale = check_authenticator(client_ok(), auth_data(counter=3), 7)
    assert stale["reason"] == "counter"


def test_credential_algorithm_and_signature_transcript():
    assert credentialed()["state"] == "credentialed"

    other = check_credential(authenticated(), credential(alg="RS256"))
    assert other["state"] == "skipped" and other["reason"] == "alg"

    assert verify_assertion(credentialed(), proof())["state"] == "verified"
    bad = verify_assertion(credentialed(), proof(counter=8))
    assert bad["state"] == "skipped" and bad["reason"] == "signature"

    done = run_assertion(rp(), client_data(), expected(), auth_data(), credential(), proof(), {"user_id": "user-1", "display_name": "Alice"}, [], None, 1000)
    assert done["state"] == "issued" and done["stages"] == list(STAGES)
    assert done["expires_at"] == 1120

    with pytest.raises(ValueError):
        issue_session(verify_assertion(credentialed(), proof()), {"user_id": "user-1", "display_name": ""})