import pytest

from packages.passport.canonical import canonical_json, parse_json
from packages.passport.keys import export_public_key, generate_signing_key
from packages.passport.models import PassportClaims
from packages.passport.verification import delegate, sign_passport, verify_chain


def test_canonical_json_utf16_order_and_integer_profile():
    assert canonical_json({"\ue000": 1, "😀": ["\n", -1, True]}) == (
        '{"😀":["\\n",-1,true],"\ue000":1}'.encode()
    )
    assert parse_json(b'{"n":9007199254740991}') == {"n": 9007199254740991}
    assert canonical_json(parse_json(b"-0")) == b"0"
    assert parse_json(b"[" * 32 + b"]" * 32) is not None


@pytest.mark.parametrize(
    "raw",
    [
        b'{"a":0,"\\u0061":1}',
        b'"\\ud800"',
        b'"\xff"',
        b"1.0",
        b"1e0",
        b"NaN",
        b"9007199254740992",
        b"[" * 33 + b"]" * 33,
        b" " * 65537,
    ],
)
def test_bounded_parser_rejects_invalid_json(raw):
    with pytest.raises(ValueError):
        parse_json(raw)


def test_signed_attenuation_and_revocation():
    issuer, agent, child_key = (generate_signing_key() for _ in range(3))
    root = PassportClaims(
        version=1,
        passport_id="root",
        tenant_id="tenant",
        human_sub="human",
        agent_id="agent",
        task_id="task",
        issuer_key_id="issuer",
        subject_public_key=export_public_key(agent.public_key()),
        parent_passport_id=None,
        parent_claims_sha256=None,
        tool_scope=["customer.reply", "payment.send"],
        resource_scope=["r1", "r2"],
        payment_cap=50000,
        issued_at=10,
        expires_at=50,
        delegation_depth=0,
        max_delegation_depth=2,
    )
    chain = [sign_passport(root, issuer)]
    registry = {"issuer": issuer.public_key()}
    options = {
        "trusted_issuers": registry,
        "now": 20,
        "passport_id": "child",
        "agent_id": "worker",
        "subject_public_key": export_public_key(child_key.public_key()),
        "tool_scope": ["payment.send"],
        "resource_scope": ["r1"],
        "payment_cap": 100,
        "expires_at": 30,
        "max_delegation_depth": 1,
    }
    for override, reason in [
        ({"payment_cap": 50001}, "SCOPE_ESCALATION"),
        ({"expires_at": 51}, "SCOPE_ESCALATION"),
        ({"tool_scope": []}, "SCOPE_ESCALATION"),
        ({"max_delegation_depth": 0}, "DELEGATION_DEPTH"),
        ({"revoked": {"root"}}, "REVOKED"),
    ]:
        with pytest.raises(ValueError, match=reason):
            delegate(chain, agent, **(options | override))
    child = delegate(chain, agent, **options)
    chain.append(child)
    verdict = verify_chain(
        chain, registry, now=20, tool="payment.send", resource="r1", amount=100
    )
    assert verdict.decision == "ALLOW"
    assert verdict.identity.payment_cap == 100
    assert (
        verify_chain(chain, registry, now=20, amount=101).reason == "SCOPE_ESCALATION"
    )
    assert (
        verify_chain(chain, registry, now=20, resource="r2").reason
        == "SCOPE_ESCALATION"
    )
    assert verify_chain(chain, registry, now=20, revoked={"root"}).reason == "REVOKED"
    assert verify_chain([child], registry, now=20).decision == "DENY"
    assert verify_chain(chain, registry, now=30).authentication.expiry_valid == "FAIL"
    widened = PassportClaims.model_validate(
        child.claims.model_dump() | {"payment_cap": 50001}
    )
    verdict = verify_chain([chain[0], sign_passport(widened, agent)], registry, now=20)
    assert verdict.authentication.signature_valid == "PASS"
    assert verdict.authorization.scope_valid == "FAIL"
    assert verdict.reason == "SCOPE_ESCALATION"
    assert verdict.identity is None
    assert verdict.requested_vs_authorized.payment_cap == 50000
    assert verdict.requested_vs_authorized.violating_passport_id == "child"
