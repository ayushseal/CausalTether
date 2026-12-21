"""Signing, delegation and offline verification of task passports."""

from collections.abc import Mapping, Sequence
from collections.abc import Set as AbstractSet
from itertools import pairwise

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import TypeAdapter, ValidationError

from .canonical import MAX_METADATA_BYTES, canonical_json, json_sha256
from .keys import encode_base64url, export_public_key, load_public_key, verify_signature
from .models import (
    ID,
    Check,
    Count,
    Decision,
    DelegationChain,
    Epoch,
    FrozenModel,
    PassportClaims,
    TaskPassport,
    VerifiedIdentity,
)


class PassportAuthentication(FrozenModel):
    signature_valid: Check
    expiry_valid: Check


class PassportAuthorization(FrozenModel):
    depth_valid: Check
    scope_valid: Check
    revocation_valid: Check


class RequestedScope(FrozenModel):
    tool: ID | None
    resource: ID | None
    amount: Count | None


class ScopeComparison(FrozenModel):
    requested: RequestedScope
    tool_scope: list[ID]
    resource_scope: list[ID]
    payment_cap: Count
    violating_passport_id: ID | None


class PassportVerification(FrozenModel):
    authentication: PassportAuthentication
    authorization: PassportAuthorization
    requested_vs_authorized: ScopeComparison | None
    decision: Decision
    reason: ID
    identity: VerifiedIdentity | None


def _signing_bytes(claims: PassportClaims) -> bytes:
    return canonical_json(
        {"domain": "aegisflow.passport.v1", "claims": claims.model_dump()}
    )


def sign_passport(claims: PassportClaims, issuer: Ed25519PrivateKey) -> TaskPassport:
    return TaskPassport(
        claims=claims, signature=encode_base64url(issuer.sign(_signing_bytes(claims)))
    )


def _within_scope(parent: PassportClaims, child: PassportClaims) -> bool:
    return (
        (child.tenant_id, child.human_sub, child.task_id)
        == (parent.tenant_id, parent.human_sub, parent.task_id)
        and set(child.tool_scope) <= set(parent.tool_scope)
        and set(child.resource_scope) <= set(parent.resource_scope)
        and child.payment_cap <= parent.payment_cap
        and child.expires_at <= parent.expires_at
        and child.issued_at >= parent.issued_at
    )


def _linked(parent: PassportClaims, child: PassportClaims) -> bool:
    return (
        child.issuer_key_id == child.parent_passport_id == parent.passport_id
        and child.parent_claims_sha256 == json_sha256(parent.model_dump())
    )


def _valid_depth(parent: PassportClaims, child: PassportClaims) -> bool:
    return (
        child.delegation_depth == parent.delegation_depth + 1
        and child.delegation_depth
        <= child.max_delegation_depth
        <= parent.max_delegation_depth
    )


_EPOCH_ADAPTER = TypeAdapter[Epoch](Epoch)


def _check(valid: bool) -> Check:
    return "PASS" if valid else "FAIL"


def verify_chain(
    chain: DelegationChain | Sequence[TaskPassport],
    trusted_issuers: Mapping[str, Ed25519PublicKey],
    *,
    now: int,
    revoked: AbstractSet[str] = frozenset(),
    tool: str | None = None,
    resource: str | None = None,
    amount: int | None = None,
) -> PassportVerification:
    """Verify a complete root-to-leaf chain with caller-provisioned trust and time."""
    signature: Check = "NOT_EVALUATED"
    expiry: Check = "NOT_EVALUATED"
    depth: Check = "NOT_EVALUATED"
    scope: Check = "NOT_EVALUATED"
    revocation: Check = "NOT_EVALUATED"
    comparison: ScopeComparison | None = None

    def result(
        reason: str, identity: VerifiedIdentity | None = None
    ) -> PassportVerification:
        return PassportVerification(
            authentication=PassportAuthentication(
                signature_valid=signature, expiry_valid=expiry
            ),
            authorization=PassportAuthorization(
                depth_valid=depth, scope_valid=scope, revocation_valid=revocation
            ),
            requested_vs_authorized=comparison,
            decision="ALLOW" if identity is not None else "DENY",
            reason=reason,
            identity=identity,
        )

    try:
        now = _EPOCH_ADAPTER.validate_python(now, strict=True)
        if isinstance(chain, DelegationChain):
            validated = DelegationChain.model_validate(chain)
        else:
            if not 1 <= len(chain) <= 8:
                return result("INVALID_CHAIN")
            validated = DelegationChain(passports=list(chain))
        if len(canonical_json(validated.model_dump())) > MAX_METADATA_BYTES:
            return result("INVALID_CHAIN")
        request = RequestedScope(tool=tool, resource=resource, amount=amount)
    except (ValueError, TypeError):
        return result("INVALID_INPUT")

    passports = validated.passports
    claims = [passport.claims for passport in passports]
    root, leaf = claims[0], claims[-1]
    if (
        root.parent_passport_id is not None
        or root.parent_claims_sha256 is not None
        or len({item.passport_id for item in claims}) != len(claims)
        or any(not _linked(parent, child) for parent, child in pairwise(claims))
    ):
        return result("INVALID_CHAIN")

    issuer = trusted_issuers.get(root.issuer_key_id)
    expiry = _check(all(item.issued_at <= now < item.expires_at for item in claims))
    for passport in passports:
        if not isinstance(issuer, Ed25519PublicKey) or not verify_signature(
            issuer, _signing_bytes(passport.claims), passport.signature
        ):
            signature = "FAIL"
            return result("PASSPORT_SIGNATURE")
        issuer = load_public_key(passport.claims.subject_public_key)
    signature = "PASS"
    if expiry == "FAIL":
        return result("EXPIRY")

    depth = _check(
        root.delegation_depth == 0
        and all(_valid_depth(parent, child) for parent, child in pairwise(claims))
    )
    scope_violation = next(
        (
            (parent, child)
            for parent, child in pairwise(claims)
            if not _within_scope(parent, child)
        ),
        None,
    )
    scope = _check(
        all(item.tool_scope and item.resource_scope for item in claims)
        and scope_violation is None
        and (request.tool is None or request.tool in leaf.tool_scope)
        and (request.resource is None or request.resource in leaf.resource_scope)
        and (request.amount is None or request.amount <= leaf.payment_cap)
    )
    revocation = _check(all(item.passport_id not in revoked for item in claims))
    if revocation == "FAIL":
        return result("REVOKED")
    if depth == "FAIL":
        return result("DELEGATION_DEPTH")
    bound = leaf if scope_violation is None else scope_violation[0]
    comparison = ScopeComparison(
        requested=request,
        tool_scope=bound.tool_scope,
        resource_scope=bound.resource_scope,
        payment_cap=bound.payment_cap,
        violating_passport_id=scope_violation[1].passport_id
        if scope_violation
        else None,
    )
    if scope == "FAIL":
        return result("SCOPE_ESCALATION")
    return result(
        "VERIFIED",
        VerifiedIdentity(
            tenant_id=leaf.tenant_id,
            human_sub=leaf.human_sub,
            agent_id=leaf.agent_id,
            task_id=leaf.task_id,
            passport_id=leaf.passport_id,
            subject_public_key=leaf.subject_public_key,
            tool_scope=leaf.tool_scope,
            resource_scope=leaf.resource_scope,
            payment_cap=leaf.payment_cap,
            expires_at=leaf.expires_at,
            chain_sha256=json_sha256(validated.model_dump()),
        ),
    )


def delegate(
    parent_chain: DelegationChain | Sequence[TaskPassport],
    signer: Ed25519PrivateKey,
    *,
    trusted_issuers: Mapping[str, Ed25519PublicKey],
    now: int,
    passport_id: str,
    agent_id: str,
    subject_public_key: str,
    tool_scope: list[str],
    resource_scope: list[str],
    payment_cap: int,
    expires_at: int,
    max_delegation_depth: int,
    revoked: AbstractSet[str] = frozenset(),
) -> TaskPassport:
    """Issue a child only after validating the parent and the proposed attenuation."""
    chain = (
        parent_chain.passports
        if isinstance(parent_chain, DelegationChain)
        else tuple(parent_chain)
    )
    verdict = verify_chain(chain, trusted_issuers, now=now, revoked=revoked)
    if verdict.identity is None:
        raise ValueError(verdict.reason)
    parent = chain[-1].claims
    if export_public_key(signer.public_key()) != parent.subject_public_key:
        raise ValueError("PASSPORT_SIGNATURE")
    if parent.delegation_depth == 7:
        raise ValueError("DELEGATION_DEPTH")
    try:
        claims = PassportClaims(
            version=1,
            passport_id=passport_id,
            tenant_id=parent.tenant_id,
            human_sub=parent.human_sub,
            agent_id=agent_id,
            task_id=parent.task_id,
            issuer_key_id=parent.passport_id,
            subject_public_key=subject_public_key,
            parent_passport_id=parent.passport_id,
            parent_claims_sha256=json_sha256(parent.model_dump()),
            tool_scope=sorted(tool_scope),
            resource_scope=sorted(resource_scope),
            payment_cap=payment_cap,
            issued_at=now,
            expires_at=expires_at,
            delegation_depth=parent.delegation_depth + 1,
            max_delegation_depth=max_delegation_depth,
        )
    except ValidationError:
        raise ValueError("INVALID_INPUT") from None
    if not _valid_depth(parent, claims):
        raise ValueError("DELEGATION_DEPTH")
    if (
        not claims.tool_scope
        or not claims.resource_scope
        or not _within_scope(parent, claims)
    ):
        raise ValueError("SCOPE_ESCALATION")
    if expires_at <= now:
        raise ValueError("EXPIRY")
    if passport_id in revoked:
        raise ValueError("REVOKED")
    if any(item.claims.passport_id == passport_id for item in chain):
        raise ValueError("INVALID_CHAIN")
    child = sign_passport(claims, signer)
    if (
        len(
            canonical_json(
                {"passports": [item.model_dump() for item in (*chain, child)]}
            )
        )
        > MAX_METADATA_BYTES
    ):
        raise ValueError("INVALID_CHAIN")
    return child
