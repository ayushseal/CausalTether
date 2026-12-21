"""Strict, sanitized audit event and evidence schemas."""

from typing import Annotated, Literal, Self

from pydantic import Field, field_validator, model_validator

from packages.passport.models import (
    ID,
    Check,
    Count,
    Decision,
    Digest,
    Epoch,
    FrozenModel,
    PublicKey,
    Signature,
    Version,
    sorted_ids,
    unique_ids,
)


class AuthenticationChecks(FrozenModel):
    passport_signature: Check
    expiry: Check
    wire_proof: Check


class AuthorizationChecks(FrozenModel):
    parent_child_scope: Check
    policy_decision: Check
    provenance: Check
    manifest: Check
    approval: Check


class Verdict(FrozenModel):
    decision: Decision
    reason: ID
    authentication: AuthenticationChecks
    authorization: AuthorizationChecks
    ledger_receipt_id: ID | None


class LedgerEvent(FrozenModel):
    version: Version
    event_id: ID
    sequence: Annotated[Count, Field(ge=1)]
    run_id: ID
    occurred_at: Epoch
    kind: Literal[
        "AUTHORIZATION",
        "DISPATCH_OUTCOME",
        "QUARANTINE",
        "RECOVERY",
        "DECLASSIFICATION",
        "APPROVAL",
        "EXPERIMENT",
    ]
    request_sha256: Digest | None
    tenant_id: ID | None
    human_sub: ID | None
    agent_id: ID | None
    passport_id: ID | None
    task_id: ID | None
    policy_sha256: Digest
    manifest_sha256: Digest | None
    provenance_ids: list[ID]
    verdict: Verdict
    related_event_id: ID | None
    detail_code: ID

    _sorted_provenance = field_validator("provenance_ids")(sorted_ids)

    @model_validator(mode="after")
    def validate_verdict(self) -> Self:
        if self.verdict.ledger_receipt_id != self.event_id:
            raise ValueError("verdict receipt ID must equal event ID")
        return self


class LedgerReceipt(FrozenModel):
    event: LedgerEvent
    previous_hash: Digest
    event_hash: Digest
    receipt_hash: Digest
    signer_key_id: ID
    signature: Signature


class CheckpointClaims(FrozenModel):
    version: Version
    run_id: ID
    event_count: Count
    head_hash: Digest
    created_at: Epoch
    signer_key_id: ID


class SignedCheckpoint(FrozenModel):
    claims: CheckpointClaims
    signature: Signature


class ExportPublicKey(FrozenModel):
    key_id: ID
    algorithm: Literal["Ed25519"]
    public_key: PublicKey
    fingerprint_sha256: Digest


class VerificationReport(FrozenModel):
    status: Literal["VALID", "INVALID", "UNTRUSTED"]
    checked_at: Epoch
    event_count: Count
    chain: Check
    signatures: Check
    checkpoint: Check
    trusted_key: Check
    failure_codes: list[ID]
    verifier_version: ID

    _unique_failure_codes = field_validator("failure_codes")(unique_ids)


class EvidenceBundle(FrozenModel):
    format: Literal["aegisflow.evidence.v1"]
    run_id: ID
    exported_at: Epoch
    events: list[LedgerReceipt]
    events_sha256: Digest
    checkpoint: SignedCheckpoint
    public_key: ExportPublicKey
    verification_report: VerificationReport
