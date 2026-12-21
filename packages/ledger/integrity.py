"""Shared receipt, checkpoint and streaming chain verification."""

import hashlib
from collections.abc import Iterable
from typing import Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel, ValidationError

from packages.passport.canonical import canonical_json
from packages.passport.keys import encode_base64url, verify_signature
from packages.passport.models import Check

from .models import (
    CheckpointClaims,
    LedgerEvent,
    LedgerReceipt,
    SignedCheckpoint,
    VerificationReport,
)

GENESIS = "0" * 64
FORMAT = "aegisflow.evidence.v1"
VERIFIER_VERSION = "1"
FailureStage = Literal["chain", "signatures", "checkpoint", "structure", "trusted_key"]


class EvidenceError(ValueError):
    def __init__(
        self, stage: FailureStage, code: str, path: str, detail: str = ""
    ) -> None:
        self.stage = stage
        self.code = code
        super().__init__(f"{path}: {code}" + (f" ({detail})" if detail else ""))


def _receipt_bytes(
    event: LedgerEvent, event_hash: str, previous_hash: str, signer_key_id: str
) -> bytes:
    return canonical_json(
        {
            "domain": "aegisflow.ledger.v1",
            "event_hash": event_hash,
            "previous_hash": previous_hash,
            "sequence": event.sequence,
            "run_id": event.run_id,
            "signer_key_id": signer_key_id,
        }
    )


def create_receipt(
    event: LedgerEvent,
    previous_hash: str,
    signer_key_id: str,
    signer: Ed25519PrivateKey,
) -> LedgerReceipt:
    event_hash = hashlib.sha256(canonical_json(event.model_dump())).hexdigest()
    payload = _receipt_bytes(event, event_hash, previous_hash, signer_key_id)
    return LedgerReceipt(
        event=event,
        previous_hash=previous_hash,
        event_hash=event_hash,
        receipt_hash=hashlib.sha256(payload).hexdigest(),
        signer_key_id=signer_key_id,
        signature=encode_base64url(signer.sign(payload)),
    )


def checkpoint_bytes(claims: CheckpointClaims) -> bytes:
    return canonical_json(
        {"domain": "aegisflow.checkpoint.v1", "claims": claims.model_dump()}
    )


class Chain:
    def __init__(self, run_id: str, key_id: str, key: Ed25519PublicKey) -> None:
        self.run_id = run_id
        self.key_id = key_id
        self.key = key
        self.count = 0
        self.head = GENESIS
        self._array_hash = hashlib.sha256(b"[")

    def add(self, receipt: LedgerReceipt, encoded: bytes) -> None:
        path = f"$.events[{self.count}]"
        event = receipt.event
        if event.sequence != self.count + 1:
            raise EvidenceError("chain", "SEQUENCE_MISMATCH", f"{path}.event.sequence")
        if event.run_id != self.run_id:
            raise EvidenceError("chain", "RUN_MISMATCH", f"{path}.event.run_id")
        if receipt.signer_key_id != self.key_id:
            raise EvidenceError(
                "signatures", "SIGNER_MISMATCH", f"{path}.signer_key_id"
            )
        if receipt.previous_hash != self.head:
            raise EvidenceError(
                "chain", "PREVIOUS_HASH_MISMATCH", f"{path}.previous_hash"
            )
        payload = _receipt_bytes(
            event, receipt.event_hash, receipt.previous_hash, receipt.signer_key_id
        )
        if hashlib.sha256(payload).hexdigest() != receipt.receipt_hash:
            actual_event_hash = hashlib.sha256(
                canonical_json(event.model_dump())
            ).hexdigest()
            field = (
                "event_hash"
                if actual_event_hash != receipt.event_hash
                else "receipt_hash"
            )
            raise EvidenceError(
                "chain", "RECEIPT_HASH_MISMATCH", f"{path}.{field}", event.event_id
            )
        if (
            hashlib.sha256(canonical_json(event.model_dump())).hexdigest()
            != receipt.event_hash
        ):
            raise EvidenceError(
                "chain", "EVENT_HASH_MISMATCH", f"{path}.event", event.event_id
            )
        if not verify_signature(self.key, payload, receipt.signature):
            raise EvidenceError(
                "signatures",
                "INVALID_RECEIPT_SIGNATURE",
                f"{path}.signature",
                event.event_id,
            )
        if self.count:
            self._array_hash.update(b",")
        self._array_hash.update(encoded)
        self.head = receipt.receipt_hash
        self.count += 1

    def events_digest(self) -> str:
        digest = self._array_hash.copy()
        digest.update(b"]")
        return digest.hexdigest()

    def check_checkpoint(self, checkpoint: SignedCheckpoint) -> None:
        claims = checkpoint.claims
        expected = {
            "run_id": self.run_id,
            "event_count": self.count,
            "head_hash": self.head,
            "signer_key_id": self.key_id,
        }
        for field, value in expected.items():
            if getattr(claims, field) != value:
                raise EvidenceError(
                    "checkpoint", "CHECKPOINT_MISMATCH", f"$.checkpoint.claims.{field}"
                )
        if not verify_signature(
            self.key, checkpoint_bytes(claims), checkpoint.signature
        ):
            raise EvidenceError(
                "checkpoint", "INVALID_CHECKPOINT_SIGNATURE", "$.checkpoint.signature"
            )


def validation_error(
    exc: ValidationError, path: str, stage: FailureStage = "structure"
) -> EvidenceError:
    issue = exc.errors(include_input=False, include_url=False, include_context=False)[0]
    suffix = "".join(
        f"[{part}]" if isinstance(part, int) else f".{part}" for part in issue["loc"]
    )
    return EvidenceError(stage, "INVALID_FIELD", path + suffix, issue["type"])


def encode_model(model: BaseModel) -> bytes:
    return canonical_json(model.model_dump())


def make_report(
    checked_at: int,
    event_count: int,
    *,
    chain: Check = "NOT_EVALUATED",
    signatures: Check = "NOT_EVALUATED",
    checkpoint: Check = "NOT_EVALUATED",
    trusted_key: Check = "NOT_EVALUATED",
    failure_codes: Iterable[str] = (),
) -> VerificationReport:
    codes = list(failure_codes)
    if not codes and (chain, signatures, checkpoint, trusted_key) == ("PASS",) * 4:
        status: Literal["VALID", "INVALID", "UNTRUSTED"] = "VALID"
    elif codes == ["UNTRUSTED_KEY"]:
        status = "UNTRUSTED"
    else:
        status = "INVALID"
    return VerificationReport(
        status=status,
        checked_at=checked_at,
        event_count=event_count,
        chain=chain,
        signatures=signatures,
        checkpoint=checkpoint,
        trusted_key=trusted_key,
        failure_codes=codes,
        verifier_version=VERIFIER_VERSION,
    )
