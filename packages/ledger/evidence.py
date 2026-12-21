"""Bounded offline verification of canonical evidence files."""

import hashlib
import time
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO, Literal

from pydantic import BaseModel, TypeAdapter, ValidationError

from packages.passport.canonical import (
    MAX_DEPTH,
    MAX_JSON_BYTES,
    Json,
    canonical_json,
    parse_json,
)
from packages.passport.keys import decode_base64url, load_public_key, verify_signature
from packages.passport.models import ID, Digest, Epoch, FrozenModel, PublicKey

from .integrity import (
    Chain,
    EvidenceError,
    checkpoint_bytes,
    make_report,
    validation_error,
)
from .models import (
    ExportPublicKey,
    LedgerReceipt,
    SignedCheckpoint,
    VerificationReport,
    replay_step,
)


class _Trailer(FrozenModel):
    events_sha256: Digest
    exported_at: Epoch
    format: Literal["aegisflow.evidence.v1"]
    public_key: ExportPublicKey
    run_id: ID
    verification_report: VerificationReport


class _Reader:
    """Read the fixed canonical envelope one bounded JSON value at a time."""

    def __init__(self, source: BinaryIO) -> None:
        self.source = source

    def _expect(self, expected: bytes, path: str) -> None:
        offset = self.source.tell()
        if self.source.read(len(expected)) != expected:
            raise EvidenceError("structure", "INVALID_ENVELOPE", path, f"byte {offset}")

    def _peek(self) -> bytes:
        byte = self.source.read(1)
        if byte:
            self.source.seek(-1, 1)
        return byte

    def _record(self, path: str) -> bytes:
        start = self.source.tell()
        first = self.source.read(1)
        raw = bytearray(first)
        if first in (b"{", b"["):
            depth = 1
            in_string = False
        elif first == b'"':
            depth = 0
            in_string = True
        elif first and first in b"-0123456789":
            # Integers are the only bare scalars in the evidence envelope.
            while len(raw) <= 16 and (byte := self._peek()) and byte in b"0123456789":
                raw.extend(self.source.read(1))
            return bytes(raw)
        else:
            raise EvidenceError("structure", "INVALID_JSON", path, f"byte {start}")
        escaped = False
        while depth or in_string:
            byte = self.source.read(1)
            if not byte or len(raw) >= MAX_JSON_BYTES:
                raise EvidenceError(
                    "structure", "INVALID_RECORD_SIZE", path, f"byte {start}"
                )
            raw.extend(byte)
            if in_string:
                if escaped:
                    escaped = False
                elif byte == b"\\":
                    escaped = True
                elif byte == b'"':
                    in_string = False
            elif byte == b'"':
                in_string = True
            elif byte in (b"{", b"["):
                depth += 1
                # The bundle root and the receipts array are outside this record.
                if depth > MAX_DEPTH - (2 if "[" in path else 1):
                    raise EvidenceError("structure", "JSON_DEPTH", path)
            elif byte in (b"}", b"]"):
                depth -= 1
        return bytes(raw)

    def _value(self, path: str) -> Json:
        return _parse_record(self._record(path), path)

    def begin(self) -> SignedCheckpoint:
        self._expect(b'{"checkpoint":', "$.checkpoint")
        checkpoint = _validate(
            SignedCheckpoint, self._value("$.checkpoint"), "$.checkpoint"
        )
        self._expect(b',"events":[', "$.events")
        return checkpoint

    def records(self, array: str) -> Iterator[tuple[str, bytes]]:
        index = 0
        if self._peek() == b"]":
            self.source.read(1)
            return
        while True:
            path = f"$.{array}[{index}]"
            yield path, self._record(path)
            if self._peek() == b"]":
                self.source.read(1)
                return
            self._expect(b",", f"$.{array}")
            index += 1

    def trailer(self) -> tuple[_Trailer, bytes | None]:
        fields: dict[str, Json] = {}
        replay_digest = None
        for name in _Trailer.model_fields:
            if name == "public_key":
                offset = self.source.tell()
                tag = b',"incident_replay":['
                if self.source.read(len(tag)) == tag:
                    replay = hashlib.sha256()
                    for path, raw in self.records("incident_replay"):
                        _parse_record(raw, path)
                        replay.update(raw + b"\n")
                    replay_digest = replay.digest()
                else:
                    self.source.seek(offset)
            self._expect(b',"' + name.encode("ascii") + b'":', f"$.{name}")
            fields[name] = self._value(f"$.{name}")
        self._expect(b"}", "$")
        if self.source.read(1):
            raise EvidenceError(
                "structure", "TRAILING_BYTES", "$", f"byte {self.source.tell() - 1}"
            )
        return _validate(_Trailer, fields, "$"), replay_digest


def _parse_record(raw: bytes, path: str) -> Json:
    try:
        return parse_json(raw, require_canonical=True)
    except ValueError as exc:
        code = (
            "NON_CANONICAL_JSON" if str(exc) == "Non-canonical JSON" else "INVALID_JSON"
        )
        raise EvidenceError("structure", code, path) from None


def _validate[Model: BaseModel](model: type[Model], raw: object, path: str) -> Model:
    try:
        return model.model_validate(raw)
    except ValidationError as exc:
        raise validation_error(exc, path) from None


def parse_receipt(raw: bytes, path: str) -> LedgerReceipt:
    return _validate(LedgerReceipt, _parse_record(raw, path), path)


def verify_evidence(
    path: Path,
    *,
    trusted_public_key: str | None = None,
    trusted_fingerprint: str | None = None,
) -> tuple[VerificationReport, str | None]:
    """Recompute evidence verification with an independently provisioned trust anchor."""
    checked_at = int(time.time())
    chain: Chain | None = None
    chain_ok = signatures_ok = checkpoint_ok = False
    anchored = False
    try:
        if trusted_public_key is not None:
            TypeAdapter[PublicKey](PublicKey).validate_python(trusted_public_key)
        if trusted_fingerprint is not None:
            TypeAdapter[Digest](Digest).validate_python(trusted_fingerprint)
    except ValidationError:
        failure = EvidenceError("trusted_key", "INVALID_TRUST_ANCHOR", "trust")
        return make_report(
            checked_at, 0, trusted_key="FAIL", failure_codes=[failure.code]
        ), str(failure)

    try:
        with path.open("rb") as source:
            reader = _Reader(source)
            reader.begin()
            for _ in reader.records("events"):
                pass
            first_trailer, first_replay = reader.trailer()
            first_key = first_trailer.public_key
            raw_key = decode_base64url(first_key.public_key, 32)
            fingerprint = hashlib.sha256(raw_key).hexdigest()
            if first_key.fingerprint_sha256 != fingerprint:
                field = (
                    "public_key"
                    if first_key.fingerprint_sha256 == trusted_fingerprint
                    or (
                        trusted_public_key is not None
                        and first_key.public_key != trusted_public_key
                    )
                    else "fingerprint_sha256"
                )
                raise EvidenceError(
                    "trusted_key", "KEY_FINGERPRINT_MISMATCH", f"$.public_key.{field}"
                )
            key = load_public_key(first_key.public_key)
            anchored = (
                (trusted_public_key is not None or trusted_fingerprint is not None)
                and (
                    trusted_public_key is None
                    or trusted_public_key == first_key.public_key
                )
                and (trusted_fingerprint is None or trusted_fingerprint == fingerprint)
            )

            # Read the receipts again with the trailer's bundled key in hand.
            # Every field used for verification is checked on this pass.
            source.seek(0)
            checkpoint = reader.begin()
            checkpoint_authentic = verify_signature(
                key, checkpoint_bytes(checkpoint.claims), checkpoint.signature
            )
            # A valid checkpoint authenticates the intended run and key ID
            # before using those values to check receipt metadata.
            run_id = checkpoint.claims.run_id if checkpoint_authentic else None
            if (
                checkpoint_authentic
                and checkpoint.claims.signer_key_id != first_key.key_id
            ):
                raise EvidenceError(
                    "trusted_key", "SIGNER_MISMATCH", "$.public_key.key_id"
                )
            expected_replay = hashlib.sha256() if first_replay is not None else None
            for event_path, raw in reader.records("events"):
                receipt = parse_receipt(raw, event_path)
                if chain is None:
                    chain = Chain(run_id or receipt.event.run_id, first_key.key_id, key)
                chain.add(receipt, raw)
                if expected_replay is not None:
                    expected_replay.update(
                        canonical_json(replay_step(receipt.event)) + b"\n"
                    )
            trailer, replay = reader.trailer()
            if replay != (expected_replay.digest() if expected_replay else None):
                raise EvidenceError("structure", "REPLAY_MISMATCH", "$.incident_replay")
            if first_key != trailer.public_key:
                raise EvidenceError("trusted_key", "INCONSISTENT_KEY", "$.public_key")
            if chain is None:
                chain = Chain(run_id or trailer.run_id, first_key.key_id, key)
            if trailer.run_id != chain.run_id:
                raise EvidenceError("chain", "RUN_MISMATCH", "$.run_id")
            if trailer.events_sha256 != chain.events_digest():
                raise EvidenceError("chain", "EVENTS_HASH_MISMATCH", "$.events_sha256")
            chain_ok = signatures_ok = True
            if (
                not checkpoint_authentic
                and trailer.exported_at == trailer.verification_report.checked_at
                and trailer.exported_at != checkpoint.claims.created_at
            ):
                raise EvidenceError(
                    "checkpoint",
                    "CHECKPOINT_TIME_MISMATCH",
                    "$.checkpoint.claims.created_at",
                )
            chain.check_checkpoint(checkpoint)
            checkpoint_ok = True
            if trailer.exported_at != checkpoint.claims.created_at:
                raise EvidenceError(
                    "structure", "EXPORT_TIME_MISMATCH", "$.exported_at"
                )
            expected = make_report(
                trailer.exported_at,
                chain.count,
                chain="PASS",
                signatures="PASS",
                checkpoint="PASS",
                trusted_key="PASS",
            )
            for name in VerificationReport.model_fields:
                if getattr(trailer.verification_report, name) != getattr(
                    expected, name
                ):
                    raise EvidenceError(
                        "structure", "REPORT_MISMATCH", f"$.verification_report.{name}"
                    )
            if not anchored:
                raise EvidenceError("trusted_key", "UNTRUSTED_KEY", "$.public_key")
            return make_report(
                checked_at,
                chain.count,
                chain="PASS",
                signatures="PASS",
                checkpoint="PASS",
                trusted_key="PASS",
            ), None
    except OSError:
        failure = EvidenceError("structure", "EVIDENCE_IO_ERROR", "$")
    except EvidenceError as exc:
        failure = exc
    return make_report(
        checked_at,
        chain.count if chain else 0,
        chain="FAIL"
        if failure.stage == "chain"
        else "PASS"
        if chain_ok
        else "NOT_EVALUATED",
        signatures="FAIL"
        if failure.stage == "signatures"
        else "PASS"
        if signatures_ok
        else "NOT_EVALUATED",
        checkpoint="FAIL"
        if failure.stage == "checkpoint"
        else "PASS"
        if checkpoint_ok
        else "NOT_EVALUATED",
        trusted_key="FAIL"
        if failure.stage == "trusted_key"
        else "PASS"
        if anchored
        else "NOT_EVALUATED",
        failure_codes=[failure.code],
    ), str(failure)
