"""Append-only SQLite ledger with signed checkpoints and evidence exports."""

import hashlib
import os
import sqlite3
import tempfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from threading import RLock
from types import TracebackType
from typing import NamedTuple, Self

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import TypeAdapter

from packages.passport.canonical import MAX_JSON_BYTES, canonical_json, parse_json
from packages.passport.keys import encode_base64url, export_public_key
from packages.passport.models import ID

from .evidence import parse_receipt
from .integrity import (
    FORMAT,
    Chain,
    EvidenceError,
    checkpoint_bytes,
    create_receipt,
    encode_model,
    make_report,
)
from .models import (
    CheckpointClaims,
    ExportPublicKey,
    LedgerEvent,
    LedgerReceipt,
    SignedCheckpoint,
    VerificationReport,
    replay_step,
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS ledger_events (
    run_id TEXT NOT NULL,
    sequence INTEGER NOT NULL,
    event_id TEXT NOT NULL,
    payload BLOB NOT NULL,
    PRIMARY KEY (run_id, sequence),
    UNIQUE (run_id, event_id)
);
CREATE TABLE IF NOT EXISTS ledger_checkpoints (
    run_id TEXT PRIMARY KEY NOT NULL,
    payload BLOB NOT NULL
);
"""
_ID = TypeAdapter[ID](ID)


class _VerifiedHead(NamedTuple):
    data_version: int
    event_count: int
    digest: str


class Ledger:
    """One run's audit ledger. SQLite coordinates writers across connections."""

    def __init__(
        self,
        database: Path | str,
        run_id: str,
        signer_key_id: str,
        signer: Ed25519PrivateKey,
        *,
        event_clock_ms: Callable[[], int] | None = None,
        experiment_mode: bool = False,
    ) -> None:
        self._run_id = _ID.validate_python(run_id)
        self._signer = signer
        self._key = signer.public_key()
        self._event_clock_ms = event_clock_ms
        self._experiment_mode = experiment_mode
        self._public_key = ExportPublicKey(
            key_id=signer_key_id,
            algorithm="Ed25519",
            public_key=export_public_key(self._key),
            fingerprint_sha256=hashlib.sha256(self._key.public_bytes_raw()).hexdigest(),
        )
        self._database = None if database == ":memory:" else Path(database).resolve()
        self._lock = RLock()
        self._verified_head: _VerifiedHead | None = None
        self._conn = sqlite3.connect(
            ":memory:" if self._database is None else self._database,
            isolation_level=None,
            check_same_thread=False,
        )
        try:
            mode = self._conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            if self._database is not None and mode != "wal":
                raise RuntimeError("Ledger requires SQLite WAL mode")
            self._conn.execute("PRAGMA synchronous=FULL")
            self._conn.execute("PRAGMA cache_size=-1024")
            self._conn.executescript(_SCHEMA)
        except BaseException:
            self._conn.close()
            raise

    @property
    def public_key(self) -> ExportPublicKey:
        return self._public_key

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @contextmanager
    def _transaction(self, *, write: bool = False) -> Iterator[None]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            try:
                yield
                self._conn.commit()
            except BaseException:
                self._conn.rollback()
                raise

    def _rows(self) -> Iterator[tuple[LedgerReceipt, bytes]]:
        limit = MAX_JSON_BYTES
        cursor = self._conn.execute(
            """
            SELECT sequence, event_id, CASE WHEN length(payload) <= ? THEN payload END
            FROM ledger_events WHERE run_id = ? ORDER BY sequence
            """,
            (limit, self._run_id),
        )
        try:
            for index, (sequence, event_id, raw) in enumerate(cursor):
                path = f"$.events[{index}]"
                if not isinstance(raw, bytes):
                    raise EvidenceError("structure", "INVALID_STORED_RECEIPT", path)
                receipt = parse_receipt(raw, path)
                if (
                    sequence != receipt.event.sequence
                    or event_id != receipt.event.event_id
                ):
                    raise EvidenceError("structure", "STORED_INDEX_MISMATCH", path)
                yield receipt, raw
        finally:
            cursor.close()

    def _stored_checkpoint(self) -> SignedCheckpoint | None:
        row = self._conn.execute(
            """
            SELECT CASE WHEN length(payload) <= ? THEN payload END
            FROM ledger_checkpoints WHERE run_id = ?
            """,
            (MAX_JSON_BYTES, self._run_id),
        ).fetchone()
        if row is None:
            return None
        raw: object = row[0]
        if not isinstance(raw, bytes):
            raise EvidenceError(
                "checkpoint", "INVALID_STORED_CHECKPOINT", "$.checkpoint"
            )
        try:
            return SignedCheckpoint.model_validate(
                parse_json(raw, require_canonical=True)
            )
        except ValueError:
            raise EvidenceError(
                "checkpoint", "INVALID_STORED_CHECKPOINT", "$.checkpoint"
            ) from None

    def _scan(self) -> Chain:
        chain = Chain(self._run_id, self.public_key.key_id, self._key)
        for receipt, raw in self._rows():
            chain.add(receipt, raw)
        stored = self._stored_checkpoint()
        if stored is not None:
            chain.check_checkpoint(stored)
        elif chain.count:
            raise EvidenceError(
                "checkpoint", "MISSING_STORED_CHECKPOINT", "$.checkpoint"
            )
        return chain

    def append(self, event: LedgerEvent) -> LedgerReceipt:
        """Commit one typed receipt and its signed head together, or raise."""
        return self.append_next(lambda _: event)

    def append_next(
        self, event_for_sequence: Callable[[int], LedgerEvent]
    ) -> LedgerReceipt:
        """Assign the sequence and append under one SQLite write transaction."""
        with self._lock:
            with self._transaction(write=True):
                # On this connection data_version changes after another connection commits.
                # BEGIN IMMEDIATE prevents intervening writes while the head is in use.
                version = int(self._conn.execute("PRAGMA data_version").fetchone()[0])
                head = self._verified_head
                if head is None or head.data_version != version:
                    chain = self._scan()
                    head = _VerifiedHead(version, chain.count, chain.head)
                draft = event_for_sequence(head.event_count + 1)
                fields = draft.model_dump()
                if self._event_clock_ms is not None:
                    fields["timestamp_ms"] = self._event_clock_ms()
                if self._experiment_mode:
                    fields["experiment_mode"] = True
                event = LedgerEvent.model_validate(fields)
                if event.run_id != self._run_id:
                    raise ValueError("Event run ID does not match this ledger")
                if event.sequence != head.event_count + 1:
                    raise ValueError(
                        "Event sequence does not follow the current ledger head"
                    )
                receipt = create_receipt(
                    event, head.digest, self.public_key.key_id, self._signer
                )
                encoded = encode_model(receipt)
                if len(encoded) > MAX_JSON_BYTES:
                    raise ValueError("Ledger receipt exceeds the evidence record limit")
                checkpoint = self._sign_checkpoint(
                    event.sequence, receipt.receipt_hash, event.occurred_at
                )
                self._conn.execute(
                    "INSERT INTO ledger_events (run_id, sequence, event_id, payload) VALUES (?, ?, ?, ?)",
                    (self._run_id, event.sequence, event.event_id, encoded),
                )
                self._conn.execute(
                    """
                    INSERT INTO ledger_checkpoints (run_id, payload) VALUES (?, ?)
                    ON CONFLICT (run_id) DO UPDATE SET payload = excluded.payload
                    """,
                    (self._run_id, encode_model(checkpoint)),
                )
            self._verified_head = _VerifiedHead(
                version, event.sequence, receipt.receipt_hash
            )
        return receipt

    def receipts(self) -> Iterator[LedgerReceipt]:
        with self._transaction():
            self._scan()
            for receipt, _ in self._rows():
                yield receipt

    def _sign_checkpoint(
        self, count: int, head: str, created_at: int
    ) -> SignedCheckpoint:
        claims = CheckpointClaims(
            version=1,
            run_id=self._run_id,
            event_count=count,
            head_hash=head,
            created_at=created_at,
            signer_key_id=self.public_key.key_id,
        )
        return SignedCheckpoint(
            claims=claims,
            signature=encode_base64url(self._signer.sign(checkpoint_bytes(claims))),
        )

    def checkpoint(self, *, created_at: int) -> SignedCheckpoint:
        with self._transaction():
            chain = self._scan()
            return self._sign_checkpoint(chain.count, chain.head, created_at)

    def verify(self, *, checked_at: int) -> VerificationReport:
        try:
            with self._transaction():
                chain = self._scan()
        except EvidenceError as exc:
            return make_report(
                checked_at,
                0,
                chain="FAIL" if exc.stage == "chain" else "NOT_EVALUATED",
                signatures="FAIL" if exc.stage == "signatures" else "NOT_EVALUATED",
                checkpoint="FAIL" if exc.stage == "checkpoint" else "NOT_EVALUATED",
                trusted_key="PASS",
                failure_codes=[exc.code],
            )
        except sqlite3.Error:
            return make_report(
                checked_at, 0, trusted_key="PASS", failure_codes=["LEDGER_IO_ERROR"]
            )
        return make_report(
            checked_at,
            chain.count,
            chain="PASS",
            signatures="PASS",
            checkpoint="PASS",
            trusted_key="PASS",
        )

    def export(
        self, destination: Path, *, exported_at: int, include_replay: bool = False
    ) -> None:
        """Stream canonical JSON from a verified SQLite snapshot, then publish it."""
        if self._database is not None and destination.resolve() in {
            self._database,
            Path(f"{self._database}-wal"),
            Path(f"{self._database}-shm"),
            Path(f"{self._database}-journal"),
        }:
            raise ValueError("Evidence destination overlaps the ledger database")
        temporary: Path | None = None
        try:
            with self._transaction():
                chain = self._scan()
                checkpoint = self._sign_checkpoint(chain.count, chain.head, exported_at)
                report = make_report(
                    exported_at,
                    chain.count,
                    chain="PASS",
                    signatures="PASS",
                    checkpoint="PASS",
                    trusted_key="PASS",
                )
                with tempfile.NamedTemporaryFile(
                    dir=destination.parent, delete=False
                ) as output:
                    temporary = Path(output.name)
                    output.write(b'{"checkpoint":')
                    output.write(encode_model(checkpoint))
                    output.write(b',"events":[')
                    for index, (_, raw) in enumerate(self._rows()):
                        if index:
                            output.write(b",")
                        output.write(raw)
                    output.write(b"]")
                    tail = canonical_json(
                        {
                            "events_sha256": chain.events_digest(),
                            "exported_at": exported_at,
                            "format": FORMAT,
                            "public_key": self.public_key.model_dump(),
                            "run_id": self._run_id,
                            "verification_report": report.model_dump(),
                        }
                    )
                    if include_replay:
                        # Insert at its canonical position between format and public_key.
                        prefix, rest = tail[1:].split(b',"public_key":', 1)
                        output.write(b"," + prefix + b',"incident_replay":[')
                        for index, (receipt, _) in enumerate(self._rows()):
                            if index:
                                output.write(b",")
                            output.write(canonical_json(replay_step(receipt.event)))
                        output.write(b'],"public_key":' + rest)
                    else:
                        output.write(b"," + tail[1:])
                    output.flush()
                    os.fsync(output.fileno())
            os.replace(temporary, destination)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
