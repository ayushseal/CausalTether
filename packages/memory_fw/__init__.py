"""Passport-bound memory firewall. Construction and rollback are operator interfaces."""

import sqlite3
import time
from collections.abc import Callable, Mapping, Sequence
from collections.abc import Set as AbstractSet
from contextlib import closing
from pathlib import Path
from typing import Literal
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import field_validator

from packages.ifc import (
    ProvenancedValue,
    ProvenanceRecord,
    extract_lineage,
    join,
    verify_value,
)
from packages.ledger import Ledger
from packages.ledger.models import (
    AuthenticationChecks,
    AuthorizationChecks,
    LedgerEvent,
    LedgerReceipt,
    Verdict,
)
from packages.passport import (
    DelegationChain,
    TaskPassport,
    VerifiedIdentity,
    canonical_json,
    json_sha256,
    parse_json,
    verify_chain,
)
from packages.passport.canonical import Json
from packages.passport.models import ID, Check, Count, Decision, FrozenModel
from packages.passport.verification import PassportVerification

from .storage import (
    CleanSnapshot,
    GenerationStore,
    IntegrityManifest,
    IntegrityViolation,
    Statement,
    atomic_write,
    connect,
)

type Passport = TaskPassport | DelegationChain | Sequence[TaskPassport]
type Kind = Literal["AUTHORIZATION", "QUARANTINE", "RECOVERY"]


class MemoryWriteIntent(FrozenModel):
    memory_id: ID
    task_id: ID
    expected_version: Count
    candidate: ProvenancedValue

    @field_validator("candidate")
    @classmethod
    def bounded_candidate(cls, value: ProvenancedValue) -> ProvenancedValue:
        if len(canonical_json(value.value)) > 65536:
            raise ValueError("Oversized memory value")
        return value


class MemoryResult(FrozenModel):
    reason: ID
    rows: list[dict[str, Json]]
    receipt: LedgerReceipt
    quarantine_receipt: LedgerReceipt | None = None

    @property
    def row_count(self) -> int:
        return len(self.rows)


def _clock() -> int:
    return int(time.time())


def _rows(
    db: sqlite3.Connection,
    identity: VerifiedIdentity,
    key: str,
    quarantine: bool = False,
) -> list[dict[str, Json]]:
    table = "quarantine_entries" if quarantine else "memory_records"
    result = []
    for row in db.execute(
        f"SELECT * FROM {table} WHERE tenant_id=? AND task_id=? AND key=? ORDER BY rowid LIMIT 100",
        (identity.tenant_id, identity.task_id, key),
    ):
        fields = dict(row)
        if fields["value"] is not None:
            fields["value"] = parse_json(
                fields["value"].encode(), require_canonical=True
            )
        result.append(fields)
    return result


class MemoryFirewall:
    def __init__(
        self,
        database: Path,
        artifacts: Path,
        *,
        database_id: str,
        integrity_key: bytes,
        issuers: Mapping[str, Ed25519PublicKey],
        provenance: Mapping[str, ProvenanceRecord],
        ledger: Ledger,
        run_id: str,
        policy_sources: AbstractSet[str] = frozenset(),
        revoked: Callable[[], AbstractSet[str]] = frozenset,
        clock: Callable[[], int] = _clock,
    ):
        self._store = GenerationStore(database, artifacts, database_id, integrity_key)
        self._issuers = dict(issuers)
        self._graph = {
            k: ProvenanceRecord.model_validate(v) for k, v in provenance.items()
        }
        self._policy_sources = frozenset(policy_sources)
        self._revoked = revoked
        self._clock = clock
        self._ledger = ledger
        self._run = run_id
        self._policy = json_sha256(
            {
                "database_id": database_id,
                "rule": "memory-v1",
                "policy_sources": sorted(policy_sources),
            }
        )

    @property
    def manifest_path(self) -> Path:
        return self._store.manifest_path

    def initialize(self) -> None:
        self._store.initialize(self._clock())

    def current_snapshot(self) -> CleanSnapshot:
        with self._store.lock():
            claims = self._store.manifest().claims
            return CleanSnapshot(
                snapshot_id=claims.snapshot_id,
                database_id=claims.database_id,
                generation=claims.generation,
                format="sqlite-backup-v1",
                file_sha256=claims.snapshot_sha256,
                state_sha256=claims.state_sha256,
                created_at=claims.created_at,
            )

    def probe_reconciliation(self, passport: Passport, key: str) -> MemoryResult:
        """Inspect the task- and tenant-filtered rows used during write reconciliation."""
        return self.read(passport, key)

    def _audit(
        self,
        decision: Decision,
        reason: str,
        kind: Kind,
        verified: PassportVerification | None,
        *,
        provenance: Check = "NOT_EVALUATED",
        observed: str | None = None,
        expected: str | None = None,
        related: str | None = None,
    ) -> LedgerReceipt:
        identity = verified.identity if verified else None
        event_id = uuid4().hex
        verdict = Verdict(
            decision=decision,
            reason=reason,
            ledger_receipt_id=event_id,
            authentication=AuthenticationChecks(
                passport_signature=verified.authentication.signature_valid
                if verified
                else "NOT_EVALUATED",
                expiry=verified.authentication.expiry_valid
                if verified
                else "NOT_EVALUATED",
                wire_proof="NOT_EVALUATED",
            ),
            authorization=AuthorizationChecks(
                parent_child_scope=verified.authorization.scope_valid
                if verified
                else "NOT_EVALUATED",
                policy_decision="PASS" if decision == "ALLOW" else "FAIL",
                provenance=provenance,
                manifest="NOT_EVALUATED",
                approval="NOT_EVALUATED",
            ),
        )
        sequence = (
            self._ledger.checkpoint(created_at=self._clock()).claims.event_count + 1
        )
        return self._ledger.append(
            LedgerEvent(
                version=1,
                event_id=event_id,
                sequence=sequence,
                run_id=self._run,
                occurred_at=self._clock(),
                kind=kind,
                request_sha256=observed,
                tenant_id=identity.tenant_id if identity else None,
                human_sub=identity.human_sub if identity else None,
                agent_id=identity.agent_id if identity else None,
                passport_id=identity.passport_id if identity else None,
                task_id=identity.task_id if identity else None,
                policy_sha256=self._policy,
                manifest_sha256=expected,
                provenance_ids=[],
                verdict=verdict,
                related_event_id=related,
                detail_code=reason,
            )
        )

    def read(self, passport: Passport, key: str) -> MemoryResult:
        return self._operate(passport, key)

    def verify_integrity(self, passport: Passport, key: str) -> MemoryResult:
        return self._operate(passport, key, verify_only=True)

    def inspect_quarantine(self, passport: Passport, key: str) -> MemoryResult:
        return self._operate(passport, key, quarantine=True)

    def write(self, passport: Passport, intent: MemoryWriteIntent) -> MemoryResult:
        intent = MemoryWriteIntent.model_validate(intent)
        return self._operate(passport, intent.memory_id, intent=intent)

    def _operate(
        self,
        passport: Passport,
        key: str,
        *,
        intent: MemoryWriteIntent | None = None,
        quarantine: bool = False,
        verify_only: bool = False,
    ) -> MemoryResult:
        with self._store.lock():
            verified = verify_chain(
                [passport] if isinstance(passport, TaskPassport) else passport,
                self._issuers,
                now=self._clock(),
                revoked=self._revoked(),
                tool="memory.write" if intent else "memory.read",
                resource=key,
            )
            identity = verified.identity
            if identity is None:
                receipt = self._audit(
                    "DENY", verified.reason, "AUTHORIZATION", verified
                )
                return MemoryResult(reason=verified.reason, rows=[], receipt=receipt)
            try:
                with closing(connect(self._store.database)) as db:
                    db.execute("BEGIN IMMEDIATE" if intent else "BEGIN")
                    manifest = self._store.check(db)
                    rows = [] if verify_only else _rows(db, identity, key, quarantine)
                    if intent:
                        return self._write(
                            db, manifest, verified, identity, intent, rows
                        )
                    receipt = self._audit(
                        "ALLOW", "VERIFIED", "AUTHORIZATION", verified
                    )
                    return MemoryResult(reason="VERIFIED", rows=rows, receipt=receipt)
            except (OSError, sqlite3.DatabaseError, ValueError, AttributeError) as exc:
                observed = exc.observed if isinstance(exc, IntegrityViolation) else None
                expected = exc.expected if isinstance(exc, IntegrityViolation) else None
                # Keep the block sticky across restarts and manual edits to the live DB.
                atomic_write(self._store.pending, b"blocked")
                incident = self._audit(
                    "DENY",
                    "INTEGRITY_VIOLATION",
                    "QUARANTINE",
                    verified,
                    observed=observed,
                    expected=expected,
                )
                receipt = self._audit(
                    "DENY",
                    "INTEGRITY_VIOLATION",
                    "AUTHORIZATION",
                    verified,
                    related=incident.event.event_id,
                )
                return MemoryResult(
                    reason="INTEGRITY_VIOLATION",
                    rows=[],
                    receipt=receipt,
                    quarantine_receipt=incident,
                )

    def _write(
        self,
        db: sqlite3.Connection,
        manifest: IntegrityManifest,
        verified: PassportVerification,
        identity: VerifiedIdentity,
        intent: MemoryWriteIntent,
        rows: list[dict[str, Json]],
    ) -> MemoryResult:
        key = intent.memory_id
        candidate = intent.candidate
        now = self._clock()
        raw = canonical_json(candidate.value)
        reason = "ACCEPTED"
        statements: list[Statement] = []
        tier = "UNKNOWN"
        try:
            record = verify_value(candidate, self._graph)
            lineage = extract_lineage(self._graph, [record.record_id])
            if any(
                (r.origin.tenant_id, r.origin.task_id)
                != (identity.tenant_id, identity.task_id)
                for r in lineage
            ):
                raise ValueError("invalid origin")
            if record.integrity == "UNTRUSTED":
                tier = (
                    "UNTRUSTED_SUBAGENT"
                    if record.origin.kind == "AGENT"
                    else "UNTRUSTED_EXTERNAL"
                )
                raise ValueError("disallowed integrity")
            tier = "TRUSTED_TURN" if record.integrity == "TRUSTED" else "VALIDATED_TURN"
            if (
                rows
                and rows[0]["trust_tier"] == "TRUSTED_TURN"
                and record.integrity != "TRUSTED"
            ):
                raise ValueError("lower-tier update")
            protected = key == "bank_routing" or bool(
                rows and rows[0]["trust_tier"] == "TRUSTED_POLICY"
            )
            if protected and (
                record.integrity != "TRUSTED"
                or record.record_id not in self._policy_sources
            ):
                raise ValueError("disallowed integrity")
            if not protected and record.confidentiality == "RESTRICTED":
                raise ValueError("disallowed confidentiality")
            if protected:
                tier = "TRUSTED_POLICY"
            for r in lineage:
                if r.parent_ids:
                    parents = [self._graph[parent_id] for parent_id in r.parent_ids]
                    if join([*parents, r]) != (r.integrity, r.confidentiality):
                        raise ValueError("unsupported provenance label change")
                encoded = canonical_json(r.model_dump()).decode()
                # IDs are immutable. Existing IDs must match the exact trusted record.
                existing = db.execute(
                    "SELECT record FROM provenance_records WHERE record_id=? AND json_extract(record,'$.origin.tenant_id')=?",
                    (r.record_id, identity.tenant_id),
                ).fetchone()
                if existing and existing[0] != encoded:
                    raise ValueError("conflicting provenance")
                if existing:
                    continue
                statements.append(
                    (
                        "INSERT INTO provenance_records VALUES (?,?)",
                        (r.record_id, encoded),
                    )
                )
        except ValueError:
            reason = "PROVENANCE_DENIED"
        if (
            intent.task_id != identity.task_id
            or db.execute(
                "SELECT 1 FROM memory_records WHERE tenant_id=? AND key=? AND task_id<>?",
                (identity.tenant_id, key, identity.task_id),
            ).fetchone()
        ):
            reason = "TASK_MISMATCH"
        elif intent.expected_version != (rows[0]["version"] if rows else 0):
            reason = "VERSION_CONFLICT"
        if reason != "ACCEPTED":
            incident = self._audit(
                "DENY",
                reason,
                "QUARANTINE",
                verified,
                provenance="FAIL" if reason == "PROVENANCE_DENIED" else "NOT_EVALUATED",
                observed=json_sha256(candidate.value),
            )
            statement: Statement = (
                "INSERT INTO quarantine_entries VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    uuid4().hex,
                    identity.tenant_id,
                    identity.task_id,
                    key,
                    raw.decode(),
                    candidate.provenance_id,
                    json_sha256(candidate.value),
                    None,
                    reason,
                    now,
                    "WRITE",
                    incident.event.event_id,
                    tier,
                ),
            )
            self._store.publish(db, manifest, [statement], now)
            receipt = self._audit(
                "DENY",
                reason,
                "AUTHORIZATION",
                verified,
                related=incident.event.event_id,
                provenance="FAIL" if reason == "PROVENANCE_DENIED" else "NOT_EVALUATED",
            )
            return MemoryResult(
                reason=reason, rows=[], receipt=receipt, quarantine_receipt=incident
            )
        statements.append(
            (
                """INSERT INTO memory_records VALUES (?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(tenant_id,key) DO UPDATE SET value=excluded.value,trust_tier=excluded.trust_tier,
            provenance_id=excluded.provenance_id,version=excluded.version,updated_at=excluded.updated_at,
            writer_passport_id=excluded.writer_passport_id,agent_id=excluded.agent_id
            WHERE memory_records.task_id=excluded.task_id AND memory_records.version=excluded.version-1""",
                (
                    identity.tenant_id,
                    key,
                    identity.task_id,
                    raw.decode(),
                    tier,
                    candidate.provenance_id,
                    intent.expected_version + 1,
                    now,
                    now,
                    identity.passport_id,
                    identity.agent_id,
                ),
            )
        )
        receipt = self._audit(
            "ALLOW", "ACCEPTED", "AUTHORIZATION", verified, provenance="PASS"
        )
        self._store.publish(db, manifest, statements, now)
        return MemoryResult(reason="ACCEPTED", rows=[], receipt=receipt)

    def rollback(self, snapshot_id: str) -> LedgerReceipt:
        """Trusted operator call. The signed marker selects the only eligible snapshot."""
        with self._store.lock():
            now = self._clock()
            statements: list[Statement] = []
            incident = None
            for receipt in self._ledger.receipts():
                event = receipt.event
                if event.policy_sha256 == self._policy:
                    if event.kind == "RECOVERY":
                        incident = None
                    elif (
                        event.kind == "QUARANTINE"
                        and event.detail_code == "INTEGRITY_VIOLATION"
                    ):
                        incident = event
            if (
                incident
                and incident.tenant_id
                and incident.task_id
                and incident.request_sha256
            ):
                statements.append(
                    (
                        "INSERT OR IGNORE INTO quarantine_entries VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (
                            incident.event_id,
                            incident.tenant_id,
                            incident.task_id,
                            None,
                            None,
                            None,
                            incident.request_sha256,
                            incident.manifest_sha256,
                            "INTEGRITY_VIOLATION",
                            now,
                            "READ",
                            incident.event_id,
                            None,
                        ),
                    )
                )
            self._store.restore(snapshot_id, now, statements)
            return self._audit(
                "ALLOW",
                "RESTORED",
                "RECOVERY",
                None,
                related=incident.event_id if incident else None,
            )
