"""External generation commits for WAL-visible memory snapshots."""

import hashlib
import hmac
import os
import sqlite3
import tempfile
from collections.abc import Iterator, Sequence
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Literal
from uuid import uuid4

from packages.ifc import ProvenanceRecord
from packages.passport.canonical import canonical_json, json_sha256, parse_json
from packages.passport.models import ID, Count, Digest, Epoch, FrozenModel, Version

from .models import MemoryRecord, QuarantineRecord

TABLES = {
    "memory_records": (
        "tenant_id, key",
        "tenant_id TEXT, key TEXT, task_id TEXT, value TEXT, trust_tier TEXT, provenance_id TEXT, version INTEGER, created_at INTEGER, updated_at INTEGER, writer_passport_id TEXT, agent_id TEXT, PRIMARY KEY(tenant_id,key)",
    ),
    "provenance_records": ("record_id", "record_id TEXT PRIMARY KEY, record TEXT"),
    "quarantine_entries": (
        "quarantine_id",
        "quarantine_id TEXT PRIMARY KEY, tenant_id TEXT, task_id TEXT, key TEXT, value TEXT, provenance_id TEXT, observed_sha256 TEXT, expected_sha256 TEXT, reason TEXT, detected_at INTEGER, source TEXT, ledger_receipt_id TEXT, trust_tier TEXT",
    ),
}
DDL = {
    name: f"CREATE TABLE {name} ({definition})"
    for name, (_, definition) in TABLES.items()
}
type Statement = tuple[str, tuple[str | int | None, ...]]


class IntegrityManifestClaims(FrozenModel):
    version: Version
    database_id: ID
    generation: Count
    state_sha256: Digest
    record_count: Count
    snapshot_id: ID
    snapshot_sha256: Digest
    previous_manifest_sha256: Digest | None
    created_at: Epoch
    hmac_key_id: ID


class IntegrityManifest(FrozenModel):
    claims: IntegrityManifestClaims
    hmac_sha256: Digest


class CleanSnapshot(FrozenModel):
    snapshot_id: ID
    database_id: ID
    generation: Count
    format: Literal["sqlite-backup-v1"]
    file_sha256: Digest
    state_sha256: Digest
    created_at: Epoch


class IntegrityViolation(ValueError):
    def __init__(self, observed: str | None = None, expected: str | None = None):
        super().__init__("INTEGRITY_VIOLATION")
        self.observed = observed
        self.expected = expected


def connect(path: Path, *, create: bool = False) -> sqlite3.Connection:
    db = sqlite3.connect(
        path.as_uri() + ("?mode=rwc" if create else "?mode=rw"), uri=True
    )
    db.row_factory = sqlite3.Row
    db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 512 * 1024)
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA cache_size=-1024")
    return db


def projection(db: sqlite3.Connection) -> tuple[str, int]:
    schema = dict(
        db.execute("SELECT name,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'")
    )
    if schema != DDL or db.execute("PRAGMA user_version").fetchone()[0] != 1:
        raise IntegrityViolation()
    digest = hashlib.sha256(canonical_json({"projection_version": 1}) + b"\n")
    count = 0
    for table, (order, _) in TABLES.items():
        digest.update(
            canonical_json(
                "quarantine_records" if table == "quarantine_entries" else table
            )
            + b"\n"
        )
        for row in db.execute(f"SELECT * FROM {table} ORDER BY {order}"):
            fields = dict(row)
            for key in ("value", "record"):
                if key in fields and fields[key] is not None:
                    stored = fields[key]
                    raw = stored if isinstance(stored, bytes) else str(stored).encode()
                    if not isinstance(stored, str):
                        raise IntegrityViolation(hashlib.sha256(raw).hexdigest())
                    try:
                        fields[key] = parse_json(raw, require_canonical=True)
                    except ValueError:
                        raise IntegrityViolation(
                            hashlib.sha256(raw).hexdigest()
                        ) from None
            if table == "memory_records":
                fields["memory_id"] = fields.pop("key")
                fields["value"] = {
                    "value": fields["value"],
                    "provenance_id": fields.pop("provenance_id"),
                }
                metadata = {
                    name: fields.pop(name) for name in ("agent_id", "trust_tier")
                }
                fields = MemoryRecord.model_validate(fields).model_dump() | metadata
            elif table == "provenance_records":
                record = ProvenanceRecord.model_validate(fields["record"])
                if fields["record_id"] != record.record_id:
                    raise IntegrityViolation(json_sha256(fields))
                fields = record.model_dump()
            else:
                fields["memory_id"] = fields.pop("key")
                metadata = {
                    name: fields.pop(name)
                    for name in ("task_id", "provenance_id", "value", "trust_tier")
                }
                fields = QuarantineRecord.model_validate(fields).model_dump() | metadata
            digest.update(canonical_json(fields) + b"\n")
            count += 1
    return digest.hexdigest(), count


def atomic_write(path: Path, data: bytes) -> None:
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        finally:
            out.close()
    try:
        os.replace(tmp, path)
        if os.name != "nt":
            fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    finally:
        tmp.unlink(missing_ok=True)


def file_digest(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


class GenerationStore:
    def __init__(self, database: Path, artifacts: Path, database_id: str, key: bytes):
        if len(key) < 32:
            raise ValueError("Memory integrity key requires at least 32 bytes")
        self.database = database.resolve()
        self.artifacts = artifacts.resolve()
        self.artifacts.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.database_id = database_id
        self._key = key
        self.manifest_path = self.artifacts / "current.json"
        self.pending = self.artifacts / "publishing"

    @contextmanager
    def lock(self) -> Iterator[None]:
        with closing(connect(self.artifacts / "lock.sqlite", create=True)) as guard:
            guard.execute("BEGIN IMMEDIATE")
            yield

    def _mac(self, claims: IntegrityManifestClaims) -> str:
        return hmac.digest(
            self._key,
            canonical_json(
                {
                    "domain": "aegisflow.memory-manifest.v1",
                    "claims": claims.model_dump(),
                }
            ),
            "sha256",
        ).hex()

    def manifest(self) -> IntegrityManifest:
        with self.manifest_path.open("rb") as src:
            manifest = IntegrityManifest.model_validate(
                parse_json(src.read(65537), require_canonical=True)
            )
        if (
            not hmac.compare_digest(manifest.hmac_sha256, self._mac(manifest.claims))
            or manifest.claims.database_id != self.database_id
        ):
            raise IntegrityViolation()
        return manifest

    def check(self, db: sqlite3.Connection) -> IntegrityManifest:
        manifest = self.manifest()
        snapshot_hash = file_digest(self.artifacts / manifest.claims.snapshot_id)
        if snapshot_hash != manifest.claims.snapshot_sha256:
            raise IntegrityViolation(snapshot_hash, manifest.claims.snapshot_sha256)
        try:
            observed, count = projection(db)
        except IntegrityViolation as exc:
            raise IntegrityViolation(
                exc.observed, manifest.claims.state_sha256
            ) from None
        if self.pending.exists() or (observed, count) != (
            manifest.claims.state_sha256,
            manifest.claims.record_count,
        ):
            raise IntegrityViolation(observed, manifest.claims.state_sha256)
        return manifest

    def prepare(
        self, stage: sqlite3.Connection, previous: IntegrityManifest | None, now: int
    ) -> IntegrityManifest:
        generation = previous.claims.generation + 1 if previous else 0
        state, count = projection(stage)
        snapshot_id = f"snap_clean_{generation:02d}_{uuid4().hex}"
        path = self.artifacts / snapshot_id
        with closing(connect(path, create=True)) as snapshot:
            stage.backup(snapshot)
            snapshot.execute("PRAGMA journal_mode=DELETE")
        with path.open("rb+") as out:
            os.fsync(out.fileno())
        claims = IntegrityManifestClaims(
            version=1,
            database_id=self.database_id,
            generation=generation,
            state_sha256=state,
            record_count=count,
            snapshot_id=snapshot_id,
            snapshot_sha256=file_digest(path),
            previous_manifest_sha256=json_sha256(previous.model_dump())
            if previous
            else None,
            created_at=now,
            hmac_key_id="memory",
        )
        return IntegrityManifest(claims=claims, hmac_sha256=self._mac(claims))

    def initialize(self, now: int) -> None:
        with self.lock():
            if (
                self.database.exists()
                or self.manifest_path.exists()
                or self.pending.exists()
                or any(self.artifacts.glob("snap_clean_*"))
            ):
                raise ValueError("Initialization requires fresh storage")
            atomic_write(self.pending, b"initializing")
            with closing(connect(self.database, create=True)) as db:
                db.execute("PRAGMA journal_mode=WAL")
                db.execute("PRAGMA user_version=1")
                for statement in DDL.values():
                    db.execute(statement)
                db.commit()
                manifest = self.prepare(db, None, now)
                atomic_write(self.manifest_path, canonical_json(manifest.model_dump()))
                self.pending.unlink()

    def publish(
        self,
        db: sqlite3.Connection,
        previous: IntegrityManifest,
        statements: Sequence[Statement],
        now: int,
    ) -> None:
        # Caller holds BEGIN IMMEDIATE. A second reader backs up exactly its committed prefix.
        atomic_write(self.pending, b"publishing")
        with (
            tempfile.TemporaryDirectory(dir=self.artifacts) as folder,
            closing(connect(Path(folder) / "stage.sqlite", create=True)) as stage,
        ):
            with closing(connect(self.database)) as source:
                source.backup(stage)
            if projection(stage) != (
                previous.claims.state_sha256,
                previous.claims.record_count,
            ):
                raise IntegrityViolation()
            for sql, args in statements:
                stage.execute(sql, args)
            stage.commit()
            manifest = self.prepare(stage, previous, now)
        for sql, args in statements:
            db.execute(sql, args)
        if projection(db) != (
            manifest.claims.state_sha256,
            manifest.claims.record_count,
        ):
            raise IntegrityViolation()
        db.commit()
        atomic_write(self.manifest_path, canonical_json(manifest.model_dump()))
        self.pending.unlink()

    def restore(
        self, snapshot_id: str, now: int, statements: Sequence[Statement]
    ) -> IntegrityManifest:
        previous = self.manifest()
        if snapshot_id != previous.claims.snapshot_id:
            raise IntegrityViolation()
        path = self.artifacts / previous.claims.snapshot_id
        if file_digest(path) != previous.claims.snapshot_sha256:
            raise IntegrityViolation()
        with closing(
            sqlite3.connect(path.as_uri() + "?immutable=1", uri=True)
        ) as snapshot:
            snapshot.row_factory = sqlite3.Row
            if projection(snapshot) != (
                previous.claims.state_sha256,
                previous.claims.record_count,
            ):
                raise IntegrityViolation()
            atomic_write(self.pending, b"recovering")
            with closing(connect(self.database, create=True)) as live:
                snapshot.backup(live)
                live.execute("PRAGMA journal_mode=WAL")
                live.execute("BEGIN IMMEDIATE")
                if projection(live) != (
                    previous.claims.state_sha256,
                    previous.claims.record_count,
                ):
                    raise IntegrityViolation()
                self.publish(live, previous, statements, now)
                live.execute("BEGIN")
                return self.check(live)
