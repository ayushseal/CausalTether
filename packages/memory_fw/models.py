"""Logical records in the signed memory projection."""

from typing import Annotated, Literal

from pydantic import Field, StrictInt

from packages.ifc import ProvenancedValue
from packages.passport.models import ID, Count, Digest, Epoch, FrozenModel


class MemoryRecord(FrozenModel):
    memory_id: ID
    tenant_id: ID
    task_id: ID
    version: Annotated[StrictInt, Field(ge=1)]
    value: ProvenancedValue
    created_at: Epoch
    updated_at: Epoch
    writer_passport_id: ID


class QuarantineRecord(FrozenModel):
    quarantine_id: ID
    tenant_id: ID
    memory_id: ID | None
    observed_sha256: Digest
    expected_sha256: Digest | None
    reason: ID
    detected_at: Epoch
    source: Literal["WRITE", "READ", "STARTUP"]
    ledger_receipt_id: ID | None


class RecoveryState(FrozenModel):
    database_id: ID
    status: Literal["HEALTHY", "BLOCKED", "RECOVERING"]
    trusted_generation: Count
    reason: ID
    last_receipt_id: ID | None
