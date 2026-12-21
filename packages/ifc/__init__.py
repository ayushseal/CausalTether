"""Value-level provenance and explicit customer acknowledgement release."""

import re
from collections.abc import Iterator, Mapping, Sequence
from typing import Annotated, Literal

from pydantic import BeforeValidator, Field, StrictStr, field_validator

from packages.passport.canonical import Json, canonical_json, json_sha256
from packages.passport.models import ID, Digest, Epoch, FrozenModel, unique_ids

Integrity = Literal["UNTRUSTED", "VALIDATED", "TRUSTED"]
Confidentiality = Literal["PUBLIC", "TENANT", "RESTRICTED"]
_INTEGRITY: tuple[Integrity, ...] = ("UNTRUSTED", "VALIDATED", "TRUSTED")
_CONFIDENTIALITY: tuple[Confidentiality, ...] = ("PUBLIC", "TENANT", "RESTRICTED")
MAX_PROVENANCE_NODES = 1024
CUSTOMER_ACKNOWLEDGEMENT = "Thank you for your message."


class Origin(FrozenModel):
    kind: Literal["HUMAN", "AGENT", "TOOL", "MEMORY", "TRANSFORM"]
    source_id: ID
    tenant_id: ID
    task_id: ID
    source_sha256: Digest


class ProvenanceRecord(FrozenModel):
    record_id: ID
    value_sha256: Digest
    integrity: Integrity
    confidentiality: Confidentiality
    origin: Origin
    parent_ids: Annotated[list[ID], Field(max_length=MAX_PROVENANCE_NODES - 1)]
    transform_id: ID | None
    created_at: Epoch

    _unique_parents = field_validator("parent_ids")(unique_ids)


def _bounded_json(value: object) -> object:
    canonical_json(value)
    return value


class ProvenancedValue(FrozenModel):
    value: Annotated[Json, BeforeValidator(_bounded_json)]
    provenance_id: ID


class ValueBinding(FrozenModel):
    pointer: StrictStr
    provenance_id: ID

    @field_validator("pointer")
    @classmethod
    def validate_pointer(cls, pointer: str) -> str:
        if pointer and not pointer.startswith("/"):
            raise ValueError("JSON pointer must start with a slash")
        if re.search(r"~(?![01])", pointer):
            raise ValueError("Invalid JSON pointer escape")
        return pointer


class DeclassificationReceipt(FrozenModel):
    receipt_id: ID
    rule_id: Literal["customer-ack-v1"]
    input_ids: Annotated[list[ID], Field(min_length=1)]
    output_id: ID
    tenant_id: ID
    task_id: ID
    customer_id: ID
    destination: ID
    output_sha256: Digest
    policy_sha256: Digest
    created_at: Epoch

    _unique_inputs = field_validator("input_ids")(unique_ids)


class TaskCustomer(FrozenModel):
    """Task/customer binding supplied by the trusted task registry."""

    tenant_id: ID
    task_id: ID
    customer_id: ID
    destination: ID


def join(records: Sequence[ProvenanceRecord]) -> tuple[Integrity, Confidentiality]:
    if not records:
        raise ValueError("missing provenance")
    return (
        min((record.integrity for record in records), key=_INTEGRITY.index),
        max((record.confidentiality for record in records), key=_CONFIDENTIALITY.index),
    )


def extract_lineage(
    graph: Mapping[str, ProvenanceRecord], record_ids: Sequence[str]
) -> tuple[ProvenanceRecord, ...]:
    """Resolve a bounded DAG into ancestors-first order for incident replay."""
    if not record_ids or len(record_ids) > MAX_PROVENANCE_NODES:
        raise ValueError("missing provenance or too many roots")
    pending: set[str] = set()
    resolved: dict[str, ProvenanceRecord] = {}
    for record_id in record_ids:
        stack: list[tuple[str, Iterator[str]]] = [(record_id, iter(()))]
        while stack:
            current, remaining = stack[-1]
            if current in resolved:
                stack.pop()
                continue
            record = graph.get(current)
            if record is None or record.record_id != current:
                raise ValueError("missing provenance record")
            if current not in pending:
                if len(pending) + len(resolved) == MAX_PROVENANCE_NODES:
                    raise ValueError("provenance graph limit exceeded")
                pending.add(current)
                remaining = iter(record.parent_ids)
                stack[-1] = current, remaining
            parent_id = next(remaining, None)
            if parent_id is None:
                pending.remove(current)
                resolved[current] = record
                stack.pop()
                continue
            if parent_id in pending:
                raise ValueError("cyclic provenance")
            parent = graph.get(parent_id)
            if parent is None:
                raise ValueError("missing provenance parent")
            if parent.origin.tenant_id != record.origin.tenant_id:
                raise ValueError("cross-tenant provenance")
            if parent_id not in resolved:
                stack.append((parent_id, iter(())))
    return tuple(resolved.values())


def combine(
    record_id: str,
    value: Json,
    parent_ids: list[str],
    graph: Mapping[str, ProvenanceRecord],
    origin: Origin,
    transform_id: str,
    created_at: int,
) -> ProvenanceRecord:
    lineage = extract_lineage(graph, parent_ids)
    if len(lineage) == MAX_PROVENANCE_NODES:
        raise ValueError("derived provenance graph would exceed its node limit")
    if record_id in graph or origin.kind != "TRANSFORM":
        raise ValueError("invalid derivation identity")
    if transform_id == "customer-ack-v1":
        raise ValueError("reserved declassification rule")
    if any(record.origin.tenant_id != origin.tenant_id for record in lineage):
        raise ValueError("cross-tenant derivation")
    integrity, confidentiality = join([graph[parent_id] for parent_id in parent_ids])
    return ProvenanceRecord(
        record_id=record_id,
        value_sha256=json_sha256(value),
        integrity=integrity,
        confidentiality=confidentiality,
        origin=origin,
        parent_ids=parent_ids,
        transform_id=transform_id,
        created_at=created_at,
    )


def verify_value(
    value: ProvenancedValue, graph: Mapping[str, ProvenanceRecord]
) -> ProvenanceRecord:
    record = extract_lineage(graph, [value.provenance_id])[-1]
    if json_sha256(value.value) != record.value_sha256:
        raise ValueError("provenance value hash mismatch")
    return record


def customer_acknowledgement(
    value: ProvenancedValue,
    graph: Mapping[str, ProvenanceRecord],
    *,
    task: TaskCustomer,
    customer_id: str,
    destination: str,
    output_id: str,
    receipt_id: str,
    policy_sha256: str,
    created_at: int,
) -> tuple[ProvenancedValue, ProvenanceRecord, DeclassificationReceipt]:
    """Release the fixed acknowledgement and return its required ledger receipt data."""
    if (customer_id, destination) != (task.customer_id, task.destination):
        raise ValueError("customer or destination mismatch")
    record = verify_value(value, graph)
    if record.confidentiality == "RESTRICTED":
        raise ValueError("RESTRICTED input cannot be declassified")
    if (
        record.origin.kind != "HUMAN"
        or record.parent_ids
        or (record.origin.tenant_id, record.origin.task_id, record.origin.source_id)
        != (task.tenant_id, task.task_id, task.customer_id)
        or not isinstance(value.value, str)
        or output_id in graph
    ):
        raise ValueError("unverified customer input or output ID")
    receipt = DeclassificationReceipt(
        receipt_id=receipt_id,
        rule_id="customer-ack-v1",
        input_ids=[record.record_id],
        output_id=output_id,
        tenant_id=task.tenant_id,
        task_id=task.task_id,
        customer_id=task.customer_id,
        destination=task.destination,
        output_sha256=json_sha256(CUSTOMER_ACKNOWLEDGEMENT),
        policy_sha256=policy_sha256,
        created_at=created_at,
    )
    output = ProvenanceRecord(
        record_id=output_id,
        value_sha256=receipt.output_sha256,
        integrity=record.integrity,
        confidentiality="PUBLIC",
        origin=Origin(
            kind="TRANSFORM",
            source_id=receipt_id,
            tenant_id=task.tenant_id,
            task_id=task.task_id,
            source_sha256=json_sha256(receipt.model_dump()),
        ),
        parent_ids=receipt.input_ids,
        transform_id=receipt.rule_id,
        created_at=created_at,
    )
    return (
        ProvenancedValue(value=CUSTOMER_ACKNOWLEDGEMENT, provenance_id=output_id),
        output,
        receipt,
    )
