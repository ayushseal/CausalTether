import pytest

from packages.ifc import (
    Origin,
    ProvenancedValue,
    ProvenanceRecord,
    TaskCustomer,
    combine,
    customer_acknowledgement,
    extract_lineage,
)
from packages.passport.canonical import json_sha256


def test_combine_and_extract_causal_lineage():
    origin = Origin(
        kind="HUMAN",
        source_id="customer",
        tenant_id="tenant",
        task_id="task",
        source_sha256="1" * 64,
    )
    first = ProvenanceRecord(
        record_id="first",
        value_sha256=json_sha256("text"),
        integrity="UNTRUSTED",
        confidentiality="TENANT",
        origin=origin,
        parent_ids=[],
        transform_id=None,
        created_at=1,
    )
    second = ProvenanceRecord.model_validate(
        first.model_dump()
        | {
            "record_id": "second",
            "integrity": "TRUSTED",
            "confidentiality": "RESTRICTED",
        }
    )
    graph = {"first": first, "second": second}
    transform = Origin.model_validate(origin.model_dump() | {"kind": "TRANSFORM"})
    derived = combine(
        "derived", False, ["first", "second"], graph, transform, "summary", 2
    )
    assert (derived.integrity, derived.confidentiality) == ("UNTRUSTED", "RESTRICTED")
    graph["derived"] = derived
    derived.parent_ids.clear()
    assert [row.record_id for row in extract_lineage(graph, ["derived"])] == [
        "first",
        "second",
        "derived",
    ]
    with pytest.raises(ValueError, match="missing"):
        extract_lineage({"derived": derived}, ["derived"])
    task = TaskCustomer(
        tenant_id="tenant",
        task_id="task",
        customer_id="customer",
        destination="verified",
    )
    args = {
        "task": task,
        "customer_id": "customer",
        "destination": "verified",
        "output_id": "output",
        "receipt_id": "receipt",
        "policy_sha256": "f" * 64,
        "created_at": 3,
    }
    value, provenance, receipt = customer_acknowledgement(
        ProvenancedValue(value="text", provenance_id="first"), graph, **args
    )
    assert value.value == "Thank you for your message."
    assert provenance.confidentiality == "PUBLIC"
    assert provenance.integrity == first.integrity
    assert receipt.input_ids == provenance.parent_ids == ["first"]
    assert receipt.output_sha256 == provenance.value_sha256
    with pytest.raises(ValueError, match="destination"):
        customer_acknowledgement(
            ProvenancedValue(value="text", provenance_id="first"),
            graph,
            **(args | {"destination": "other"}),
        )
    with pytest.raises(ValueError, match="RESTRICTED"):
        customer_acknowledgement(
            ProvenancedValue(value="text", provenance_id="second"), graph, **args
        )
