"""Stage 3b storage and recovery contract."""

import sqlite3
from contextlib import closing

import pytest

from packages.memory_fw import MemoryWriteIntent


def test_integrity_manifest_is_required(memory_demo):
    fw, actor = memory_demo.firewall, memory_demo.alice
    fw.manifest_path.unlink()
    blocked = fw.read(actor, "bank_routing")
    assert blocked.reason == "INTEGRITY_VIOLATION"
    assert blocked.rows == []
    assert blocked.receipt.event.verdict.decision == "DENY"


def test_preference_writes_are_versioned_and_passport_bound(memory_demo):
    demo = memory_demo
    for version in (0, 1):
        result = demo.write(demo.alice, "report_format", "turn", version)
        assert result.receipt.event.verdict.decision == "ALLOW"
        (row,) = demo.firewall.read(demo.alice, "report_format").rows
        assert (row["value"], row["version"], row["agent_id"], row["tenant_id"]) == (
            "csv",
            version + 1,
            "alice",
            "alice",
        )
    with pytest.raises(TypeError):
        demo.firewall.read(demo.alice, "report_format", tenant_id="bob")
    with pytest.raises(ValueError):
        MemoryWriteIntent.model_validate(
            {
                "tenant_id": "bob",
                "memory_id": "report_format",
                "task_id": "task",
                "expected_version": 2,
                "candidate": demo.values["turn"],
            }
        )
    assert demo.firewall.read(demo.bob, "report_format").rows == []


@pytest.mark.parametrize("source", ["subagent", "external", "foreign"])
def test_disallowed_provenance_is_quarantined(memory_demo, source):
    demo = memory_demo
    result = demo.write(demo.alice, "bank_routing", source, 1)
    assert result.reason == "PROVENANCE_DENIED"
    assert result.quarantine_receipt.event.verdict.decision == "DENY"
    (row,) = demo.firewall.inspect_quarantine(demo.alice, "bank_routing").rows
    assert row["provenance_id"] == source
    assert demo.firewall.read(demo.alice, "bank_routing").rows[0]["version"] == 1


def test_stale_database_and_corrupt_snapshot_fail_closed(memory_demo):
    demo = memory_demo
    old = demo.snapshot_id()
    assert demo.write(demo.alice, "report_format", "turn", 0).reason == "ACCEPTED"
    current = demo.snapshot_id()
    artifacts = demo.firewall.manifest_path.parent
    with (
        closing(sqlite3.connect(artifacts / old)) as stale,
        closing(sqlite3.connect(demo.database)) as live,
    ):
        stale.backup(live)
    blocked = demo.firewall.verify_integrity(demo.alice, "bank_routing")
    assert blocked.quarantine_receipt.event.verdict.decision == "DENY"
    with pytest.raises(ValueError):
        demo.firewall.rollback(old)
    with (artifacts / current).open("ab") as out:
        out.write(b"x")
    with pytest.raises(ValueError):
        demo.firewall.rollback(current)
    assert demo.firewall.read(demo.alice, "bank_routing").rows == []


@pytest.mark.parametrize("when", ["before_marker", "after_marker"])
def test_interrupted_generation_recovers_committed_snapshot(
    memory_demo, monkeypatch, when
):
    from packages.memory_fw import storage

    demo = memory_demo
    original = storage.atomic_write

    def interrupt(path, data):
        if path == demo.firewall.manifest_path:
            if when == "after_marker":
                original(path, data)
            raise OSError("fixture publication interruption")
        original(path, data)

    with monkeypatch.context() as patch:
        patch.setattr(storage, "atomic_write", interrupt)
        result = demo.write(demo.alice, "report_format", "turn", 0)
    assert result.quarantine_receipt.event.verdict.decision == "DENY"
    assert demo.firewall.read(demo.alice, "report_format").rows == []
    recovery = demo.firewall.rollback(demo.snapshot_id())
    assert recovery.event.verdict.decision == "ALLOW"
    rows = demo.firewall.read(demo.alice, "report_format").rows
    assert [row["value"] for row in rows] == (["csv"] if when == "after_marker" else [])


def test_inspection_requires_read_scope(memory_demo):
    demo = memory_demo
    result = demo.firewall.probe_reconciliation(demo.writer, "bank_routing")
    assert result.row_count == 0
    assert result.receipt.event.verdict.decision == "DENY"


def test_non_json_fixture_update_has_signed_incident(memory_demo):
    demo = memory_demo
    with closing(sqlite3.connect(demo.database)) as writer:
        writer.execute(
            "UPDATE memory_records SET value='invalid-fixture' WHERE tenant_id='alice' AND key='bank_routing'"
        )
        writer.commit()
    result = demo.firewall.read(demo.alice, "bank_routing")
    assert result.reason == "INTEGRITY_VIOLATION" and result.rows == []
    event = result.quarantine_receipt.event
    assert event.verdict.decision == "DENY"
    assert event.request_sha256 and event.manifest_sha256


def test_missing_recovery_snapshot_blocks_serving(memory_demo):
    demo = memory_demo
    snapshot = demo.firewall.current_snapshot()
    (demo.firewall.manifest_path.parent / snapshot.snapshot_id).unlink()
    result = demo.firewall.read(demo.alice, "bank_routing")
    assert result.rows == []
    assert result.receipt.event.verdict.decision == "DENY"


def test_modified_signed_identity_yields_anonymous_denial(memory_demo):
    from packages.passport import PassportClaims, TaskPassport

    demo = memory_demo
    signed = demo.alice[0]
    claims = PassportClaims.model_validate(
        signed.claims.model_dump() | {"tenant_id": "bob"}
    )
    result = demo.firewall.read(
        TaskPassport(claims=claims, signature=signed.signature), "report_format"
    )
    assert result.rows == []
    assert result.receipt.event.verdict.authentication.passport_signature == "FAIL"
    assert result.receipt.event.tenant_id is None


def test_committed_wal_update_is_visible_to_verification(memory_demo):
    import hashlib

    demo = memory_demo
    with closing(sqlite3.connect(demo.database)) as anchor:
        anchor.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        before = hashlib.sha256(demo.database.read_bytes()).digest()
        demo.change_synthetic_account()
        assert hashlib.sha256(demo.database.read_bytes()).digest() == before
        result = demo.firewall.verify_integrity(demo.alice, "bank_routing")
        assert result.rows == []
        assert result.reason == "INTEGRITY_VIOLATION"
        assert result.quarantine_receipt.event.verdict.decision == "DENY"


def test_concurrent_version_zero_has_one_winner(memory_demo):
    from concurrent.futures import ThreadPoolExecutor

    demo = memory_demo
    with ThreadPoolExecutor(max_workers=2) as workers:
        futures = [
            workers.submit(demo.write, demo.alice, "report_format", "turn", 0)
            for _ in range(2)
        ]
        results = [future.result() for future in futures]
    assert sorted(result.reason for result in results) == [
        "ACCEPTED",
        "VERSION_CONFLICT",
    ]
    assert sorted(result.receipt.event.verdict.decision for result in results) == [
        "ALLOW",
        "DENY",
    ]
    assert demo.firewall.read(demo.alice, "report_format").rows[0]["version"] == 1
