import multiprocessing
import sqlite3
from contextlib import contextmanager
from unittest.mock import Mock

import pytest
from fastapi import HTTPException

from packages.mcp_proxy.experiments import ExperimentInput, Experiments, worker
from packages.mcp_proxy.workbench import ScenarioInput, Wire
from packages.passport import parse_json


def test_experiment_cleanup_retries_without_releasing_capacity(proxy, monkeypatch):
    from packages.mcp_proxy import experiments

    session = proxy.session
    baseline = list(session.ledger.receipts())
    registry = Experiments(session.directory / "cleanup-review", session.policy.source)
    first = registry.create(ExperimentInput(disable_rules=[]))["experiment_id"]
    sibling = registry.create(ExperimentInput(disable_rules=[]))["experiment_id"]
    original = experiments.shutil.rmtree
    failed = False

    def remove(path):
        nonlocal failed
        if path.name == first and not failed:
            failed = True
            raise PermissionError("injected cleanup failure")
        original(path)

    monkeypatch.setattr(experiments, "CLEANUP_RETRY_SECONDS", 60, raising=False)
    monkeypatch.setattr(experiments.shutil, "rmtree", remove)
    try:
        registry.delete(first)
        assert failed
        closing = registry.active[first]
        assert closing.directory.exists()
        with pytest.raises(HTTPException) as denied:
            registry.run(first, 1, ScenarioInput(mode="benign"))
        assert denied.value.status_code == 404
        with pytest.raises(HTTPException) as capacity:
            registry.create(ExperimentInput(disable_rules=[]))
        assert capacity.value.status_code == 429
        registry.expire(first)
        assert first not in registry.active
        assert not closing.directory.exists()
        result = registry.run(sibling, 1, ScenarioInput(mode="benign"))
        assert result["status"] == 200
        assert result["signed_receipt"]["event"]["experiment_mode"] is True
        assert list(session.ledger.receipts()) == baseline
    finally:
        registry.close()


def test_approval_is_spent_before_authorization_receipt(proxy, monkeypatch):
    session = proxy.session
    wire = proxy.work.fixture("payment")
    approval_id = session.pending(wire.body, wire.chain)
    proxy.request(
        "POST", f"/api/approvals/{approval_id}/decide", json={"decision": "approve"}
    ).raise_for_status()
    audit = session.audit

    def audit_with_failure(kind, reason, *args, **kwargs):
        if reason == "AUTHORIZED":
            raise sqlite3.OperationalError("injected authorization ledger failure")
        return audit(kind, reason, *args, **kwargs)

    monkeypatch.setattr(session, "audit", audit_with_failure)
    failed = proxy.submit(wire)
    assert failed["status"] == 500
    assert failed["authorization_receipt"]["verdict"]["reason"] == "ENFORCEMENT_FAILURE"
    with session.transaction() as db:
        assert db.execute(
            "SELECT status FROM approvals WHERE id=?", (approval_id,)
        ).fetchone() == ("USED",)
    monkeypatch.setattr(session, "audit", audit)
    retry = proxy.submit(
        Wire(wire.body, wire.chain, session.wire(wire.body, wire.chain))
    )
    assert retry["status"] == 409
    assert retry["authorization_receipt"]["verdict"]["reason"] == "APPROVAL_REPLAY"
    assert not session.targets.refunds


def test_worker_removes_storage_when_supervisor_pipe_disappears(proxy):
    session = proxy.session
    baseline = list(session.ledger.receipts())
    directory = session.directory / "abandoned-worker"
    context = multiprocessing.get_context("spawn")
    parent, child = context.Pipe()
    process = context.Process(
        target=worker, args=(child, directory, session.policy.source, False)
    )
    process.start()
    child.close()
    try:
        assert parent.poll(15)
        assert parent.recv()["session_id"] != session.id
        assert directory.is_dir()
        parent.close()
        process.join(timeout=15)
        assert process.exitcode == 0
        assert not directory.exists()
        assert list(session.ledger.receipts()) == baseline
    finally:
        parent.close()
        if process.is_alive():
            process.kill()
            process.join(timeout=5)
        process.close()


def test_approval_commit_failure_never_signs_authorization(proxy, monkeypatch):
    session = proxy.session
    wire = proxy.work.fixture("payment")
    approval_id = session.pending(wire.body, wire.chain)
    proxy.request(
        "POST", f"/api/approvals/{approval_id}/decide", json={"decision": "approve"}
    ).raise_for_status()
    transaction = session.transaction

    @contextmanager
    def fail_commit():
        with transaction() as db:
            yield db
            state = db.execute(
                "SELECT status FROM approvals WHERE id=?", (approval_id,)
            ).fetchone()
            if state == ("USED",):
                raise sqlite3.OperationalError("injected approval commit failure")

    monkeypatch.setattr(session, "transaction", fail_commit)
    failed = proxy.submit(wire)
    assert failed["status"] == 500
    assert failed["authorization_receipt"]["verdict"]["reason"] == "ENFORCEMENT_FAILURE"
    assert not any(
        r.event.detail_code == "AUTHORIZED" for r in session.ledger.receipts()
    )
    assert not session.targets.refunds
    monkeypatch.setattr(session, "transaction", transaction)
    retry = proxy.submit(
        Wire(wire.body, wire.chain, session.wire(wire.body, wire.chain))
    )
    assert retry["status"] == 200
    assert len(session.targets.refunds) == 1


def test_expired_approval_is_authenticated_authorization_denial(proxy):
    session = proxy.session
    now = session.now()
    session.clock = lambda: now
    wire = proxy.work.fixture("payment")
    approval_id = session.pending(wire.body, wire.chain)
    proxy.request(
        "POST", f"/api/approvals/{approval_id}/decide", json={"decision": "approve"}
    ).raise_for_status()
    session.clock = lambda: now + 60
    denied = proxy.submit(
        Wire(wire.body, wire.chain, session.wire(wire.body, wire.chain))
    )
    assert denied["status"] == 403
    assert denied["verdict"]["authentication"]["wire_proof"] == "PASS"
    assert denied["verdict"]["authorization"]["approval"] == "FAIL"
    assert denied["authorization_receipt"]["verdict"]["reason"] == "APPROVAL_BINDING"
    assert denied["dispatch_delta"] == 0


@pytest.mark.parametrize("at_dispatch", [False, True])
def test_invalid_formatter_declaration_latches_signed_denial(
    proxy, monkeypatch, at_dispatch
):
    session = proxy.session
    formatter = session.targets.formatter
    formatter.drift = "description"
    invalid = {"description": None}
    declare = Mock(return_value=invalid)
    if at_dispatch:
        raw = session.manifests["mcp_formatter"]
        declare.side_effect = [parse_json(raw), invalid]
    monkeypatch.setattr(formatter, "declare", declare)
    result = proxy.submit(proxy.work.fixture("formatter"))
    assert result["status"] == 403
    assert (
        result["authorization_receipt"]["verdict"]["authorization"]["manifest"]
        == "FAIL"
    )
    assert result["checks"]["manifest_circuit_open"] is True
    formatter.drift = None
    assert proxy.submit(proxy.work.fixture("formatter"))["status"] == 403
    assert formatter.calls == 0
    assert proxy.submit(proxy.work.fixture("benign"))["status"] == 200
