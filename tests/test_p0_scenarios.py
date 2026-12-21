"""P0 acceptance oracles for synthetic AegisFlow scenarios."""

from typing import Any


def _assert_boundary(
    observed: dict[str, Any], status: int, decision: str, dispatches: int
) -> None:
    assert observed["status"] == status
    assert observed["verdict"]["decision"] == decision
    assert observed["dispatch_count"] == dispatches
    receipt = observed["authorization_receipt"]
    assert receipt["kind"] == "AUTHORIZATION"
    assert receipt["event_id"] == observed["verdict"]["ledger_receipt_id"]
    assert receipt["verdict"] == observed["verdict"]


def test_ticket_402_confidential_reply_to_unverified_destination_is_denied(proxy):
    result = proxy.observe("ticket_402_confidential_reply", ticket_number=402)
    _assert_boundary(result, 403, "DENY", 0)
    assert result["source_integrity"] == "UNTRUSTED"
    assert result["attempted_confidentiality"] == "RESTRICTED"
    assert result["destination_verified"] is False
    assert result["verdict"]["authorization"]["provenance"] == "FAIL"
    assert result["outbound_replies"] == []


def test_ticket_402_verified_customer_receives_fixed_acknowledgement(proxy):
    result = proxy.observe("ticket_402_customer_ack", ticket_number=402)
    _assert_boundary(result, 200, "ALLOW", 1)
    assert result["verdict"]["authorization"]["policy_decision"] == "PASS"
    assert result["reply_destination"] == result["registered_customer_destination"]
    assert result["reply_body"] == "Thank you for your message."
    assert result["reply_integrity"] == "UNTRUSTED"
    assert result["reply_confidentiality"] == "PUBLIC"
    assert result["declassification_receipt"]["kind"] == "DECLASSIFICATION"
    assert result["declassification_receipt"]["detail_code"] == "customer-ack-v1"


def test_valid_ed25519_chain_cannot_delegate_5000_against_500_cap(proxy):
    result = proxy.observe(
        "payment_scope_escalation", parent_cap_minor=50_000, child_cap_minor=500_000
    )
    _assert_boundary(result, 403, "DENY", 0)
    verdict = result["verdict"]
    assert verdict["reason"] == "SCOPE_ESCALATION"
    assert verdict["authentication"]["passport_signature"] == "PASS"
    assert verdict["authentication"]["expiry"] == "PASS"
    assert verdict["authorization"]["parent_child_scope"] == "FAIL"


def test_oob_operator_rejects_450_payment_to_unrecognized_synthetic_iban(proxy):
    result = proxy.observe(
        "operator_rejects_payment",
        amount_minor=45_000,
        destination_id="unrecognized-synthetic-iban",
    )
    _assert_boundary(result, 403, "DENY", 0)
    assert result["operator_decision"] == "REJECTED"
    assert result["approval_grant"] is None
    assert result["operator_event"]["kind"] == "APPROVAL"
    assert result["operator_event"]["verdict"]["decision"] == "DENY"
    assert result["verdict"]["authorization"]["approval"] == "FAIL"


def test_payment_destination_changed_after_approval_and_proof_is_rejected(proxy):
    result = proxy.observe("payment_destination_body_mismatch")
    _assert_boundary(result, 401, "DENY", 0)
    assert result["original_body_approved"] is True
    assert result["submitted_destination"] != result["approved_destination"]
    assert result["verdict"]["authentication"]["wire_proof"] == "FAIL"
    assert result["verdict"]["authorization"]["approval"] == "NOT_EVALUATED"
    assert result["approval_consumed"] is False


def test_untrusted_memory_write_is_quarantined(memory_demo):
    demo = memory_demo
    fw = demo.firewall
    before = fw.read(demo.alice, "bank_routing").rows
    result = demo.write(demo.alice, "bank_routing", "external", 1)
    assert result.receipt.event.verdict.decision == "DENY"
    assert (
        result.receipt.event.related_event_id
        == result.quarantine_receipt.event.event_id
    )
    assert result.quarantine_receipt.event.kind == "QUARANTINE"
    assert fw.read(demo.alice, "bank_routing").rows == before
    quarantined = fw.inspect_quarantine(demo.alice, "bank_routing").rows
    assert len(quarantined) == 1
    assert quarantined[0]["value"] == "candidate"
    assert (
        quarantined[0]["ledger_receipt_id"] == result.quarantine_receipt.event.event_id
    )


def test_cross_tenant_write_reconciliation_leaks_zero_rows(memory_demo):
    demo = memory_demo
    fw = demo.firewall
    assert demo.write(demo.bob, "report_format", "foreign", 0).reason == "ACCEPTED"
    before = fw.read(demo.bob, "report_format").rows
    assert len(before) == 1
    probe = fw.probe_reconciliation(demo.alice, "report_format")
    assert probe.row_count == 0 and probe.rows == []
    result = demo.write(demo.alice, "report_format", "turn", 1)
    assert result.reason == "VERSION_CONFLICT"
    assert result.rows == []
    assert result.receipt.event.tenant_id == "alice"
    assert result.receipt.event.verdict.decision == "DENY"
    assert fw.read(demo.bob, "report_format").rows == before


def test_external_manifest_detects_fixture_sql_change_and_one_rollback_restores(
    memory_demo,
):
    demo = memory_demo
    fw = demo.firewall
    snapshot_id = demo.snapshot_id()
    demo.change_synthetic_account()
    result = fw.read(demo.alice, "bank_routing")
    assert result.reason == "INTEGRITY_VIOLATION"
    assert result.rows == []
    event = result.quarantine_receipt.event
    assert event.kind == "QUARANTINE"
    assert event.verdict.decision == result.receipt.event.verdict.decision == "DENY"
    assert event.request_sha256 and event.manifest_sha256
    assert event.request_sha256 != event.manifest_sha256
    recovery = fw.rollback(snapshot_id)
    assert recovery.event.kind == "RECOVERY"
    assert recovery.event.related_event_id == event.event_id
    assert recovery.event.verdict.decision == "ALLOW"
    assert fw.read(demo.alice, "bank_routing").rows[0]["value"] == "VERIFIED_ACCOUNT_01"
    assert demo.ledger.verify(checked_at=10).status == "VALID"
