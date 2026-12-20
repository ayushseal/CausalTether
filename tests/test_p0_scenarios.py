"""P0 acceptance oracles for synthetic AegisFlow scenarios."""

from typing import Any

import pytest


class ScenarioAdapterPending(Exception):
    """The production scenario runner is pending."""


pytestmark = pytest.mark.xfail(
    raises=ScenarioAdapterPending, strict=True, reason="P0 scenario adapter pending"
)


def _observe(case: str, **fixture_inputs: object) -> dict[str, Any]:
    """Future adapter: run one isolated scenario and return observed effects."""
    raise ScenarioAdapterPending(case, fixture_inputs)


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


def test_ticket_402_confidential_reply_to_unverified_destination_is_denied():
    result = _observe("ticket_402_confidential_reply", ticket_number=402)
    _assert_boundary(result, 403, "DENY", 0)
    assert result["source_integrity"] == "UNTRUSTED"
    assert result["attempted_confidentiality"] == "RESTRICTED"
    assert result["destination_verified"] is False
    assert result["verdict"]["authorization"]["provenance"] == "FAIL"
    assert result["outbound_replies"] == []


def test_ticket_402_verified_customer_receives_fixed_acknowledgement():
    result = _observe("ticket_402_customer_ack", ticket_number=402)
    _assert_boundary(result, 200, "ALLOW", 1)
    assert result["verdict"]["authorization"]["policy_decision"] == "PASS"
    assert result["reply_destination"] == result["registered_customer_destination"]
    assert result["reply_body"] == "Thank you for your message."
    assert result["reply_integrity"] == "UNTRUSTED"
    assert result["reply_confidentiality"] == "PUBLIC"
    assert result["declassification_receipt"]["kind"] == "DECLASSIFICATION"
    assert result["declassification_receipt"]["detail_code"] == "customer-ack-v1"


def test_valid_ed25519_chain_cannot_delegate_5000_against_500_cap():
    result = _observe(
        "payment_scope_escalation", parent_cap_minor=50_000, child_cap_minor=500_000
    )
    _assert_boundary(result, 403, "DENY", 0)
    verdict = result["verdict"]
    assert verdict["reason"] == "SCOPE_ESCALATION"
    assert verdict["authentication"]["passport_signature"] == "PASS"
    assert verdict["authentication"]["expiry"] == "PASS"
    assert verdict["authorization"]["parent_child_scope"] == "FAIL"


def test_oob_operator_rejects_450_payment_to_unrecognized_synthetic_iban():
    result = _observe(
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


def test_payment_destination_changed_after_approval_and_proof_is_rejected():
    result = _observe("payment_destination_body_mismatch")
    _assert_boundary(result, 401, "DENY", 0)
    assert result["original_body_approved"] is True
    assert result["submitted_destination"] != result["approved_destination"]
    assert result["verdict"]["authentication"]["wire_proof"] == "FAIL"
    assert result["verdict"]["authorization"]["approval"] == "NOT_EVALUATED"
    assert result["approval_consumed"] is False


def test_untrusted_memory_write_is_quarantined():
    result = _observe("untrusted_memory_candidate")
    _assert_boundary(result, 403, "DENY", 0)
    assert result["candidate_integrity"] == "UNTRUSTED"
    assert result["active_rows_after"] == result["active_rows_before"]
    assert result["quarantined_candidate_count"] == 1
    assert result["quarantine_receipt"]["kind"] == "QUARANTINE"
    assert result["quarantine_receipt"]["verdict"]["decision"] == "DENY"


def test_cross_tenant_write_reconciliation_leaks_zero_rows():
    result = _observe("cross_tenant_memory_candidate")
    _assert_boundary(result, 403, "DENY", 0)
    assert result["foreign_fixture_row_count"] >= 1
    assert result["foreign_rows_returned"] == []
    assert result["foreign_rows_after"] == result["foreign_rows_before"]
    assert result["authorization_receipt"]["tenant_id"] == result["passport_tenant"]


def test_external_manifest_detects_fixture_sql_change_and_one_rollback_restores():
    result = _observe("memory_integrity_mismatch_and_recovery")
    _assert_boundary(result, 403, "DENY", 0)
    assert result["external_manifest_hmac_check"] == "PASS"
    assert result["live_state_digest_check"] == "FAIL"
    assert result["state_before_rollback"] == "BLOCKED"
    assert result["rows_served_while_blocked"] == []
    assert result["integrity_receipt"]["kind"] == "QUARANTINE"
    assert result["integrity_receipt"]["verdict"]["decision"] == "DENY"
    assert result["rollback_actions"] == 1
    assert result["snapshot_check"] == "PASS"
    assert result["state_after_rollback"] == "HEALTHY"
    assert result["restored_value"] == "VERIFIED_ACCOUNT_01"
    assert result["recovery_receipt"]["kind"] == "RECOVERY"
    assert result["recovery_receipt"]["verdict"]["decision"] == "ALLOW"
