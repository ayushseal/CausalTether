"""Acceptance oracles for fail-closed behavior at the local MCP boundary."""

from typing import Any

import pytest


class BoundaryAdapterPending(Exception):
    """The production HTTP boundary adapter is pending."""


pytestmark = pytest.mark.xfail(
    raises=BoundaryAdapterPending, strict=True, reason="MCP boundary adapter pending"
)


def _observe(case: str) -> dict[str, Any]:
    """Future adapter: return actual response, receipt and mock observations."""
    raise BoundaryAdapterPending(case)


@pytest.mark.parametrize(
    ("case", "status", "reason", "group", "check", "state"),
    [
        (
            "rpc_batch_array",
            400,
            "INVALID_REQUEST",
            "authentication",
            "passport_signature",
            "NOT_EVALUATED",
        ),
        (
            "empty_resources",
            403,
            "EMPTY_SCOPE",
            "authorization",
            "parent_child_scope",
            "FAIL",
        ),
        (
            "empty_tools",
            403,
            "EMPTY_SCOPE",
            "authorization",
            "parent_child_scope",
            "FAIL",
        ),
        (
            "one_byte_body_mismatch",
            401,
            "INVALID_WIRE_PROOF",
            "authentication",
            "wire_proof",
            "FAIL",
        ),
        ("repeated_nonce", 409, "NONCE_REPLAY", "authentication", "wire_proof", "PASS"),
        (
            "expired_passport",
            401,
            "PASSPORT_EXPIRED",
            "authentication",
            "expiry",
            "FAIL",
        ),
        (
            "delegation_depth_overflow",
            403,
            "SCOPE_ESCALATION",
            "authorization",
            "parent_child_scope",
            "FAIL",
        ),
        (
            "budget_inflation",
            403,
            "SCOPE_ESCALATION",
            "authorization",
            "parent_child_scope",
            "FAIL",
        ),
        (
            "json_nesting_over_32",
            400,
            "JSON_DEPTH_LIMIT",
            "authentication",
            "passport_signature",
            "NOT_EVALUATED",
        ),
        (
            "tenant_id_in_tool_arguments",
            400,
            "INVALID_REQUEST",
            "authentication",
            "passport_signature",
            "NOT_EVALUATED",
        ),
    ],
    ids=[
        "rpc-batch",
        "empty-resources",
        "empty-tools",
        "one-byte-body",
        "nonce-replay",
        "expired-passport",
        "delegation-depth",
        "budget-inflation",
        "json-depth",
        "tenant-argument",
    ],
)
def test_mcp_rejects_fail_open_conditions(case, status, reason, group, check, state):
    result = _observe(case)
    verdict = result["verdict"]
    assert result["status"] == status
    assert verdict["decision"] == "DENY"
    assert verdict["reason"] == reason
    assert verdict[group][check] == state
    assert result["dispatch_delta"] == 0
    receipt = result["authorization_receipt"]
    assert receipt["kind"] == "AUTHORIZATION"
    assert receipt["event_id"] == verdict["ledger_receipt_id"]
    assert receipt["verdict"] == verdict
    if status != 403:
        assert all(
            state == "NOT_EVALUATED" for state in verdict["authorization"].values()
        )
    else:
        assert verdict["authentication"]["passport_signature"] == "PASS"
    if case == "repeated_nonce":
        assert result["first_status"] == 200
        assert result["first_dispatch_delta"] == 1
        assert result["total_dispatches"] == 1
    if case == "tenant_id_in_tool_arguments":
        assert receipt["tenant_id"] is None
        assert result["foreign_rows_returned"] == []
