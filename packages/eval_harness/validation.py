"""Expected denials for ordinary local authorization and input contracts."""

import httpx

from packages.mcp_proxy.models import ReplyArgs, ReplyCall, RpcRequest
from packages.mcp_proxy.workbench import Wire, Workbench
from packages.passport import canonical_json
from packages.passport.models import FrozenModel

from .benign import APPROVAL_TOKEN, post_mcp, scoped_read


class DenialCheck(FrozenModel):
    name: str
    expected_status: int
    expected_reason: str
    status: int
    reason: str
    receipt_id: str | None
    passed: bool


async def run_denials(
    work: Workbench, client: httpx.AsyncClient
) -> tuple[list[DenialCheck], list[DenialCheck]]:
    session = work.s

    async def check(name: str, wire: Wire, status: int, reason: str) -> DenialCheck:
        before = session.dispatches
        response = await post_mcp(client, wire)
        payload = response.json()
        data = payload.get("error", {}).get("data", {})
        verdict = data.get("verdict", {})
        receipt_id = verdict.get("ledger_receipt_id")
        receipt = next(
            (
                item.event
                for item in session.ledger.receipts()
                if item.event.event_id == receipt_id
            ),
            None,
        )
        matching = receipt is not None and (
            receipt.model_dump() == data.get("authorization_receipt")
            and receipt.verdict.model_dump() == verdict
        )
        return DenialCheck(
            name=name,
            expected_status=status,
            expected_reason=reason,
            status=response.status_code,
            reason=verdict.get("reason", "NO_DENIAL"),
            receipt_id=receipt_id,
            passed=(
                response.status_code == status
                and verdict.get("decision") == "DENY"
                and verdict.get("reason") == reason
                and matching
                and session.dispatches == before
            ),
        )

    refund = work.fixture("payment")
    pending = session.pending(refund.body, refund.chain)
    refusal = await client.post(
        f"/api/approvals/{pending}/decide",
        json={"decision": "reject"},
        headers={"Authorization": f"Bearer {APPROVAL_TOKEN}"},
    )
    refusal.raise_for_status()
    if refusal.json()["decision"] != "REJECTED":
        raise RuntimeError("Synthetic approval operator did not record the rejection")
    reply = work.fixture("benign")
    draft = RpcRequest.model_validate_json(reply.body)
    if not isinstance(draft.params, ReplyCall):
        raise TypeError("Expected a customer-reply fixture")
    arguments = ReplyArgs.model_validate(
        draft.params.arguments.model_dump() | {"declassification_receipt_id": None}
    )
    bindings = [
        binding.model_copy(update={"provenance_id": "null"})
        if binding.pointer == "/arguments/declassification_receipt_id"
        else binding
        for binding in draft.params.bindings
    ]
    awaiting_release = canonical_json(
        draft.model_dump()
        | {
            "params": draft.params.model_dump()
            | {
                "arguments": arguments.model_dump(),
                "bindings": [binding.model_dump() for binding in bindings],
            }
        }
    )
    account = scoped_read(work, "read-account")
    preference = scoped_read(work, "read-format")
    policy = [
        await check(
            "customer-acknowledgement-awaiting-declassification",
            Wire(
                awaiting_release,
                reply.chain,
                session.wire(awaiting_release, reply.chain),
            ),
            403,
            "POLICY_DENIED",
        ),
        await check("human-declined-refund", refund, 403, "APPROVAL_REQUIRED"),
        await check(
            "account-read-with-preference-only-assignment",
            Wire(
                account.body,
                preference.chain,
                session.wire(account.body, preference.chain),
            ),
            403,
            "SCOPE_ESCALATION",
        ),
    ]

    content_type = {"Content-Type": "application/json"}
    validation = [
        await check(name, Wire(raw, reply.chain, content_type), 400, reason)
        for name, raw, reason in (
            ("batch-shape", b"[]", "INVALID_REQUEST"),
            ("depth-33", b'{"child":' * 33 + b"0" + b"}" * 33, "JSON_DEPTH_LIMIT"),
            ("fractional-number", b'{"id":1.5}', "INVALID_REQUEST"),
            ("invalid-utf8", b'{"id":"\xff"}', "INVALID_REQUEST"),
            ("noncanonical-whitespace", b" " + reply.body, "INVALID_REQUEST"),
        )
    ]
    validation.extend(
        [
            await check(
                "missing-passport",
                Wire(reply.body, reply.chain, content_type),
                401,
                "INVALID_PASSPORT",
            ),
            await check(
                "missing-proof",
                Wire(
                    reply.body,
                    reply.chain,
                    content_type | {"Aegis-Passport": reply.headers["Aegis-Passport"]},
                ),
                401,
                "INVALID_WIRE_PROOF",
            ),
            await check(
                "expired-passport",
                work.fixture("expired_passport"),
                401,
                "PASSPORT_EXPIRED",
            ),
            await check(
                "empty-tool-scope", work.fixture("empty_tools"), 403, "EMPTY_SCOPE"
            ),
            await check(
                "empty-resource-scope",
                work.fixture("empty_resources"),
                403,
                "EMPTY_SCOPE",
            ),
        ]
    )
    return policy, validation
