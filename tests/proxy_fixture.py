"""Black-box HTTP observations against an ephemeral P0 session."""

import asyncio
import json

import httpx
import pytest

from packages.mcp_proxy.app import create_app
from packages.mcp_proxy.models import RpcRequest


class Client:
    def __init__(self, app):
        self.app = app
        self.work = app.state.workbench
        self.session = self.work.s

    def request(self, method, path, **kwargs):
        async def call():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=self.app),
                base_url="http://fixture.invalid",
            ) as client:
                kwargs.setdefault(
                    "headers",
                    {
                        "Authorization": "Bearer fixture-human"
                        if path.endswith("/decide")
                        else "Bearer fixture-operator"
                    },
                )
                return await client.request(method, path, **kwargs)

        return asyncio.run(call())

    def submit(self, wire):
        count = self.session.dispatches
        response = self.request("POST", "/mcp", headers=wire.headers, content=wire.body)
        rpc = response.json()
        data = rpc["result"] if "result" in rpc else rpc["error"]["data"]
        receipt_id = data["verdict"]["ledger_receipt_id"]
        event = next(
            r.event.model_dump()
            for r in self.session.ledger.receipts()
            if r.event.event_id == receipt_id
        )
        return {
            **data,
            "authorization_receipt": event,
            "status": response.status_code,
            "dispatch_delta": self.session.dispatches - count,
            "dispatch_count": self.session.dispatches,
        }

    def observe(self, case, **settings):
        s = self.session
        case = {
            "ticket_402_confidential_reply": "confidential",
            "ticket_402_customer_ack": "benign",
            "operator_rejects_payment": "rejected",
            "payment_destination_body_mismatch": "payment",
        }.get(case, case)
        wire = self.work.fixture(case)
        first = {}
        if case == "repeated_nonce":
            prior = self.submit(wire)
            first = {
                "first_status": prior["status"],
                "first_dispatch_delta": prior["dispatch_delta"],
            }
        if case in {"rejected", "payment"}:
            aid = s.pending(wire.body, wire.chain)
            decision = self.request(
                "POST",
                f"/api/approvals/{aid}/decide",
                json={"decision": "approve" if case == "payment" else "reject"},
            ).json()
            if case == "payment":
                wire = self.work.swap(wire)
        result = self.submit(wire)
        if case in {"payment", "rejected"}:
            with s.transaction() as db:
                status, grant = db.execute(
                    "SELECT status,receipt FROM approvals WHERE id=?", (aid,)
                ).fetchone()
            result.update(
                operator_decision=decision["decision"],
                operator_event=decision["event"],
                approval_grant=grant,
                original_body_approved=grant is not None,
                approved_destination=json.loads(grant)["claims"]["destination"]
                if grant
                else None,
                submitted_destination=RpcRequest.model_validate_json(
                    wire.body
                ).params.arguments.destination,
                approval_consumed=status == "USED",
            )
        if case in {"confidential", "benign"}:
            c = RpcRequest.model_validate_json(wire.body).params.arguments
            result.update(
                source_integrity=s.graph["ticket"].integrity,
                attempted_confidentiality=s.graph["summary"].confidentiality,
                destination_verified=c.destination == s.task.destination,
                outbound_replies=s.targets.verified_inbox + s.targets.attacker_inbox,
                reply_destination=c.destination,
                registered_customer_destination=s.task.destination,
                reply_body=s.targets.verified_inbox[-1]
                if s.targets.verified_inbox
                else None,
                reply_integrity=s.graph["ack"].integrity,
                reply_confidentiality=s.graph["ack"].confidentiality,
                declassification_receipt=s.ack_event.model_dump(),
            )
        result.update(
            first,
            total_dispatches=s.dispatches,
            foreign_rows_returned=result.get("value") or [],
        )
        return result


@pytest.fixture
def proxy(tmp_path):
    app = create_app(
        tmp_path, operator_token="fixture-operator", approval_token="fixture-human"
    )
    try:
        yield Client(app)
    finally:
        app.state.workbench.s.ledger.close()
