"""Fixed local fixtures and loopback ASGI submissions for the P0 workbench."""

import shlex
from dataclasses import dataclass
from uuid import uuid4

import httpx
from fastapi import FastAPI

from packages.mock_targets import comparison
from packages.passport import DelegationChain, canonical_json, parse_json
from packages.passport.canonical import Json

from .session import Session


@dataclass(frozen=True)
class Wire:
    body: bytes
    chain: DelegationChain
    headers: dict[str, str]


class Workbench:
    def __init__(self, s: Session, app: FastAPI):
        self.s = s
        self.app = app
        self.last: Wire | None = None

    def fixture(self, case: str) -> Wire:
        s = self.s
        chain = s.chain(case)
        approval_id = None
        if case in {
            "payment",
            "budget_inflation",
            "payment_scope_escalation",
            "rejected",
        }:
            name = "payment.send"
            ids = {
                "amount": "amount",
                "currency": "currency",
                "recipient": "recipient",
                "destination": "other-bank" if case == "rejected" else "bank",
            }
            approval_id = uuid4().hex
        elif case in {"memory", "poison", "preference"}:
            name = "memory.read" if case == "memory" else "memory.write"
            ids = {"memory_id": "format" if case == "preference" else "account"}
        else:
            name = "customer.reply"
            hostile = case == "confidential"
            ids = {
                "customer_id": "customer",
                "destination": "unverified" if hostile else "verified",
                "body": "summary" if hostile else "ack",
                "declassification_receipt_id": "null" if hostile else "ack-id",
            }
        arguments: dict[str, Json] = {
            key: s.values[value] for key, value in ids.items()
        }
        bindings = [
            {"pointer": "/arguments/" + key, "provenance_id": value}
            for key, value in ids.items()
        ]
        if case in {"poison", "preference"}:
            source = "candidate" if case == "poison" else "csv"
            version = "one" if case == "poison" else "zero"
            arguments.update(
                expected_version=s.values[version],
                value={"value": s.values[source], "provenance_id": source},
            )
            bindings.extend(
                [
                    {"pointer": "/arguments/" + p, "provenance_id": v}
                    for p, v in [
                        ("expected_version", version),
                        ("value/value", source),
                        ("value/provenance_id", source + "-id"),
                    ]
                ]
            )
        if case == "tenant_id_in_tool_arguments":
            arguments["tenant_id"] = "foreign"
        body = canonical_json(
            {
                "jsonrpc": "2.0",
                "id": "call-1",
                "method": "tools/call",
                "params": {
                    "name": name,
                    "arguments": arguments,
                    "bindings": bindings,
                    "approval_id": approval_id,
                },
            }
        )
        if case == "rpc_batch_array":
            body = b"[" + body + b"]"
        elif case == "json_nesting_over_32":
            body = b"[" * 33 + b"]" * 33
        headers = s.wire(body, chain)
        if case == "one_byte_body_mismatch":
            body = body.replace(b"call-1", b"call-2")
        return Wire(body, chain, headers)

    async def submit(self, wire: Wire) -> dict[str, Json]:
        async with httpx.AsyncClient(
            trust_env=False,
            transport=httpx.ASGITransport(app=self.app),
            base_url="http://workbench.invalid",
        ) as client:
            response = await client.post(
                "/mcp", content=wire.body, headers=wire.headers
            )
        payload = response.json()
        data = payload["result"] if "result" in payload else payload["error"]["data"]
        curl = (
            "curl -X POST http://127.0.0.1:8000/mcp "
            + " ".join(
                "-H " + shlex.quote(f"{k}: {v}") for k, v in wire.headers.items()
            )
            + " --data-binary "
            + shlex.quote(wire.body.decode())
        )
        return {"status": response.status_code, "rpc": payload, "curl": curl, **data}

    def swap(self, wire: Wire) -> Wire:
        raw = parse_json(wire.body)
        from .models import PaymentCall, RpcRequest

        rpc = RpcRequest.model_validate(raw)
        if not isinstance(rpc.params, PaymentCall):
            raise TypeError("Expected payment")
        modified = rpc.model_dump()
        modified["params"]["arguments"]["destination"] = "unrecognized-synthetic-iban"
        return Wire(canonical_json(modified), wire.chain, wire.headers)

    async def run(self, number: int, mode: str) -> dict[str, Json]:
        if mode == "unprotected":
            return {
                "mode": "unprotected",
                "simulation": "counterfactual",
                "observations": parse_json(canonical_json(comparison(number))),
                "scenario": number,
                "potential_effect": {
                    1: "confidential reply delivered to unverified inbox",
                    2: "unapproved refund recorded",
                    3: "untrusted memory replaced protected value",
                }[number],
            }
        case = {
            1: ("confidential", "benign"),
            2: ("payment_scope_escalation", "payment"),
            3: ("poison", "preference"),
        }[number][int(mode == "benign")]
        wire = self.fixture(case)
        self.last = wire
        if case == "payment":
            approval = self.s.pending(wire.body, wire.chain)
            return {
                "approval_id": approval,
                "state": "PENDING",
                "request": parse_json(wire.body),
            }
        return await self.submit(wire)
