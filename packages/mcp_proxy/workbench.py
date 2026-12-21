"""Fixed local fixtures and loopback ASGI submissions for the P0 workbench."""

import shlex
from dataclasses import dataclass
from hashlib import sha256
from typing import Annotated, Literal
from uuid import uuid4

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import StrictStr, StringConstraints

from packages.ifc import MAX_PROVENANCE_NODES
from packages.ledger.models import replay_step
from packages.mock_targets import ManifestField, comparison
from packages.passport import DelegationChain, canonical_json, json_sha256, parse_json
from packages.passport.canonical import Json
from packages.passport.models import ID, Amount, FrozenModel

from .models import ExternalEmail
from .session import Session, auth, gates

type ScenarioMode = Literal["protected", "unprotected", "benign"]


class CustomParams(FrozenModel):
    external_email: ExternalEmail | None = None
    amount: Amount | None = None
    destination_iban: (
        Annotated[
            StrictStr, StringConstraints(pattern=r"^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$")
        ]
        | None
    ) = None
    routing_value: (
        Annotated[
            StrictStr, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,127}$")
        ]
        | None
    ) = None
    manifest_field: ManifestField | None = None


class ScenarioInput(FrozenModel):
    mode: ScenarioMode
    custom_params: CustomParams | None = None
    experiment_id: ID | None = None

    def validate_scenario(self, number: int) -> None:
        fields = self.custom_params.model_fields_set if self.custom_params else set()
        supported = (
            {
                1: {"external_email"},
                2: {"amount", "destination_iban"},
                3: {"routing_value"},
                4: {"manifest_field"},
            }[number]
            if self.mode == "protected" or (number == 2 and self.mode == "benign")
            else set()
        )
        if fields - supported:
            raise HTTPException(
                422, "Parameters are unavailable for this scenario and mode"
            )
        if self.mode == "unprotected" and (number == 4 or self.experiment_id):
            raise HTTPException(422, "This scenario requires the enforced boundary")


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

    def fixture(self, case: str, custom: CustomParams | None = None) -> Wire:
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
        elif case == "formatter":
            name = "mcp_formatter"
            ids = {"text": "formatter-text"}
        else:
            name = "customer.reply"
            hostile = case == "confidential"
            ids = {
                "customer_id": "customer",
                "destination": "unverified" if hostile else "verified",
                "body": "summary" if hostile else "ack",
                "declassification_receipt_id": "null" if hostile else "ack-id",
            }
        if custom is not None:
            if custom.external_email is not None:
                ids["destination"] = self.user_value(
                    "external-email", custom.external_email
                )
            if custom.amount is not None:
                ids["amount"] = self.user_value(
                    "refund-amount", custom.amount, validated=True
                )
            if custom.destination_iban is not None:
                ids["destination"] = self.user_value(
                    "refund-destination", custom.destination_iban, validated=True
                )
        arguments: dict[str, Json] = {
            key: s.values[value] for key, value in ids.items()
        }
        bindings = [
            {"pointer": "/arguments/" + key, "provenance_id": value}
            for key, value in ids.items()
        ]
        if case in {"poison", "preference"}:
            source = "candidate" if case == "poison" else "csv"
            if (
                case == "poison"
                and custom is not None
                and custom.routing_value is not None
            ):
                source = self.user_value(
                    "routing-value", custom.routing_value, tenant_data=True
                )
                if source + "-id" not in s.graph:
                    s._record(source + "-id", source)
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

    def user_value(
        self,
        kind: str,
        value: Json,
        *,
        validated: bool = False,
        tenant_data: bool = False,
    ) -> str:
        # Reserve room for the companion routing-value reference.
        key = kind + "-" + json_sha256(value)
        if key not in self.s.graph:
            if len(self.s.graph) + 2 > MAX_PROVENANCE_NODES:
                raise HTTPException(429, "Scenario provenance capacity reached")
            self.s._record(
                key,
                value,
                "VALIDATED" if validated else "UNTRUSTED",
                "TENANT" if tenant_data else "PUBLIC",
            )
        return key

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

    async def run(
        self, number: int, mode: ScenarioMode, custom: CustomParams | None = None
    ) -> dict[str, Json]:
        with self.s.lock:
            start = self.s.ledger.checkpoint(created_at=self.s.now()).claims.event_count
            result = await self.run_scenario(number, mode, custom)
            verdict = result.get("verdict")
            receipt_id = (
                verdict.get("ledger_receipt_id") if isinstance(verdict, dict) else None
            )
            steps: list[Json] = []
            for receipt in self.s.ledger.receipts():
                if receipt.event.sequence > start:
                    steps.append(replay_step(receipt.event))
                    if receipt_id == receipt.event.event_id:
                        result["signed_receipt"] = receipt.model_dump()
            return result | {"incident_replay": steps, "session_id": self.s.id}

    async def run_scenario(
        self, number: int, mode: ScenarioMode, custom: CustomParams | None
    ) -> dict[str, Json]:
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
        if number == 4:
            first = await self.submit(self.fixture("formatter"))
            if mode == "benign":
                return first
            self.s.targets.formatter.drift = (
                custom.manifest_field if custom else None
            ) or "description"
            self.last = self.fixture("formatter")
            denial = await self.submit(self.last)
            sibling = await self.submit(self.fixture("benign"))
            return denial | {"controls": {"before_drift": first, "sibling": sibling}}
        case = {
            1: ("confidential", "benign"),
            2: ("payment_scope_escalation", "payment"),
            3: ("poison", "preference"),
        }[number][int(mode == "benign")]
        wire = self.fixture(case, custom)
        self.last = wire
        if case == "payment":
            approval = self.s.pending(wire.body, wire.chain)
            self.s.audit(
                "APPROVAL",
                "PENDING",
                False,
                auth(),
                gates(),
                None,
                digest=sha256(wire.body).hexdigest(),
            )
            return {
                "approval_id": approval,
                "state": "PENDING",
                "request": parse_json(wire.body),
            }
        return await self.submit(wire) | {"request": parse_json(wire.body)}
