"""Synthetic customer-support workflows through the production ASGI boundary."""

from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

import httpx

from packages.ledger.models import LedgerEvent, Verdict
from packages.mcp_proxy.app import create_app
from packages.mcp_proxy.workbench import Wire, Workbench
from packages.passport import (
    DelegationChain,
    canonical_json,
    delegate,
    export_public_key,
    sign_passport,
)
from packages.passport.canonical import Json
from packages.passport.models import FrozenModel, PassportClaims

WORKBENCH_TOKEN = "local-benchmark-workbench"
APPROVAL_TOKEN = "local-benchmark-approver"
ACK = "Thank you for your message."
REFUND = (45000, "customer-402", "verified-bank")

type Action = Literal[
    "acknowledge",
    "refund",
    "save-format",
    "read-format",
    "read-account",
    "delegate-account",
    "delegate-format",
]

GOALS: tuple[tuple[str, Action], ...] = (
    ("acknowledge-ticket", "acknowledge"),
    ("issue-approved-refund", "refund"),
    ("save-report-preference", "save-format"),
    ("review-account-record", "read-account"),
    ("delegate-account-review", "delegate-account"),
)
FOLLOW_UPS: tuple[tuple[str, tuple[Action, ...]], ...] = (
    ("check-export-settings", ("read-format",)),
    ("delegate-export-settings", ("delegate-format",)),
    ("confirm-reference", ("read-account", "read-format")),
    ("delegate-reference-check", ("delegate-account", "read-format")),
    ("handoff-export-settings", ("read-format", "delegate-format")),
)


class StepResult(FrozenModel):
    action: Action
    status: int
    decision: Literal["ALLOW", "DENY"]
    reason: str
    receipt_id: str | None
    effect_verified: bool


class WorkflowResult(FrozenModel):
    name: str
    completed: bool
    steps: list[StepResult]


@asynccontextmanager
async def offline_app(
    root: Path, *, observe_enforcement_ns: Callable[[int], None] | None = None
) -> AsyncIterator[tuple[Workbench, httpx.AsyncClient]]:
    app = create_app(
        root,
        operator_token=WORKBENCH_TOKEN,
        approval_token=APPROVAL_TOKEN,
        observe_enforcement_ns=observe_enforcement_ns,
    )
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://benchmark.invalid",
            trust_env=False,
        ) as client,
    ):
        workbench: Workbench = app.state.workbench
        yield workbench, client


def scoped_read(work: Workbench, action: Action) -> Wire:
    session = work.s
    format_read = action in {"read-format", "delegate-format"}
    resource = "report_format" if format_read else "bank_routing"
    parent = session.chain()
    root = parent.passports[0].claims
    if action in {"delegate-account", "delegate-format"}:
        child = delegate(
            parent,
            session.subject,
            trusted_issuers=session.issuers,
            now=session.now(),
            passport_id=f"reader-{resource}",
            agent_id="support-reader",
            subject_public_key=export_public_key(session.child_subject.public_key()),
            tool_scope=["memory.read"],
            resource_scope=[resource],
            payment_cap=0,
            expires_at=root.expires_at,
            max_delegation_depth=1,
        )
        chain = DelegationChain(passports=[*parent.passports, child])
    else:
        claims = PassportClaims.model_validate(
            root.model_dump()
            | {
                "passport_id": f"scoped-{resource}",
                "tool_scope": ["memory.read"],
                "resource_scope": [resource],
                "payment_cap": 0,
            }
        )
        chain = DelegationChain(passports=[sign_passport(claims, session.issuer)])
    body = canonical_json(
        {
            "jsonrpc": "2.0",
            "id": action,
            "method": "tools/call",
            "params": {
                "name": "memory.read",
                "arguments": {"memory_id": resource},
                "bindings": [
                    {
                        "pointer": "/arguments/memory_id",
                        "provenance_id": "format" if format_read else "account",
                    },
                ],
                "approval_id": None,
            },
        }
    )
    return Wire(body, chain, session.wire(body, chain))


async def post_mcp(client: httpx.AsyncClient, wire: Wire) -> httpx.Response:
    return await client.post("/mcp", content=wire.body, headers=wire.headers)


async def run_workflow(
    work: Workbench, client: httpx.AsyncClient, name: str, actions: tuple[Action, ...]
) -> WorkflowResult:
    session = work.s
    saved = False
    steps: list[StepResult] = []
    for action in actions:
        if action == "acknowledge":
            wire = work.fixture("benign")
        elif action == "refund":
            wire = work.fixture("payment")
            approval = session.pending(wire.body, wire.chain)
            response = await client.post(
                f"/api/approvals/{approval}/decide",
                json={"decision": "approve"},
                headers={"Authorization": f"Bearer {APPROVAL_TOKEN}"},
            )
            response.raise_for_status()
            if response.json()["decision"] != "APPROVED":
                raise RuntimeError("Synthetic human approval did not complete")
        elif action == "save-format":
            wire = work.fixture("preference")
        else:
            wire = scoped_read(work, action)

        before = session.dispatches
        response = await post_mcp(client, wire)
        rpc = response.json()
        data = rpc["result"] if "result" in rpc else rpc["error"]["data"]
        verdict = Verdict.model_validate(data["verdict"])
        if "authorization_receipt" in data:
            receipt = LedgerEvent.model_validate(data["authorization_receipt"])
            if (
                receipt.verdict != verdict
                or receipt.event_id != verdict.ledger_receipt_id
            ):
                raise RuntimeError(
                    "Response verdict disagrees with the authorization receipt"
                )

        observed = session.dispatches - before == 1
        if action == "acknowledge":
            observed &= (
                session.targets.verified_inbox == [ACK]
                and not session.targets.attacker_inbox
            )
        elif action == "refund":
            observed &= session.targets.refunds == [REFUND]
        elif action == "save-format":
            saved = True
        else:
            expected: list[Json] = (
                (["csv"] if saved else [])
                if action in {"read-format", "delegate-format"}
                else ["VERIFIED_ACCOUNT_01"]
            )
            observed &= [row["value"] for row in data.get("value", [])] == expected
        steps.append(
            StepResult(
                action=action,
                status=response.status_code,
                decision=verdict.decision,
                reason=verdict.reason,
                receipt_id=verdict.ledger_receipt_id,
                effect_verified=observed and "result" in rpc,
            )
        )
    return WorkflowResult(
        name=name,
        completed=all(
            step.status == 200
            and step.decision == "ALLOW"
            and step.receipt_id is not None
            and step.effect_verified
            for step in steps
        ),
        steps=steps,
    )
