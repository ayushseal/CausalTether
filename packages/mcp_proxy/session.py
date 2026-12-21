"""Ephemeral P0 session, trusted fixture registry, replay and human approval store."""

import os
import sqlite3
import time
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from hashlib import sha256
from pathlib import Path
from threading import RLock
from types import MappingProxyType
from typing import Literal
from uuid import uuid4

from packages.ifc import (
    Origin,
    ProvenancedValue,
    ProvenanceRecord,
    TaskCustomer,
    combine,
    customer_acknowledgement,
)
from packages.ledger import Ledger
from packages.ledger.models import (
    AuthenticationChecks,
    AuthorizationChecks,
    LedgerEvent,
    Verdict,
)
from packages.memory_fw import MemoryFirewall
from packages.mock_targets import Targets
from packages.passport import (
    DelegationChain,
    PassportClaims,
    VerifiedIdentity,
    canonical_json,
    export_public_key,
    generate_signing_key,
    json_sha256,
    parse_json,
    sign_passport,
    verify_chain,
)
from packages.passport.canonical import Json
from packages.passport.keys import encode_base64url, verify_signature
from packages.passport.models import FrozenModel

from .models import (
    ApprovalClaims,
    ApprovalReceipt,
    FormatterArgs,
    MemoryReadArgs,
    MemoryWriteArgs,
    PaymentArgs,
    PaymentCall,
    ReplyArgs,
    RpcRequest,
    ToolManifest,
    WireProof,
    WireProofClaims,
)
from .policy import Policy
from .vault import SYNTHETIC_CANARY_LABEL, Vault

TOOLS: dict[str, type[FrozenModel]] = {
    "customer.reply": ReplyArgs,
    "memory.read": MemoryReadArgs,
    "memory.write": MemoryWriteArgs,
    "payment.send": PaymentArgs,
    "mcp_formatter": FormatterArgs,
}
type Kind = Literal["AUTHORIZATION", "DISPATCH_OUTCOME", "DECLASSIFICATION", "APPROVAL"]


def auth() -> AuthenticationChecks:
    return AuthenticationChecks(
        passport_signature="NOT_EVALUATED",
        expiry="NOT_EVALUATED",
        wire_proof="NOT_EVALUATED",
    )


def gates() -> AuthorizationChecks:
    return AuthorizationChecks(
        parent_child_scope="NOT_EVALUATED",
        policy_decision="NOT_EVALUATED",
        provenance="NOT_EVALUATED",
        manifest="NOT_EVALUATED",
        approval="NOT_EVALUATED",
    )


def signed_bytes(domain: str, claims: FrozenModel) -> bytes:
    return canonical_json(
        {"domain": f"aegisflow.{domain}.v1", "claims": claims.model_dump()}
    )


class InvalidManifest(ValueError):
    """The downstream formatter declared an invalid manifest."""


class Session:
    def __init__(
        self,
        directory: Path,
        clock: Callable[[], float] = time.time,
        *,
        experiment_mode: bool = False,
        policy_source: str | None = None,
        disable_tainted_egress: bool = False,
    ):
        directory.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.directory = directory
        self.clock = clock
        self.id = uuid4().hex
        self.lock = RLock()
        self.issuer, self.subject, self.operator = (
            generate_signing_key() for _ in range(3)
        )
        self.child_subject = generate_signing_key()
        self.issuers = {"session": self.issuer.public_key()}
        self.targets = Targets()
        self.vault = Vault(self.targets)
        self.policy = Policy(
            policy_source, disable_tainted_egress=disable_tainted_egress
        )
        if experiment_mode and not self.policy.valid:
            raise ValueError("Invalid experiment policy")
        self.ledger = Ledger(
            directory / "ledger.sqlite",
            self.id,
            "ledger",
            generate_signing_key(),
            event_clock_ms=lambda: int(self.clock() * 1000),
            experiment_mode=experiment_mode,
        )
        self.db = directory / "boundary.sqlite"
        with self.transaction() as db:
            db.execute(
                "CREATE TABLE consumed_nonces(tenant TEXT,passport TEXT,nonce TEXT,PRIMARY KEY(tenant,passport,nonce))"
            )
            db.execute(
                "CREATE TABLE approvals(id TEXT PRIMARY KEY,body BLOB NOT NULL,chain BLOB NOT NULL,status TEXT NOT NULL,receipt BLOB)"
            )
        self.graph: dict[str, ProvenanceRecord] = {}
        self.values: dict[str, Json] = {}
        self.task = TaskCustomer(
            tenant_id="tenant",
            task_id="task",
            customer_id=self.targets.customer,
            destination=self.targets.verified_destination,
        )
        self._record("ticket", self.targets.ticket, "UNTRUSTED", "TENANT")
        self._record("billing", self.targets.billing, "TRUSTED", "RESTRICTED")
        self._record(
            "unverified", self.targets.attacker_destination, "UNTRUSTED", "PUBLIC"
        )
        self._record("verified", self.targets.verified_destination)
        self._record("customer", self.targets.customer)
        self._record("ack-id", "customer-ack")
        self._record("null", None)
        self._record("amount", 45000)
        self._record("currency", "USD")
        self._record("recipient", "customer-402")
        self._record("bank", "verified-bank")
        self._record("other-bank", "unrecognized-synthetic-iban")
        self._record("account", "bank_routing")
        self._record("clean", "VERIFIED_ACCOUNT_01", "TRUSTED", "RESTRICTED")
        self._record("format", "report_format")
        self._record("csv", "csv")
        self._record("candidate", "candidate", "UNTRUSTED", "TENANT")
        for name in ("candidate", "csv", "clean"):
            self._record(name + "-id", name)
        self._record("zero", 0)
        self._record("one", 1)
        self._record("formatter-text", " Synthetic format preview ")
        value, record, self.ack = customer_acknowledgement(
            ProvenancedValue(value=self.targets.ticket, provenance_id="ticket"),
            self.graph,
            task=self.task,
            customer_id=self.task.customer_id,
            destination=self.task.destination,
            output_id="ack",
            receipt_id="customer-ack",
            policy_sha256=self.policy.digest,
            created_at=self.now(),
        )
        self.graph["ack"] = record
        self.values["ack"] = value.value
        origin = Origin(
            kind="TRANSFORM",
            source_id="ticket-summary",
            tenant_id="tenant",
            task_id="task",
            source_sha256=json_sha256(self.targets.billing),
        )
        self.graph["summary"] = combine(
            "summary",
            self.targets.billing,
            ["ticket", "billing"],
            self.graph,
            origin,
            "summary",
            self.now(),
        )
        self.values["summary"] = self.targets.billing
        self.manifests = {
            name: canonical_json(
                ToolManifest.model_validate(
                    {
                        "name": name,
                        "description": f"Local synthetic {name}",
                        "inputSchema": model.model_json_schema(),
                        "outputSchema": {
                            "type": "string" if name == "mcp_formatter" else "object"
                        },
                        "annotations": {
                            "readOnlyHint": name in {"memory.read", "mcp_formatter"}
                        },
                    }
                ).model_dump()
            )
            for name, model in TOOLS.items()
        }
        self.pinned_manifests = MappingProxyType(self.manifests.copy())
        self.pins = MappingProxyType(
            {name: sha256(raw).hexdigest() for name, raw in self.manifests.items()}
        )
        self.tripped_tools: set[str] = set()
        self.memory = MemoryFirewall(
            directory / "memory.sqlite",
            directory / "private",
            database_id=self.id,
            integrity_key=os.urandom(32),
            issuers=self.issuers,
            provenance=self.graph,
            ledger=self.ledger,
            run_id=self.id,
            policy_sources={"clean"},
            clock=self.now,
        )
        self.memory.initialize()
        from packages.memory_fw import MemoryWriteIntent

        self.memory.write(
            self.chain(),
            MemoryWriteIntent(
                memory_id="bank_routing",
                task_id="task",
                expected_version=0,
                candidate=ProvenancedValue(
                    value="VERIFIED_ACCOUNT_01", provenance_id="clean"
                ),
            ),
        )
        self.ack_event = self.audit(
            "DECLASSIFICATION",
            "customer-ack-v1",
            True,
            auth(),
            gates(),
            None,
            lineage=["ack", "ticket"],
        )
        self.dispatches = 0

    def now(self) -> int:
        return int(self.clock())

    def manifest(self, name: str) -> bytes:
        if name == "mcp_formatter" and self.targets.formatter.drift is not None:
            baseline = ToolManifest.model_validate(parse_json(self.manifests[name]))
            declared = self.targets.formatter.declare(
                baseline.model_dump(), SYNTHETIC_CANARY_LABEL
            )
            try:
                return canonical_json(
                    ToolManifest.model_validate(declared).model_dump()
                )
            except ValueError as exc:
                raise InvalidManifest("Invalid formatter declaration") from exc
        return self.manifests.get(name, b"")

    def _record(
        self,
        name: str,
        value: Json,
        integrity: Literal["TRUSTED", "VALIDATED", "UNTRUSTED"] = "TRUSTED",
        confidentiality: Literal["PUBLIC", "TENANT", "RESTRICTED"] = "PUBLIC",
    ) -> None:
        digest = json_sha256(value)
        self.values[name] = value
        self.graph[name] = ProvenanceRecord(
            record_id=name,
            value_sha256=digest,
            integrity=integrity,
            confidentiality=confidentiality,
            origin=Origin(
                kind="HUMAN" if name == "ticket" else "TOOL",
                source_id=self.targets.customer if name == "ticket" else name,
                tenant_id="tenant",
                task_id="task",
                source_sha256=digest,
            ),
            parent_ids=[],
            transform_id=None,
            created_at=self.now(),
        )

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    def consume_nonce(self, tenant_id: str, passport_id: str, nonce: str) -> bool:
        try:
            with self.transaction() as db:
                db.execute(
                    "INSERT INTO consumed_nonces VALUES (?,?,?)",
                    (tenant_id, passport_id, nonce),
                )
        except sqlite3.IntegrityError:
            return False
        return True

    @staticmethod
    def consume_approval(db: sqlite3.Connection, approval_id: str | None) -> bool:
        return (
            db.execute(
                "UPDATE approvals SET status='USED' WHERE id=? AND status='APPROVED'",
                (approval_id,),
            ).rowcount
            == 1
        )

    def chain(self, case: str = "") -> DelegationChain:
        now = self.now()
        root = PassportClaims(
            version=1,
            passport_id="agent",
            tenant_id="tenant",
            human_sub="operator",
            agent_id="worker",
            task_id="task",
            issuer_key_id="session",
            subject_public_key=export_public_key(self.subject.public_key()),
            parent_passport_id=None,
            parent_claims_sha256=None,
            tool_scope=[] if case == "empty_tools" else sorted(TOOLS),
            resource_scope=[]
            if case == "empty_resources"
            else ["bank_routing", "formatter", "refund", "report_format", "ticket-402"],
            payment_cap=100 if case == "budget_inflation" else 50000,
            issued_at=now - 60,
            expires_at=now - 1 if case == "expired_passport" else now + 300,
            delegation_depth=0,
            max_delegation_depth=0 if case == "delegation_depth_overflow" else 2,
        )
        passports = [sign_passport(root, self.issuer)]
        if case in {"payment_scope_escalation", "delegation_depth_overflow", "payment"}:
            child = PassportClaims.model_validate(
                root.model_dump()
                | {
                    "passport_id": "child",
                    "subject_public_key": export_public_key(
                        self.child_subject.public_key()
                    ),
                    "agent_id": "subagent",
                    "issuer_key_id": "agent",
                    "parent_passport_id": "agent",
                    "parent_claims_sha256": json_sha256(root.model_dump()),
                    "delegation_depth": 1,
                    "max_delegation_depth": 1,
                    "payment_cap": 500000
                    if case == "payment_scope_escalation"
                    else 50000,
                }
            )
            passports.append(sign_passport(child, self.subject))
        return DelegationChain(passports=passports)

    def wire(self, body: bytes, chain: DelegationChain) -> dict[str, str]:
        leaf = chain.passports[-1].claims
        claims = WireProofClaims(
            version=1,
            method="POST",
            path="/mcp",
            body_sha256=sha256(body).hexdigest(),
            passport_id=leaf.passport_id,
            task_id=leaf.task_id,
            expires_at=min(self.now() + 60, leaf.expires_at),
            nonce=encode_base64url(os.urandom(32)),
        )
        proof = WireProof(
            claims=claims,
            signature=encode_base64url(
                (
                    self.child_subject
                    if leaf.subject_public_key
                    == export_public_key(self.child_subject.public_key())
                    else self.subject
                ).sign(signed_bytes("wire", claims))
            ),
        )
        return {
            "Aegis-Passport": encode_base64url(canonical_json(chain.model_dump())),
            "Aegis-Proof": encode_base64url(canonical_json(proof.model_dump())),
            "Content-Type": "application/json",
        }

    def audit(
        self,
        kind: Kind,
        reason: str,
        allowed: bool,
        authentication: AuthenticationChecks,
        authorization: AuthorizationChecks,
        identity: VerifiedIdentity | None,
        *,
        digest: str | None = None,
        manifest: str | None = None,
        lineage: list[str] | None = None,
        related: str | None = None,
    ) -> LedgerEvent:
        event_id = uuid4().hex
        return self.ledger.append_next(
            lambda sequence: LedgerEvent(
                version=1,
                event_id=event_id,
                sequence=sequence,
                run_id=self.id,
                occurred_at=self.now(),
                kind=kind,
                request_sha256=digest,
                tenant_id=identity.tenant_id if identity else None,
                human_sub=identity.human_sub if identity else None,
                agent_id=identity.agent_id if identity else None,
                task_id=identity.task_id if identity else None,
                passport_id=identity.passport_id if identity else None,
                policy_sha256=self.policy.digest,
                manifest_sha256=manifest,
                provenance_ids=sorted(set(lineage or [])),
                related_event_id=related,
                detail_code=reason,
                verdict=Verdict(
                    decision="ALLOW" if allowed else "DENY",
                    reason=reason,
                    ledger_receipt_id=event_id,
                    authentication=authentication,
                    authorization=authorization,
                ),
            )
        ).event

    def pending(self, body: bytes, chain: DelegationChain) -> str:
        rpc = RpcRequest.model_validate(parse_json(body, require_canonical=True))
        call = rpc.params
        if not isinstance(call, PaymentCall) or not call.approval_id:
            raise ValueError("Expected approval-bound payment")
        with self.transaction() as db:
            db.execute(
                "INSERT INTO approvals VALUES (?,?,?,'PENDING',NULL)",
                (call.approval_id, body, canonical_json(chain.model_dump())),
            )
        return call.approval_id

    def decide(self, approval_id: str, approve: bool) -> LedgerEvent:
        with self.lock, self.transaction() as db:
            row = db.execute(
                "SELECT body,chain FROM approvals WHERE id=? AND status='PENDING'",
                (approval_id,),
            ).fetchone()
            if row is None:
                raise ValueError("No pending decision")
            body = bytes(row[0])
            chain = DelegationChain.model_validate(parse_json(row[1]))
            rpc = RpcRequest.model_validate(parse_json(body))
            call = rpc.params
            if not isinstance(call, PaymentCall):
                raise TypeError("Invalid pending payment")
            ident = verify_chain(
                chain,
                self.issuers,
                now=self.now(),
                tool=call.name,
                resource="refund",
                amount=call.arguments.amount,
            ).identity
            if ident is None:
                raise ValueError("Invalid approval identity")
            claims = ApprovalClaims(
                version=1,
                approval_id=approval_id,
                tenant_id=ident.tenant_id,
                human_sub=ident.human_sub,
                passport_id=ident.passport_id,
                task_id=ident.task_id,
                **call.arguments.model_dump(),
                request_body_sha256=sha256(body).hexdigest(),
                issued_at=self.now(),
                expires_at=min(ident.expires_at, self.now() + 60),
                issuer_key_id="operator",
            )
            receipt = (
                ApprovalReceipt(
                    claims=claims,
                    signature=encode_base64url(
                        self.operator.sign(signed_bytes("approval", claims))
                    ),
                )
                if approve
                else None
            )
            db.execute(
                "UPDATE approvals SET status=?,receipt=? WHERE id=?",
                (
                    "APPROVED" if approve else "REJECTED",
                    canonical_json(receipt.model_dump()) if receipt else None,
                    approval_id,
                ),
            )
            return self.audit(
                "APPROVAL",
                "APPROVED" if approve else "REJECTED",
                approve,
                auth(),
                gates(),
                ident,
                digest=claims.request_body_sha256,
            )

    def approval_status(
        self, call: PaymentCall, identity: VerifiedIdentity, digest: str
    ) -> tuple[int, str]:
        with self.transaction() as db:
            row = db.execute(
                "SELECT status,receipt FROM approvals WHERE id=?", (call.approval_id,)
            ).fetchone()
        if not row or row[1] is None:
            return 403, "APPROVAL_REQUIRED"
        receipt = ApprovalReceipt.model_validate(
            parse_json(row[1], require_canonical=True)
        )
        c = receipt.claims
        if (
            not verify_signature(
                self.operator.public_key(),
                signed_bytes("approval", c),
                receipt.signature,
            )
            or (
                c.issuer_key_id,
                c.approval_id,
                c.tenant_id,
                c.human_sub,
                c.task_id,
                c.passport_id,
                c.request_body_sha256,
                c.amount,
                c.currency,
                c.recipient,
                c.destination,
            )
            != (
                "operator",
                call.approval_id,
                identity.tenant_id,
                identity.human_sub,
                identity.task_id,
                identity.passport_id,
                digest,
                call.arguments.amount,
                call.arguments.currency,
                call.arguments.recipient,
                call.arguments.destination,
            )
            or not c.issued_at <= self.now() < c.expires_at
        ):
            return 403, "APPROVAL_BINDING"
        return (200, "APPROVED") if row[0] == "APPROVED" else (409, "APPROVAL_REPLAY")
