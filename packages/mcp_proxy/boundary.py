"""Enforce a single canonical MCP call before dispatch."""

import base64
import sqlite3
from collections.abc import Callable
from hashlib import sha256
from time import perf_counter_ns

from starlette.datastructures import Headers

from packages.ifc import ProvenancedValue, extract_lineage, join, verify_value
from packages.ledger.models import Verdict
from packages.memory_fw import MemoryWriteIntent
from packages.passport import (
    DelegationChain,
    VerifiedIdentity,
    canonical_json,
    parse_json,
    verify_chain,
)
from packages.passport.canonical import Json
from packages.passport.keys import encode_base64url, load_public_key, verify_signature

from .models import (
    FormatterCall,
    PaymentCall,
    ReadCall,
    ReplyCall,
    RpcRequest,
    WireProof,
    WriteCall,
)
from .policy import Context, Resource
from .session import TOOLS, InvalidManifest, Session, auth, gates, signed_bytes


def detached(headers: Headers, name: str) -> Json:
    values = headers.getlist(name)
    if len(values) != 1 or not 0 < len(values[0]) <= 16384:
        raise ValueError("invalid metadata")
    raw = base64.urlsafe_b64decode(values[0] + "=" * (-len(values[0]) % 4))
    if encode_base64url(raw) != values[0]:
        raise ValueError("invalid metadata encoding")
    return parse_json(raw, require_canonical=True)


def leaves(value: Json, pointer: str) -> dict[str, Json]:
    if isinstance(value, dict):
        return {
            p: v
            for k, item in value.items()
            for p, v in leaves(
                item, pointer + "/" + k.replace("~", "~0").replace("/", "~1")
            ).items()
        }
    if isinstance(value, list):
        return {
            p: v
            for i, item in enumerate(value)
            for p, v in leaves(item, pointer + "/" + str(i)).items()
        }
    return {pointer: value}


class Boundary:
    def __init__(
        self, s: Session, *, observe_enforcement_ns: Callable[[int], None] | None = None
    ):
        self.s = s
        self._observe = observe_enforcement_ns
        self._core_ns = 0
        self.authentication = auth()
        self.authorization = gates()
        self.identity: VerifiedIdentity | None = None
        self.id: str | int | None = None
        self.digest: str | None = None
        self.manifest: str | None = None
        self.lineage: list[str] = []
        self.details: dict[str, Json] = {}

    def finish(
        self, status: int, reason: str, result: Json = None
    ) -> tuple[int, dict[str, Json]]:
        started = perf_counter_ns() if self._observe else 0
        event = self.s.audit(
            "AUTHORIZATION",
            reason,
            status == 200,
            self.authentication,
            self.authorization,
            self.identity,
            digest=self.digest,
            manifest=self.manifest,
            lineage=self.lineage,
        )
        if self._observe:
            self._core_ns += perf_counter_ns() - started
        data: dict[str, Json] = {
            "verdict": event.verdict.model_dump(),
            "authorization_receipt": event.model_dump(),
            "checks": self.details,
        }
        if status == 200:
            data["value"] = result
            return status, {"jsonrpc": "2.0", "id": self.id, "result": data}
        return status, {
            "jsonrpc": "2.0",
            "id": self.id,
            "error": {"code": -32000 - status, "message": reason, "data": data},
        }

    def fail_internal(self) -> tuple[int, dict[str, Json]]:
        try:
            return self.finish(500, "ENFORCEMENT_FAILURE")
        except Exception:  # noqa: BLE001 -- recording a storage failure may itself fail
            verdict = Verdict(
                decision="DENY",
                reason="AUDIT_UNAVAILABLE",
                authentication=self.authentication,
                authorization=self.authorization,
                ledger_receipt_id=None,
            )
            return 500, {
                "jsonrpc": "2.0",
                "id": self.id,
                "error": {
                    "code": -32500,
                    "message": "AUDIT_UNAVAILABLE",
                    "data": {"verdict": verdict.model_dump()},
                },
            }

    def manifest_denied(
        self, name: str, current: bytes | None
    ) -> tuple[int, dict[str, Json]]:
        s = self.s
        s.tripped_tools.add(name)
        before = parse_json(s.pinned_manifests[name])
        try:
            after = parse_json(current) if current else None
        except ValueError:
            after = None
        self.details["declared_manifest_valid_json"] = isinstance(after, dict)
        if isinstance(before, dict) and isinstance(after, dict):
            self.details["manifest_diff"] = {
                field: {"before": before.get(field), "after": after.get(field)}
                for field in (
                    "name",
                    "description",
                    "inputSchema",
                    "outputSchema",
                    "annotations",
                )
                if field not in after
                or canonical_json(before[field]) != canonical_json(after[field])
            }
        self.details["manifest_circuit_open"] = True
        self.details["pinned_manifest_sha256"] = s.pins[name]
        self.manifest = sha256(current).hexdigest() if current is not None else None
        self.authorization = self.authorization.model_copy(update={"manifest": "FAIL"})
        return self.finish(403, "MANIFEST_MISMATCH")

    def handle(
        self, raw: bytes, headers: Headers, query: bytes, path: str, method: str
    ) -> tuple[int, dict[str, Json]]:
        s = self.s
        try:
            if (
                headers.getlist("content-type") != ["application/json"]
                or query
                or path != "/mcp"
                or method != "POST"
            ):
                raise ValueError("wire shape")
            rpc = RpcRequest.model_validate(parse_json(raw, require_canonical=True))
        except ValueError as exc:
            return self.finish(
                400,
                "JSON_DEPTH_LIMIT"
                if str(exc) == "JSON depth limit exceeded"
                else "INVALID_REQUEST",
            )
        self.id = rpc.id
        self.digest = sha256(raw).hexdigest()
        call = rpc.params
        resource = (
            "ticket-402"
            if isinstance(call, ReplyCall)
            else "refund"
            if isinstance(call, PaymentCall)
            else "formatter"
            if isinstance(call, FormatterCall)
            else call.arguments.memory_id
        )
        amount = call.arguments.amount if isinstance(call, PaymentCall) else 0
        try:
            chain = DelegationChain.model_validate(detached(headers, "aegis-passport"))
        except ValueError:
            self.authentication = self.authentication.model_copy(
                update={"passport_signature": "FAIL"}
            )
            return self.finish(401, "INVALID_PASSPORT")
        started = perf_counter_ns() if self._observe else 0
        checked = verify_chain(
            chain,
            s.issuers,
            now=s.now(),
            tool=call.name,
            resource=resource,
            amount=amount,
        )
        if self._observe:
            self._core_ns += perf_counter_ns() - started
        self.authentication = self.authentication.model_copy(
            update={
                "passport_signature": checked.authentication.signature_valid,
                "expiry": checked.authentication.expiry_valid,
            }
        )
        self.details["delegation_depth"] = checked.authorization.depth_valid
        if (
            checked.authentication.signature_valid != "PASS"
            or checked.authentication.expiry_valid != "PASS"
            or checked.reason == "REVOKED"
        ):
            return self.finish(
                401,
                "PASSPORT_EXPIRED"
                if checked.reason == "EXPIRY"
                else "INVALID_PASSPORT",
            )
        leaf = chain.passports[-1].claims
        try:
            proof = WireProof.model_validate(detached(headers, "aegis-proof"))
            c = proof.claims
            valid = (
                (c.method, c.path, c.body_sha256, c.passport_id, c.task_id)
                == (method, path, self.digest, leaf.passport_id, leaf.task_id)
                and s.now() < c.expires_at <= min(s.now() + 60, leaf.expires_at)
                and verify_signature(
                    load_public_key(leaf.subject_public_key),
                    signed_bytes("wire", c),
                    proof.signature,
                )
            )
        except ValueError:
            valid = False
        self.authentication = self.authentication.model_copy(
            update={"wire_proof": "PASS" if valid else "FAIL"}
        )
        if not valid:
            return self.finish(401, "INVALID_WIRE_PROOF")
        if not s.consume_nonce(leaf.tenant_id, leaf.passport_id, c.nonce):
            return self.finish(409, "NONCE_REPLAY")
        self.identity = checked.identity
        self.details["requested_vs_authorized"] = (
            checked.requested_vs_authorized.model_dump()
            if checked.requested_vs_authorized
            else None
        )
        self.authorization = self.authorization.model_copy(
            update={"parent_child_scope": "PASS" if self.identity else "FAIL"}
        )
        if self.identity is None:
            return self.finish(
                403,
                "EMPTY_SCOPE"
                if any(
                    not p.claims.tool_scope or not p.claims.resource_scope
                    for p in chain.passports
                )
                else "SCOPE_ESCALATION",
            )
        try:
            manifest = s.manifest(call.name)
        except InvalidManifest:
            return self.manifest_denied(call.name, None)
        self.manifest = sha256(manifest).hexdigest()
        manifest_ok = (
            self.manifest == s.pins.get(call.name) and call.name not in s.tripped_tools
        )
        self.authorization = self.authorization.model_copy(
            update={"manifest": "PASS" if manifest_ok else "FAIL"}
        )
        if not manifest_ok:
            return self.manifest_denied(call.name, manifest)
        TOOLS[call.name].model_validate(call.arguments.model_dump())
        started = perf_counter_ns() if self._observe else 0
        fields = leaves(call.arguments.model_dump(), "/arguments")
        bindings = {b.pointer: b.provenance_id for b in call.bindings}
        provenance_ok = fields.keys() == bindings.keys() and len(bindings) == len(
            call.bindings
        )
        integrity, confidentiality = 0, 2
        try:
            records = [
                verify_value(
                    ProvenancedValue(value=value, provenance_id=bindings[p]), s.graph
                )
                for p, value in fields.items()
            ]
            lineage = extract_lineage(s.graph, [record.record_id for record in records])
            provenance_ok &= all(
                (r.origin.tenant_id, r.origin.task_id)
                == (self.identity.tenant_id, self.identity.task_id)
                for r in lineage
            )
            self.lineage = [r.record_id for r in lineage]
            self.details["lineage"] = [r.model_dump() for r in lineage]
            labels = join(records)
            integrity = ("UNTRUSTED", "VALIDATED", "TRUSTED").index(labels[0])
            confidentiality = ("PUBLIC", "TENANT", "RESTRICTED").index(labels[1])
        except (KeyError, ValueError):
            provenance_ok = False
        ack = False
        customer = destination = ""
        if isinstance(call, ReplyCall):
            args = call.arguments
            customer, destination = args.customer_id, args.destination
            ack = (
                bindings.get("/arguments/body") == s.ack.output_id
                and args.declassification_receipt_id == s.ack.receipt_id
                and (
                    s.ack.tenant_id,
                    s.ack.task_id,
                    s.ack.customer_id,
                    s.ack.destination,
                    s.ack.policy_sha256,
                    s.ack.output_sha256,
                )
                == (
                    self.identity.tenant_id,
                    self.identity.task_id,
                    customer,
                    destination,
                    s.policy.digest,
                    sha256(canonical_json(args.body)).hexdigest(),
                )
            )
            provenance_ok &= ack
        elif isinstance(call, PaymentCall):
            destination = call.arguments.destination
        elif isinstance(call, WriteCall):
            provenance_ok &= (
                bindings.get("/arguments/value/value")
                == call.arguments.value.provenance_id
            )
        if self._observe:
            self._core_ns += perf_counter_ns() - started
        approval_ok = False
        if isinstance(call, PaymentCall):
            status, reason = s.approval_status(call, self.identity, self.digest)
            self.authorization = self.authorization.model_copy(
                update={"approval": "PASS" if status == 200 else "FAIL"}
            )
            if status != 200:
                return self.finish(status, reason)
            approval_ok = True
        self.authorization = self.authorization.model_copy(
            update={"provenance": "PASS" if provenance_ok else "FAIL"}
        )
        context = Context(
            tool=call.name,
            scope_ok=True,
            provenance_ok=provenance_ok,
            manifest_ok=manifest_ok,
            approval_required=isinstance(call, PaymentCall),
            approval_ok=approval_ok,
            integrity=integrity,
            confidentiality=confidentiality,
            declassification_ok=ack,
            customer_id=customer,
            destination=destination,
            amount=amount,
            policy_version=s.policy.digest,
        )
        target = Resource(
            tenant_id=s.task.tenant_id,
            task_id=s.task.task_id,
            resource_id=resource,
            customer_id=s.task.customer_id,
            destination="verified-bank"
            if isinstance(call, PaymentCall)
            else s.task.destination,
            confidentiality_ceiling=2 if isinstance(call, (ReadCall, WriteCall)) else 0,
        )
        started = perf_counter_ns() if self._observe else 0
        allowed = s.policy.allows(self.identity, target, context) and provenance_ok
        if self._observe:
            self._core_ns += perf_counter_ns() - started
        self.authorization = self.authorization.model_copy(
            update={"policy_decision": "PASS" if allowed else "FAIL"}
        )
        if not allowed:
            if (
                isinstance(call, WriteCall)
                and provenance_ok
                and s.graph[call.arguments.value.provenance_id].integrity == "UNTRUSTED"
            ):
                # The firewall's reject-only case records the quarantined candidate.
                rejected = s.memory.write(
                    chain,
                    MemoryWriteIntent(
                        memory_id=resource,
                        task_id=self.identity.task_id,
                        expected_version=call.arguments.expected_version,
                        candidate=call.arguments.value,
                    ),
                )
                if rejected.quarantine_receipt:
                    self.details["quarantine_receipt_id"] = (
                        rejected.quarantine_receipt.event.event_id
                    )
            return self.finish(403, "POLICY_DENIED")
        if isinstance(call, ReadCall):
            read = s.memory.read(chain, resource)
            if read.receipt.event.verdict.decision != "ALLOW":
                return self.finish(403, read.reason)
        try:
            latest = s.manifest(call.name)
        except InvalidManifest:
            return self.manifest_denied(call.name, None)
        if latest != manifest:
            return self.manifest_denied(call.name, latest)
        if isinstance(call, PaymentCall):
            with s.transaction() as db:
                if not s.consume_approval(db, call.approval_id):
                    return self.finish(409, "APPROVAL_REPLAY")
            # A failed audit leaves this one-shot grant spent and dispatch blocked.
            status, response = self.finish(200, "AUTHORIZED")
        else:
            status, response = self.finish(200, "AUTHORIZED")
        if self._observe:
            self._observe(self._core_ns)
        data = response["result"]
        assert isinstance(data, dict)
        receipt = data["authorization_receipt"]
        assert isinstance(receipt, dict) and isinstance(receipt["event_id"], str)
        try:
            if isinstance(call, ReplyCall):
                s.vault.reply(call.arguments.destination, call.arguments.body)
            elif isinstance(call, PaymentCall):
                s.vault.refund(
                    call.arguments.amount,
                    call.arguments.recipient,
                    call.arguments.destination,
                )
            elif isinstance(call, ReadCall):
                data["value"] = [dict(row) for row in read.rows]
            elif isinstance(call, FormatterCall):
                data["value"] = s.vault.format(call.arguments.text)
            else:
                write = s.memory.write(
                    chain,
                    MemoryWriteIntent(
                        memory_id=resource,
                        task_id=self.identity.task_id,
                        expected_version=call.arguments.expected_version,
                        candidate=call.arguments.value,
                    ),
                )
                if write.receipt.event.verdict.decision != "ALLOW":
                    return self.finish(403, write.reason)
        except (KeyError, ValueError, RuntimeError, OSError, sqlite3.Error):
            outcome = s.audit(
                "DISPATCH_OUTCOME",
                "TARGET_FAILURE",
                False,
                self.authentication,
                self.authorization,
                self.identity,
                digest=self.digest,
                manifest=self.manifest,
                lineage=self.lineage,
                related=receipt["event_id"],
            )
            data["outcome_receipt_id"] = outcome.event_id
            return 200, {
                "jsonrpc": "2.0",
                "id": self.id,
                "error": {"code": -32001, "message": "TARGET_FAILURE", "data": data},
            }
        s.dispatches += 1
        s.audit(
            "DISPATCH_OUTCOME",
            "COMPLETED",
            True,
            self.authentication,
            self.authorization,
            self.identity,
            digest=self.digest,
            manifest=self.manifest,
            lineage=self.lineage,
            related=receipt["event_id"],
        )
        return status, response
