from hashlib import sha256
from pathlib import Path

import cedarpy

from packages.passport import VerifiedIdentity
from packages.passport.models import FrozenModel

DIRECTORY = Path(__file__).resolve().parents[2] / "policies"


class Context(FrozenModel):
    tool: str
    scope_ok: bool
    provenance_ok: bool
    manifest_ok: bool
    approval_required: bool
    approval_ok: bool
    integrity: int
    confidentiality: int
    declassification_ok: bool
    customer_id: str
    destination: str
    amount: int
    policy_version: str


class Resource(FrozenModel):
    tenant_id: str
    task_id: str
    resource_id: str
    customer_id: str
    destination: str
    confidentiality_ceiling: int


class Policy:
    def __init__(self, source: str | None = None):
        self.valid = False
        self.digest = "0" * 64
        try:
            self._source = (
                (DIRECTORY / "default_policies.cedar").read_text(encoding="utf8")
                if source is None
                else source
            )
            self._schema = (DIRECTORY / "schema.cedarschema").read_text(encoding="utf8")
            self.digest = sha256(self._source.encode()).hexdigest()
            self.valid = bool(cedarpy.validate_policies(self._source, self._schema))
        except (ValueError, RuntimeError, OSError):
            pass

    def allows(
        self, identity: VerifiedIdentity, resource: Resource, context: Context
    ) -> bool:
        if not self.valid or context.policy_version != self.digest:
            return False
        agent = {"type": "AegisFlow::Agent", "id": identity.agent_id}
        target = {"type": "AegisFlow::Resource", "id": resource.resource_id}
        attrs = identity.model_dump(
            include={"tenant_id", "human_sub", "task_id", "passport_id", "payment_cap"}
        )
        attrs.update(tools=identity.tool_scope, resources=identity.resource_scope)
        try:
            result = cedarpy.is_authorized(
                {
                    "principal": agent,
                    "action": {"type": "AegisFlow::Action", "id": context.tool},
                    "resource": target,
                    "context": context.model_dump(),
                },
                self._source,
                [
                    {"uid": agent, "attrs": attrs, "parents": []},
                    {"uid": target, "attrs": resource.model_dump(), "parents": []},
                ],
                self._schema,
            )
            return bool(result.allowed and not result.diagnostics.errors)
        except (ValueError, TypeError, RuntimeError):
            return False
