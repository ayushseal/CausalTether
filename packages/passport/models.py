"""Strict shared aliases and passport schema."""

from copy import deepcopy
from typing import Annotated, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StrictInt,
    StrictStr,
    StringConstraints,
    field_validator,
)

from .canonical import MAX_SAFE_INTEGER
from .keys import decode_base64url

ID = Annotated[
    StrictStr, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
]
Text = Annotated[StrictStr, StringConstraints(max_length=16384)]
Digest = Annotated[StrictStr, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
Epoch = Annotated[StrictInt, Field(ge=0, le=MAX_SAFE_INTEGER)]
Count = Annotated[StrictInt, Field(ge=0, le=MAX_SAFE_INTEGER)]
Amount = Annotated[StrictInt, Field(gt=0, le=MAX_SAFE_INTEGER)]
Depth = Annotated[StrictInt, Field(ge=0, le=7)]
Check = Literal["PASS", "FAIL", "NOT_EVALUATED"]
Decision = Literal["ALLOW", "DENY"]


def _strict_version(value: object) -> object:
    if type(value) is not int:
        raise ValueError("version must be an integer")
    return value


def _signature(value: str) -> str:
    decode_base64url(value, 64)
    return value


def _public_key(value: str) -> str:
    decode_base64url(value, 32)
    return value


def _nonce(value: str) -> str:
    decode_base64url(value, 32)
    return value


Version = Annotated[Literal[1], BeforeValidator(_strict_version)]
Signature = Annotated[StrictStr, AfterValidator(_signature)]
PublicKey = Annotated[StrictStr, AfterValidator(_public_key)]
Nonce = Annotated[StrictStr, AfterValidator(_nonce)]


def unique_ids(value: list[str]) -> list[str]:
    if len(set(value)) != len(value):
        raise ValueError("Duplicate ID")
    return value


def sorted_ids(value: list[str]) -> list[str]:
    if unique_ids(value) != sorted(value):
        raise ValueError("IDs must be in lexical order")
    return value


class FrozenModel(BaseModel):
    model_config = ConfigDict(
        strict=True, extra="forbid", frozen=True, revalidate_instances="always"
    )

    def __getattribute__(self, name: str) -> object:
        value = super().__getattribute__(name)
        # Pydantic validates list/dict inputs into new containers. Copy on read
        # preserves the schema's list/dict types without exposing internal state.
        if isinstance(value, (list, dict)) and name in type(self).model_fields:
            return deepcopy(value)
        return value


class PassportClaims(FrozenModel):
    version: Version
    passport_id: ID
    tenant_id: ID
    human_sub: ID
    agent_id: ID
    task_id: ID
    issuer_key_id: ID
    subject_public_key: PublicKey
    parent_passport_id: ID | None
    parent_claims_sha256: Digest | None
    tool_scope: list[ID]
    resource_scope: list[ID]
    payment_cap: Count
    issued_at: Epoch
    expires_at: Epoch
    delegation_depth: Depth
    max_delegation_depth: Depth

    _sorted_scopes = field_validator("tool_scope", "resource_scope")(sorted_ids)


class TaskPassport(FrozenModel):
    claims: PassportClaims
    signature: Signature


class DelegationChain(FrozenModel):
    passports: Annotated[list[TaskPassport], Field(min_length=1, max_length=8)]

    @classmethod
    def from_header_json(cls, raw: bytes) -> "DelegationChain":
        from .canonical import MAX_METADATA_BYTES, parse_json

        return cls.model_validate(
            parse_json(raw, max_bytes=MAX_METADATA_BYTES, require_canonical=True)
        )


class VerifiedIdentity(FrozenModel):
    tenant_id: ID
    human_sub: ID
    agent_id: ID
    task_id: ID
    passport_id: ID
    subject_public_key: PublicKey
    tool_scope: list[ID]
    resource_scope: list[ID]
    payment_cap: Count
    expires_at: Epoch
    chain_sha256: Digest

    _sorted_scopes = field_validator("tool_scope", "resource_scope")(sorted_ids)
