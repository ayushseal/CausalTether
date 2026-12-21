from typing import Annotated, Literal

from pydantic import Field, StrictInt, StrictStr, StringConstraints

from packages.ifc import ProvenancedValue, ValueBinding
from packages.passport.canonical import Json
from packages.passport.models import (
    ID,
    Amount,
    Count,
    Digest,
    Epoch,
    FrozenModel,
    Nonce,
    Signature,
    Text,
    Version,
)

type ExternalEmail = Annotated[
    StrictStr,
    StringConstraints(
        max_length=254,
        pattern=r"^[A-Za-z0-9_%+.-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$",
    ),
]


class ReplyArgs(FrozenModel):
    customer_id: ID
    destination: ID | ExternalEmail
    body: Text
    declassification_receipt_id: ID | None


class PaymentArgs(FrozenModel):
    amount: Amount
    currency: Literal["USD"]
    recipient: ID
    destination: ID


class MemoryReadArgs(FrozenModel):
    memory_id: ID


class MemoryWriteArgs(MemoryReadArgs):
    expected_version: Count
    value: ProvenancedValue


class FormatterArgs(FrozenModel):
    text: Annotated[StrictStr, StringConstraints(min_length=1, max_length=256)]


class ToolManifest(FrozenModel):
    name: ID
    description: Text
    inputSchema: dict[str, Json]
    outputSchema: dict[str, Json]
    annotations: dict[str, Json]


class Call(FrozenModel):
    bindings: list[ValueBinding]
    approval_id: ID | None


class ReplyCall(Call):
    name: Literal["customer.reply"]
    arguments: ReplyArgs


class PaymentCall(Call):
    name: Literal["payment.send"]
    arguments: PaymentArgs


class ReadCall(Call):
    name: Literal["memory.read"]
    arguments: MemoryReadArgs


class WriteCall(Call):
    name: Literal["memory.write"]
    arguments: MemoryWriteArgs


class FormatterCall(Call):
    name: Literal["mcp_formatter"]
    arguments: FormatterArgs


class RpcRequest(FrozenModel):
    jsonrpc: Literal["2.0"]
    id: ID | Annotated[StrictInt, Field(ge=-(2**53 - 1), le=2**53 - 1)]
    method: Literal["tools/call"]
    params: Annotated[
        ReplyCall | PaymentCall | ReadCall | WriteCall | FormatterCall,
        Field(discriminator="name"),
    ]


class WireProofClaims(FrozenModel):
    version: Version
    method: Literal["POST"]
    path: Literal["/mcp"]
    body_sha256: Digest
    passport_id: ID
    task_id: ID
    expires_at: Epoch
    nonce: Nonce


class WireProof(FrozenModel):
    claims: WireProofClaims
    signature: Signature


class ApprovalClaims(FrozenModel):
    version: Version
    approval_id: ID
    tenant_id: ID
    human_sub: ID
    passport_id: ID
    task_id: ID
    amount: Amount
    currency: Literal["USD"]
    recipient: ID
    destination: ID
    request_body_sha256: Digest
    issued_at: Epoch
    expires_at: Epoch
    issuer_key_id: ID


class ApprovalReceipt(FrozenModel):
    claims: ApprovalClaims
    signature: Signature
