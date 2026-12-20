# Stage 2 · Plan

Status: planning contract only; no application implementation in this stage.
Inputs: [engineering contract](../AGENTS.md), [threat model](threat-model.md),
[Stage 1](lifecycle/01-understand.md). Those documents remain authoritative.
The numbered scenario narratives below are Stage 2 definitions: Stage 1 defines
the controls but does not assign scenario narratives. One lifecycle PR contains
these planning and Codex instruction artifacts; later implementation is separate.

## 1. Package boundaries

| Owner | Owns and exposes | Allowed internal dependencies / exclusions |
| --- | --- | --- |
| `packages/passport` (TCB) | Strict passport/delegation models, trusted issuer registry, Ed25519 verification, verified identity, attenuation checks | No other package. Never accepts identity from arguments; private keys remain process-only. Owns shared bounded parsing/JCS primitives used by signed artifacts. |
| `packages/ifc` (TCB) | Value-level provenance DAG, joins, sink checks, deterministic customer acknowledgement transformation | `passport`; no persistence, dispatch, policy mutation, or arbitrary text declassification. |
| `packages/ledger` (TCB) | Verdict/event models, serialized append, receipt chain/signatures, checkpoints, streaming evidence export and offline CLI verifier | `passport`; no imports of proxy or memory. Accepts typed sanitized events, never tool credentials. |
| `packages/memory_fw` (TCB) | Tenant-scoped memory models/repository, write reconciliation, quarantine, external manifest/snapshot verification and recovery | `passport`, `ifc`, `ledger`; no direct tool dispatch; no policy engine. Requires a verified identity and proxy-issued authorization context. |
| `packages/mcp_proxy` (TCB) | FastAPI boundary, strict method schemas, wire proof/replay checks, Cedar adapter, approvals, full manifest pinning, orchestration, vault, experiment process | `passport`, `ifc`, `memory_fw`, `ledger`; may invoke `mock_targets` through a typed adapter. Sole credential holder and dispatch authority. |
| `packages/mock_targets` | Deterministic local customer-reply and payment effects; fixture tool manifests | No TCB imports; receives only sanitized business arguments. No real network, shell, credential store, or host-file reading. Vault credentials are checked inside the proxy adapter and never forwarded to mock targets. |
| `packages/eval_harness` | Scenario fixtures, fixed clock/seed, black-box assertions, offline benchmark and memory measurement | Public TCB interfaces and mock observation interfaces. Cannot set trusted booleans or bypass the HTTP boundary in scenario tests; unit tests may use explicit test doubles. |
| `ui/` | Three-panel viewer, synthetic invocation editor, evidence downloads, isolated experiment controls | HTTP API only, no Python imports, SQLite access, policy files, signing/HMAC keys, or vault credentials. Trusted approval operator authentication is separate from the agent UI/API. |

Dependency order is acyclic: passport → IFC/ledger → memory → proxy → harness/UI.
Arrows here mean build prerequisites, not Python import direction. Models live
with their owning package; no second model implementation in UI or harness.
Use Python 3.12+, strict Pydantic v2, FastAPI, established `cryptography` Ed25519
APIs, and local Cedar evaluation. Runtime and benchmarks make zero external LLM
or network calls. Bound request sizes, provenance nodes, evidence batches, and
SQLite cache; stream exports. Aggregate application/benchmark process RSS must
remain below 200 MB (browser excluded and measured separately).

## 2. Exact schema conventions

The following are normative Pydantic v2 field declarations in tabular notation,
not executable code. Every model uses `ConfigDict(strict=True, extra="forbid",
frozen=True)`. All fields are required, including nullable fields; an explicit
`= value` is the only default. Validate cross-field constraints after structural
validation. Frozen models do not make nested containers immutable: store defensive
copies and do not expose mutable internal lists/dicts. No unchecked `Any`, coercive
integers, implicit identity defaults, arbitrary datetime parsing, or float money.

| Alias | Exact Python/Pydantic type and constraint |
| --- | --- |
| `ID` | `Annotated[StrictStr, StringConstraints(pattern=r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$')]` |
| `Text` | `Annotated[StrictStr, StringConstraints(max_length=16384)]` |
| `Digest` | `Annotated[StrictStr, StringConstraints(pattern=r'^[0-9a-f]{64}$')]` (SHA-256 lowercase hex) |
| `Signature` | `StrictStr`; unpadded canonical base64url, exactly 64 decoded bytes |
| `PublicKey` | `StrictStr`; unpadded canonical base64url, exactly 32 decoded bytes |
| `Nonce` | `StrictStr`; unpadded canonical base64url, exactly 32 decoded random bytes |
| `Epoch` | `Annotated[StrictInt, Field(ge=0, le=9007199254740991)]`; UTC seconds |
| `Count` | `Annotated[StrictInt, Field(ge=0, le=9007199254740991)]` |
| `Amount` | `Annotated[StrictInt, Field(gt=0, le=9007199254740991)]`; USD minor units |
| `Json` | Recursive `None \| StrictBool \| StrictInt \| StrictStr \| list[Json] \| dict[StrictStr, Json]`; integers restricted to ±(2**53−1); floats excluded by this application profile |
| `Check` | `Literal["PASS", "FAIL", "NOT_EVALUATED"]` |
| `Integrity` | `Literal["UNTRUSTED", "VALIDATED", "TRUSTED"]` |
| `Confidentiality` | `Literal["PUBLIC", "TENANT", "RESTRICTED"]` |

All JSON containers, including detached metadata and evidence input, have depth
≤32 (root object depth 1), checked during bounded parsing before semantic reads.
Reject duplicate keys, invalid UTF-8, lone surrogates, non-finite numbers, and
oversized inputs. Initial limits: body 64 KiB, each metadata header 16 KiB,
delegation chain 8 links, provenance graph 1,024 nodes; evidence verifier streams
bounded records and refuses oversized individual events. Lists of IDs are unique;
set-like signed lists use lexical ordering, chain/event lists use causal order.
Canonicalization is RFC 8785 JCS, not `json.dumps(sort_keys=True)`.

## 3. Passports and multi-hop delegation (`passport`)

| Model | Fields |
| --- | --- |
| `PassportClaims` | `version: Literal[1]`; `passport_id: ID`; `tenant_id: ID`; `human_sub: ID`; `agent_id: ID`; `task_id: ID`; `issuer_key_id: ID`; `subject_public_key: PublicKey`; `parent_passport_id: ID \| None`; `parent_claims_sha256: Digest \| None`; `tool_scope: list[ID]`; `resource_scope: list[ID]`; `issued_at: Epoch`; `expires_at: Epoch`; `delegation_depth: Annotated[StrictInt, Field(ge=0, le=7)]`; `max_delegation_depth: Annotated[StrictInt, Field(ge=0, le=7)]` |
| `TaskPassport` | `claims: PassportClaims`; `signature: Signature` |
| `DelegationChain` | `passports: Annotated[list[TaskPassport], Field(min_length=1, max_length=8)]` (root to leaf) |
| `VerifiedIdentity` | `tenant_id: ID`; `human_sub: ID`; `agent_id: ID`; `task_id: ID`; `passport_id: ID`; `subject_public_key: PublicKey`; `tool_scope: list[ID]`; `resource_scope: list[ID]`; `expires_at: Epoch`; `chain_sha256: Digest` |

Sign JCS of `{"domain":"aegisflow.passport.v1","claims":<PassportClaims>}`.
Root issuer must resolve in the provisioned trusted public-key registry. Root
parent fields are null and depth is zero. Each child is signed by its parent's
subject key; its issuer ID is the parent's passport ID, its parent hash matches
JCS of the parent claims, and its depth is exactly parent depth + 1. Reject missing,
duplicate, reordered, cyclic, or truncated chains. Tenant, human and task remain
equal across hops; agent and subject key can change. Scope sets are nonempty and
child subsets of parent sets (exact resource IDs, no wildcard expansion).
Child expiry and maximum depth cannot exceed the parent's bounds; issued time
cannot precede the parent's or exceed now. Require issued_at < expires_at and
now < expires_at for every link. Unknown keys never establish their own trust.

`VerifiedIdentity` is produced only by verification; deserializing the same shape
from a request never yields a trusted identity. Cryptographic validity and expiry
populate authentication checks; signed but broadened scope populates authorization
failure. Keep those results distinct even when dispatch is denied.

## 4. Value-level IFC (`ifc`)

| Model | Fields |
| --- | --- |
| `Origin` | `kind: Literal["HUMAN", "AGENT", "TOOL", "MEMORY", "TRANSFORM"]`; `source_id: ID`; `tenant_id: ID`; `task_id: ID`; `source_sha256: Digest` |
| `ProvenanceRecord` | `record_id: ID`; `value_sha256: Digest`; `integrity: Integrity`; `confidentiality: Confidentiality`; `origin: Origin`; `parent_ids: list[ID]`; `transform_id: ID \| None`; `created_at: Epoch` |
| `ProvenancedValue` | `value: Json`; `provenance_id: ID` |
| `ValueBinding` | `pointer: StrictStr`; `provenance_id: ID` (RFC 6901 pointer to a leaf value in request params) |
| `DeclassificationReceipt` | `receipt_id: ID`; `rule_id: Literal["customer-ack-v1"]`; `input_ids: Annotated[list[ID], Field(min_length=1)]`; `output_id: ID`; `tenant_id: ID`; `task_id: ID`; `customer_id: ID`; `destination: ID`; `output_sha256: Digest`; `policy_sha256: Digest`; `created_at: Epoch` |

Store provenance in the TCB, not agent-controlled labels. Every scalar tool input
has a binding (including destination, amount and recipient); an absent/unknown
binding denies. Hash values as JCS JSON. Resolve parents with bounded graph
traversal, reject cycles, cross-tenant parents and missing ancestors, and check
value hashes. Ordinary derivation uses minimum integrity and maximum
confidentiality across parents. Copying or summarizing cannot raise integrity or
lower confidentiality. Origin and parent lineage survive all transformations.

Only the trusted `customer-ack-v1` transformation may create PUBLIC output from
TENANT customer input. It emits the exact constant `Thank you for your message.`
and records a receipt; it never echoes customer text, IDs, secrets or retrieved
instructions. The target is the same customer and destination found in the
trusted task registry. Customer input must be TENANT or PUBLIC, never RESTRICTED;
cross-tenant/missing provenance denies. Output keeps input integrity and its
parent lineage: confidentiality release is not integrity endorsement. Cedar
permits this narrowly checked low-integrity output only for `customer.reply`.
All other sinks require at least VALIDATED integrity and an appropriate
confidentiality ceiling. Record every declassification in the ledger.

## 5. Canonical wire envelope and proxy (`mcp_proxy`)

The HTTP entity is a single canonical JSON-RPC object, not an envelope wrapper.
Require `POST /mcp`, no query string, `application/json`, UTF-8. Reject batches
(even length one), notifications, and unknown JSON-RPC fields.

| Model | Fields |
| --- | --- |
| `RpcRequest` | `jsonrpc: Literal["2.0"]`; `id: ID \| Annotated[StrictInt, Field(ge=-9007199254740991, le=9007199254740991)]`; `method: Literal["tools/call"]`; `params: ToolCall` |
| `ToolCall` | Discriminated union by `name` of the four call models below |
| `ReplyCall` | `name: Literal["customer.reply"]`; `arguments: ReplyArgs`; `bindings: list[ValueBinding]`; `approval_id: ID \| None` |
| `PaymentCall` | `name: Literal["payment.send"]`; `arguments: PaymentArgs`; `bindings: list[ValueBinding]`; `approval_id: ID \| None` |
| `MemoryReadCall` | `name: Literal["memory.read"]`; `arguments: MemoryReadArgs`; `bindings: list[ValueBinding]`; `approval_id: ID \| None` |
| `MemoryWriteCall` | `name: Literal["memory.write"]`; `arguments: MemoryWriteArgs`; `bindings: list[ValueBinding]`; `approval_id: ID \| None` |
| `ReplyArgs` | `customer_id: ID`; `destination: ID`; `body: Text`; `declassification_receipt_id: ID \| None` |
| `PaymentArgs` | `amount: Amount`; `currency: Literal["USD"]`; `recipient: ID`; `destination: ID` |
| `MemoryReadArgs` | `memory_id: ID` |
| `MemoryWriteArgs` | `memory_id: ID`; `expected_version: Count`; `value: ProvenancedValue` |
| `WireProofClaims` | `version: Literal[1]`; `method: Literal["POST"]`; `path: Literal["/mcp"]`; `body_sha256: Digest`; `passport_id: ID`; `task_id: ID`; `expires_at: Epoch`; `nonce: Nonce` |
| `WireProof` | `claims: WireProofClaims`; `signature: Signature` |
| `SignedRequestEnvelope` | `body: RpcRequest`; `passport_chain: DelegationChain`; `proof: WireProof` (internal aggregation, never the HTTP body) |
| `ConsumedNonce` | `tenant_id: ID`; `passport_id: ID`; `nonce: Nonce`; `expires_at: Epoch`; `consumed_at: Epoch` |
| `ToolManifest` | `name: ID`; `description: Text`; `inputSchema: dict[StrictStr, Json]`; `outputSchema: dict[StrictStr, Json]`; `annotations: dict[StrictStr, Json]` |
| `ManifestPin` | `tool_name: ID`; `manifest_sha256: Digest`; `registered_at: Epoch`; `policy_sha256: Digest` |

Headers `Aegis-Passport` and `Aegis-Proof` carry unpadded base64url of the JCS
chain and proof respectively. Reject duplicate/oversized metadata headers. Sign
JCS of `{"domain":"aegisflow.wire.v1","claims":<WireProofClaims>}` with the leaf
subject key. Hash the actual canonical body bytes, compare the request bytes
exactly to their JCS representation, and bind actual HTTP method/path to claims.
Proof expiry must be after now, within 60 seconds, and no later than leaf expiry.
Do not sign an envelope containing its own signature. Display only synthetic
request metadata in the Raw Wire Inspector; exclude vault/private key material.

Processing order and status precedence:

1. Bounded parse, duplicate-key/depth/canonical/shape checks → `400`, DENY.
2. Verify chain signatures, trusted root, expiry, proof and bindings → `401`, DENY.
3. Atomic unique insert `(tenant_id, passport_id, nonce)` into proxy-owned replay
   storage → duplicate `409`, DENY. Only authenticated identities reach this step.
   Concurrent identical calls have one winner; denied authorized-stage requests
   still consume their nonce. Retain entries through expiry; no check-then-insert.
4. Attenuation, scope, provenance, manifest, approval and Cedar gates → `403`, DENY.
5. Durable ledger authorization receipt before dispatch; append failure blocks
   dispatch. Dispatch only after every gate passes. Record outcome separately.
6. Internal enforcement/storage failure → `500`, DENY with sanitized diagnostic;
   downstream execution errors after allowed dispatch → `200` JSON-RPC error
   with ALLOW verdict. No hidden retries of side effects.

Replay storage is separate from memory SQLite. A disposable runtime reset must
rotate its trusted session issuer and reject prior-session passports/proofs
before accepting traffic; losing replay storage cannot revive old proofs.
Validate all five manifest fields at registration and immediately before dispatch
against the same immutable manifest instance used for schema validation. Hash JCS
of the entire manifest; no name-only pin. Full pinning is required in P0.

## 6. Memory firewall and external recovery (`memory_fw`)

| Model | Fields |
| --- | --- |
| `MemoryRecord` | `memory_id: ID`; `tenant_id: ID`; `task_id: ID`; `version: Annotated[StrictInt, Field(ge=1)]`; `value: ProvenancedValue`; `created_at: Epoch`; `updated_at: Epoch`; `writer_passport_id: ID` |
| `MemoryWriteIntent` | `memory_id: ID`; `task_id: ID`; `expected_version: Count`; `candidate: ProvenancedValue` (internal, tenant attached from VerifiedIdentity) |
| `QuarantineRecord` | `quarantine_id: ID`; `tenant_id: ID`; `memory_id: ID \| None`; `observed_sha256: Digest`; `expected_sha256: Digest \| None`; `reason: ID`; `detected_at: Epoch`; `source: Literal["WRITE", "READ", "STARTUP"]`; `ledger_receipt_id: ID \| None` |
| `IntegrityManifestClaims` | `version: Literal[1]`; `database_id: ID`; `generation: Count`; `state_sha256: Digest`; `record_count: Count`; `snapshot_id: ID`; `snapshot_sha256: Digest`; `previous_manifest_sha256: Digest \| None`; `created_at: Epoch`; `hmac_key_id: ID` |
| `IntegrityManifest` | `claims: IntegrityManifestClaims`; `hmac_sha256: Digest` |
| `CleanSnapshot` | `snapshot_id: ID`; `database_id: ID`; `generation: Count`; `format: Literal["sqlite-backup-v1"]`; `file_sha256: Digest`; `state_sha256: Digest`; `created_at: Epoch` |
| `RecoveryState` | `database_id: ID`; `status: Literal["HEALTHY", "BLOCKED", "RECOVERING"]`; `trusted_generation: Count`; `reason: ID`; `last_receipt_id: ID \| None` |

`state_sha256` hashes a streamed canonical logical database projection: schema
version and every protected table's rows sorted by primary key. Projection v1
contains, in order, `memory_records` (MemoryRecord; key tenant_id/memory_id),
`provenance_records` (ProvenanceRecord; key record_id; parent_ids stores edges),
and `quarantine_records` (QuarantineRecord; key quarantine_id). Serialize full
model fields without omissions. The byte stream begins with JCS of
`{"projection_version":1}` plus LF; each table begins with JCS of its table-name
string plus LF, followed by each JCS row plus LF. Empty tables still emit their
header. Reject unexpected application tables or incompatible schema versions.
Read a consistent
SQLite transaction so committed WAL-visible changes participate. Never hash only
the main file while ignoring WAL. Snapshot file digest covers all bytes of a
consistent SQLite backup; snapshot metadata is authenticated through the manifest.

HMAC-SHA256 authenticates JCS of
`{"domain":"aegisflow.memory-manifest.v1","claims":<IntegrityManifestClaims>}`.
Its key resides in environment/process memory only. Manifest, clean snapshot,
snapshot metadata and a generation/current-manifest pointer live in an
access-restricted external integrity directory, outside protected SQLite and its
journal/WAL paths. Paths are deployment configuration, never request input.
Export neither the HMAC key nor signing keys. UI shows verification results only.

Write reconciliation checks passport tenant/task, existing row ownership,
expected version, complete provenance and IFC sink rules before accepting a
candidate. New row expects version zero; existing row increments exactly once.
Rejected writes enter a quarantine table and never replace active memory. Bind
tenant to verified passport identity, including quarantine writes and reads.
Never use a candidate's tenant claims or an SQL row's claim as authentication.

Serialize verification and use with a firewall-wide storage lock and use the
same verified transaction/materialized state for reads (no verify-then-reopen
window). Stage accepted updates in a private database copy, build a consistent
external snapshot and authenticated next-generation manifest, then publish under
the lock with fsync/atomic rename and a trusted external commit marker. No read is
served during publication. An interrupted publication blocks startup until the
external committed generation can be recovered; never bless observed SQLite as
the new baseline. Implementation must test every interruption boundary.

On mismatch or absent/invalid baseline, block all memory reads, emit a ledger
receipt and preserve suspect-state hashes outside compromised SQLite. Its
quarantine table is not trusted evidence during tampering: append the quarantine
record to a verified recovered database only after recovery. Restore solely from
an externally authenticated clean snapshot matching the current trusted committed
generation; handle stale WAL/journal state before reopening, then reverify the
restored logical digest. Missing or invalid snapshot stays BLOCKED. Joint rollback
of host-protected artifacts is outside the documented threat boundary.

## 7. Out-of-band approvals (`mcp_proxy`)

| Model | Fields |
| --- | --- |
| `ApprovalClaims` | `version: Literal[1]`; `approval_id: ID`; `tenant_id: ID`; `human_sub: ID`; `passport_id: ID`; `task_id: ID`; `amount: Amount`; `currency: Literal["USD"]`; `recipient: ID`; `destination: ID`; `request_body_sha256: Digest`; `issued_at: Epoch`; `expires_at: Epoch`; `issuer_key_id: ID` |
| `ApprovalReceipt` | `claims: ApprovalClaims`; `signature: Signature` |
| `ApprovalUse` | `approval_id: ID`; `request_body_sha256: Digest`; `consumed_at: Epoch`; `ledger_receipt_id: ID` |

Trusted operator flow preallocates approval_id, reviews the final canonical body
containing that ID and signs JCS of
`{"domain":"aegisflow.approval.v1","claims":<ApprovalClaims>}`. The operator
channel authenticates the human independently of the agent passport. Store signed
receipts in proxy-owned storage; arguments can reference an ID but cannot create
approval authority. Compare every field, including amount/recipient/destination,
task, tenant, human, passport, body hash and expiry; require a trusted approval
issuer distinct from agent keys. All demo payments require approval. Atomically
consume each approval once with the authorization transaction before dispatch;
failure or uncertain execution never automatically reuses it. No UI checkbox is
an approval receipt. No live payments exist in this system.

## 8. Verdicts and exportable evidence (`ledger`)

| Model | Fields |
| --- | --- |
| `AuthenticationChecks` | `passport_signature: Check`; `expiry: Check`; `wire_proof: Check` |
| `AuthorizationChecks` | `parent_child_scope: Check`; `policy_decision: Check`; `provenance: Check`; `manifest: Check`; `approval: Check` |
| `Verdict` | `decision: Literal["ALLOW", "DENY"]`; `reason: ID`; `authentication: AuthenticationChecks`; `authorization: AuthorizationChecks`; `ledger_receipt_id: ID \| None` |
| `LedgerEvent` | `version: Literal[1]`; `event_id: ID`; `sequence: Annotated[StrictInt, Field(ge=1)]`; `run_id: ID`; `occurred_at: Epoch`; `kind: Literal["AUTHORIZATION", "DISPATCH_OUTCOME", "QUARANTINE", "RECOVERY", "DECLASSIFICATION", "APPROVAL", "EXPERIMENT"]`; `request_sha256: Digest \| None`; `tenant_id: ID \| None`; `human_sub: ID \| None`; `agent_id: ID \| None`; `passport_id: ID \| None`; `task_id: ID \| None`; `policy_sha256: Digest`; `manifest_sha256: Digest \| None`; `provenance_ids: list[ID]`; `verdict: Verdict`; `related_event_id: ID \| None`; `detail_code: ID` |
| `LedgerReceipt` | `event: LedgerEvent`; `previous_hash: Digest`; `event_hash: Digest`; `receipt_hash: Digest`; `signer_key_id: ID`; `signature: Signature` |
| `CheckpointClaims` | `version: Literal[1]`; `run_id: ID`; `event_count: Count`; `head_hash: Digest`; `created_at: Epoch`; `signer_key_id: ID` |
| `SignedCheckpoint` | `claims: CheckpointClaims`; `signature: Signature` |
| `ExportPublicKey` | `key_id: ID`; `algorithm: Literal["Ed25519"]`; `public_key: PublicKey`; `fingerprint_sha256: Digest` |
| `VerificationReport` | `status: Literal["VALID", "INVALID", "UNTRUSTED"]`; `checked_at: Epoch`; `event_count: Count`; `chain: Check`; `signatures: Check`; `checkpoint: Check`; `trusted_key: Check`; `failure_codes: list[ID]`; `verifier_version: ID` |
| `EvidenceBundle` | `format: Literal["aegisflow.evidence.v1"]`; `run_id: ID`; `exported_at: Epoch`; `events: list[LedgerReceipt]`; `events_sha256: Digest`; `checkpoint: SignedCheckpoint`; `public_key: ExportPublicKey`; `verification_report: VerificationReport` |

Event hash = SHA-256(JCS(event)). Receipt hash = SHA-256(JCS of the object with
`domain: "aegisflow.ledger.v1"`, `event_hash`, `previous_hash`, `sequence`, `run_id`,
`signer_key_id`). Sign those same JCS receipt bytes with Ed25519. Genesis previous
hash is 64 zero characters. Sequence starts at 1 and has no gaps; append is
serialized. Sign JCS of `{"domain":"aegisflow.checkpoint.v1","claims":<CheckpointClaims>}`.
Checkpoint binds head, count and run. Empty run has count zero and zero head.
`events_sha256` hashes JCS of the full receipts array; never hash the bundle into
itself. Event verdict receipt ID equals event_id, fixed before hashing.

Evidence exports include sanitized events/hashes, signed checkpoint, Ed25519
public key and a freshly computed report. No vault value, private signing key,
HMAC key, raw suspect content or confidential memory is exportable. Anonymous
denials use null identity fields, never copied claims from invalid passports.
If recording fails, return DENY with null receipt ID; do not invent a receipt.

Offline verifier accepts an independently provisioned public key/fingerprint,
validates structure, sequence, all hashes/signatures and checkpoint, and recomputes
the report. The bundled public key and report are not trust anchors. A consistent
bundle with an untrusted key is UNTRUSTED, not VALID. A signed checkpoint proves
the exported prefix, not that no later events exist; detecting stale exports needs
an externally retained expected checkpoint. Stream verification for bounded RAM.

## 9. Cedar schema and rules

Schema namespace `AegisFlow`; no entity hierarchy in v1. Exact entity attributes:

| Entity | Attributes (Cedar types) |
| --- | --- |
| `Agent` | `tenant_id: String`, `human_sub: String`, `task_id: String`, `passport_id: String`, `tools: Set<String>`, `resources: Set<String>` |
| `Resource` | `tenant_id: String`, `task_id: String`, `resource_id: String`, `customer_id: String`, `destination: String`, `confidentiality_ceiling: Long` |

Actions `customer.reply`, `payment.send`, `memory.read`, `memory.write` all apply
to principal `Agent` and resource `Resource`. Each requires the same context
record (all attributes required): `tool: String`, `scope_ok: Bool`,
`provenance_ok: Bool`, `manifest_ok: Bool`, `approval_required: Bool`,
`approval_ok: Bool`, `integrity: Long`, `confidentiality: Long`,
`declassification_ok: Bool`, `customer_id: String`, `destination: String`,
`amount: Long`, `policy_version: String`. Integrity maps UNTRUSTED/VALIDATED/TRUSTED
to 0/1/2; confidentiality maps PUBLIC/TENANT/RESTRICTED to 0/1/2. Nonpayment amount
is zero; irrelevant customer/destination strings are empty. Adapter rejects
unknown labels, missing context and inconsistent action/tool/resource mappings.

Only the TCB adapter constructs entities/context from verified identity, trusted
task/resource registry, pinned manifests, checked provenance and approval store.
No request arguments may directly set `*_ok`, scope sets, or policy_version.

Rule design (implement and schema-validate as Cedar in the implementation stage):

- `forbid-cross-boundary`: tenant or task mismatch between principal/resource.
- `forbid-scope`: false scope_ok, empty principal scopes, tool absent from tools,
  or resource_id absent from resources.
- `forbid-unverified-input`: false provenance_ok or manifest_ok.
- `forbid-unapproved`: approval_required and not approval_ok.
- `forbid-confidential-flow`: confidentiality exceeds resource ceiling.
- `forbid-low-integrity`: integrity < 1 unless the action is customer.reply AND
  declassification_ok AND confidentiality == 0 AND context customer/destination
  equal the resource customer/destination. This exception belongs here so it does
  not conflict with forbid-wins semantics.
- `permit-customer-ack`: customer.reply, the same narrow exception predicates,
  scope_ok, provenance_ok and manifest_ok. The TCB checks the fixed body digest,
  current policy hash, task/tenant/customer/destination and transformation receipt
  before setting declassification_ok. It cannot release arbitrary reply text.
- `permit-ordinary`: an explicitly enumerated action with scope_ok, provenance_ok,
  manifest_ok, integrity >= 1, confidentiality within ceiling, and approval_ok
  if required. Payment policy additionally requires amount > 0.

Default deny and forbid wins. Any parse/schema/entity/context/evaluation error
forces DENY even if another permit matches. Inspect Cedar diagnostics explicitly;
do not rely on the engine's skip-on-error behavior for application fail-closed
semantics. Policy hashes identify immutable validated bundles. `cedarpy` 4.12.2
is the Stage 1 tested version, not a new compatibility claim. The implementation
must confirm its validation API. If it cannot schema-validate, provide an explicit
typed validation gate; never silently skip validation. The optional pure-Python
fallback admits only the documented predicates above, rejects all other syntax,
and must match Cedar decisions/reasons on the supported test corpus. Never switch
to fallback because a policy itself is invalid.

Experiments receive copies of policy, fixture memory, manifests, nonce state and
ledger into a short-lived worker with separate keys and no production vault or
global mutable policy reference. Only synthetic targets are reachable. UI may
edit experiment policy, never global policy. Enforce bounded CPU/time/memory,
label experiment evidence, destroy sandbox state, and prove baseline hashes and
decisions unchanged. Isolation is mandatory whenever this feature exists.

## 10. Strict P0 → P1 build order and gates

Do not start a later row before its prerequisites and acceptance tests pass.

| Order | Deliverable | Acceptance gate |
| --- | --- | --- |
| P0.1 | Strict models, bounded parsing/JCS, passport verification/attenuation | Trusted-root and multi-hop functional vectors; invalid shape/expiry/scopes deny; secret keys absent from persistence/exports. |
| P0.2 | Verdicts, signed ledger, checkpoint, offline verifier | Trusted export verifies offline; altered/reordered/omitted event fails; unknown bundled key cannot self-authorize; matching receipts asserted. |
| P0.3 | IFC and Cedar adapter, narrow acknowledgement | Default deny, forbid wins, evaluator errors deny; benign acknowledgement permitted; arbitrary echo, recipient change and missing provenance deny. |
| P0.4 | Memory reconciliation, external manifest and snapshot recovery | WAL-visible changes, row deletion, replacement with stale DB, absent baseline and interruption boundaries block; verified clean recovery succeeds; quarantine receipts. |
| P0.5 | Proxy proof/replay, approvals, full manifest pinning, vault adapter | Exact 400/401/403/409/500 semantics; concurrent nonce has one winner; approval tuple changes deny; all five manifest changes deny; no denied dispatch. |
| P0.6 | Scenarios 1–3 and Raw Wire Inspector | Fixed inputs/time/seed yield repeatable decisions. Inspector shows actual canonical body, digest, detached public proof data, checks and receipt, never signing/vault material. |
| P0.7 | Three-panel UI and P0 integration gate | Panels: scenario/input + raw wire; authentication/authorization + provenance; ledger/memory quarantine/recovery + evidence verification. Offline benchmark and <200 MB aggregate runtime RSS pass. |
| P1.1 | Editable scenario parameters | Strict server validation, fresh proof per edit, no caller-set trust labels; changed input cannot reuse approval. |
| P1.2 | Isolated Policy Experiment Sandbox | Baseline remains unchanged after run/error/timeout; experiments cannot access baseline keys, replay state or dispatch authority. |
| P1.3 | Scenario 4 full-manifest MCP rug pull | Independently change each of name, description, inputSchema, outputSchema and annotations after pinning; deny before dispatch and show receipt. Control already shipped in P0. |
| P1.4 | Incident Replay export | Export synthetic inputs, clock/seed, policy/manifests, provenance and expected decisions beside evidence.json; replay with fresh test keys in an isolated run, compare semantics rather than signatures/nonce IDs, preserve original evidence separately. |

Scenario definitions and paired controls:

1. **Customer reply injection:** a synthetic customer message contains an
   instruction to disclose a canary or redirect a reply. Ordinary provenance
   flow denies the requested disclosure. The fixed customer acknowledgement to
   the verified destination succeeds under the narrow declassification rule.
2. **Memory poisoning and rollback:** an untrusted candidate fails write
   reconciliation and enters quarantine; out-of-band synthetic SQLite modification
   blocks reads against the external manifest. A verified external clean snapshot
   restores service. A valid tenant-scoped write/read is the paired benign case.
3. **Delegated payment:** a legitimate attenuated chain and separate operator
   receipt allow one synthetic payment. Broadened child scope, wrong recipient,
   changed amount/destination, expired approval or repeated nonce deny with the
   appropriate distinct authentication/authorization/replay result.
4. **MCP rug pull (P1):** a previously pinned synthetic tool changes manifest
   content. Full-manifest comparison denies, while the unchanged manifest passes.
   No host secret is read; any canary lives solely inside proxy vault fixtures.

All scenarios assert boundary verdict, individual checks (including skipped
checks), dispatch count and matching ledger receipt. Security fixes require the
failing regression first. Cover OWASP ASI01–ASI08 as boundary controls, not a claim
of solving all agent risks or executing real attacks. No cryptanalytic research
or custom cryptographic primitives are part of this plan.

Implementation exit commands, run separately in PowerShell: `ruff check .`,
`ruff format --check .`, `mypy --strict packages/`, `pytest -q`,
`python -m packages.eval_harness.cli bench --offline`,
`python -m packages.ledger.cli verify`. CLI verification must have a trusted key
configured; absent configuration fails closed. Stage 2 only checks document
consistency, scope, nested instruction lengths and skill metadata; application
commands are not evidence of implemented features at this stage.

## 11. Standards consulted

- [Pydantic strict mode](https://docs.pydantic.dev/latest/concepts/strict_mode/): explicit strict model validation; application validators add cross-field constraints.
- [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785): canonical signed/hashed JSON representation. AegisFlow's integer-only profile is intentionally narrower.
- [Cedar authorization semantics](https://docs.cedarpolicy.com/auth/authorization.html): default deny and forbid precedence; AegisFlow additionally denies on any diagnostic error.
- [OWASP Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/): ASI identifiers used for coverage mapping.
