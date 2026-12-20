# Stage 1 · Understand

AegisFlow is a deterministic, zero-cost trust-flow and memory-provenance firewall for stateful AI agents. The same verified request, policy, provenance, time, and replay state must yield the same decision. Runtime and evaluation are offline, use synthetic targets and canaries, make zero external LLM API calls, and stay below 200 MB RAM. The [threat model](../threat-model.md) defines the trusted boundary and all 11 security invariants.

## Decisions

- Use Python 3.12+ with FastAPI at the HTTP boundary, strict Pydantic v2 models, and `cryptography` for Ed25519. Use pytest, Ruff and strict mypy for development checks.
- Evaluate authorization locally through a typed policy decision point. `cedarpy` 4.12.2 installed from a Windows x86-64 wheel in a fresh CPython 3.12.10 virtual environment after network access to PyPI was granted. An import and evaluation smoke check passed for default deny, a matching permit, and a matching forbid overriding a permit. `cedarpy` remains optional in the baseline tooling configuration. [cedarpy release files](https://pypi.org/project/cedarpy/4.12.2/#files)
- If the Cedar wheel is unavailable, use a pure-Python typed evaluator for a documented Cedar-compatible subset. Match principal, action, resource, and typed context. Return `DENY` if any forbid matches or no permit matches. Allow only when at least one permit matches and zero forbids match. Reject unsupported syntax, invalid policy data, and evaluation errors with `DENY`. Compatibility is limited to the supported subset and AegisFlow requires fail-closed handling of evaluation errors. [Cedar authorization semantics](https://docs.cedarpolicy.com/auth/authorization.html)
- Treat local disk as disposable in the Render free-tier demo. Verify memory and receipts against the appropriate external baseline or trusted public key under the assumptions in the threat model.

## P0 and P1 scope

| Priority | Scope |
| --- | --- |
| P0 · Required | All 11 invariants. Verified passports and monotonic delegation, value-level integrity and confidentiality provenance, SQLite verification with external baselines and clean rollback, single-request MCP authorization with request-bound proofs and replay protection, full manifest pinning, out-of-band approval enforcement on routes that require it, and signed audit receipts with offline verification. Demonstrate the boundary using synthetic targets and deterministic regression cases. |
| P1 · Follow-on | Richer provenance and receipt views, additional synthetic tool fixtures and evaluation scenarios, and a UI for running isolated policy comparisons. The isolation requirement applies to any experiment surface. |

## API contract

### MCP invocation

`POST /mcp` accepts a UTF-8 JSON-RPC 2.0 request in an `application/json` body. The invocation requires `jsonrpc: "2.0"`, a string `method`, and a string or integer `id`. If present, `params` must match the method's strict schema. Batches and notifications fall outside this endpoint's request profile. Enforce nesting depth ≤32 during parsing, counting the root object as depth 1, before reading request fields. Reject duplicate keys and require the body to match RFC 8785 canonical JSON. [JSON-RPC 2.0 specification](https://www.jsonrpc.org/specification) · [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)

The passport and detached proof travel as request metadata separate from the JSON-RPC body. The proof signs `(method, path, sha256(canonical_body), passport_id, task_id, expires_at, nonce)`, where `method` is the HTTP verb and `path` is the request path. The JSON-RPC method and arguments are covered by the body digest. Verify the passport and proof, including expiry and matching passport and task bindings, then consume the nonce atomically before authorization and dispatch. Bind tenant, human, and agent identity exclusively from verified passport claims.

Grant dispatch only after validating parent-child scope, policy, value provenance and sink rules, manifest pin, and any required out-of-band approval. The trusted approval path binds an approval to the request it authorizes. Tool arguments carry no approval authority. All errors fail closed.

### Responses

| HTTP status | Contract |
| --- | --- |
| 200 | A dispatched call returns a JSON-RPC response containing either `result` or `error` and the original request `id`. |
| 400 | Invalid JSON, depth, canonical form, request shape, or disallowed batch. Return a JSON-RPC error and use `id: null` if a valid request ID cannot be determined. |
| 401 | Missing, invalid, expired, or mismatched passport or wire proof. |
| 403 | Authenticated request denied by scope, policy, provenance, manifest pinning, or an unmet approval requirement. |
| 409 | Otherwise valid proof presents a nonce that was already consumed. |
| 500 | An internal enforcement failure blocks dispatch and returns a generic error. |

Expose the AegisFlow verdict as metadata inside `result` on success or `error.data` on error. Every verdict carries a boundary decision (`ALLOW` or `DENY`), machine-readable reason, separate `authentication` checks for passport signature and expiry, and `authorization` checks for parent-child scope and policy. Use `NOT_EVALUATED` for skipped checks. UI views preserve this separation. A downstream tool error can accompany an `ALLOW` verdict because the verdict reports permission to dispatch. Include the ledger receipt ID when recorded. Return sanitized diagnostics and exclude secret material from the response and receipt.
