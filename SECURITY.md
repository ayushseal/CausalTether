# AegisFlow security model

## Trusted Computing Base

| Package | Responsibility |
| --- | --- |
| `packages/passport` | Verify Ed25519 task passports, expiry, and parent-to-child attenuation. |
| `packages/ifc` | Track integrity, confidentiality, and provenance and check flows into tools and memory. |
| `packages/memory_fw` | Verify the protected SQLite state, quarantine suspect state, and restore a verified clean snapshot. |
| `packages/mcp_proxy` | Validate requests and wire proofs, consume nonces, pin tool declarations, enforce policy and approvals, and mediate dispatch. |
| `packages/ledger` | Write hash-chained, Ed25519-signed receipts and verify exported evidence offline against a trusted public key or fingerprint. |

The UI, mock targets, and evaluation harness sit outside the TCB. Agent input, retrieved content, tool output, and the protected SQLite file are untrusted inputs. The model assumes a trusted host, running TCB, key provisioning, and external integrity storage. Downstream mock credentials exist only in `packages/mcp_proxy/vault.py` and stay inside the proxy. Runtime and benchmark workloads run offline with zero external LLM API calls.

## Enforced invariants

1. Enforcement errors fail closed with `DENY`. Malformed JSON, policy parse or evaluation failure, missing provenance, and empty tool or resource scopes block dispatch.
2. The MCP boundary accepts one canonical JSON-RPC object and rejects batch arrays, including single-element arrays.
3. `tenant_id`, `human_sub`, and `agent_id` come exclusively from verified Ed25519 passports. Tool arguments carry no authority over identity.
4. JSON nesting is bounded to 32 levels before inspection.
5. Every security fix starts with a failing regression test and includes a matching ledger receipt assertion.
6. Ed25519 private signing keys and the Memory Integrity HMAC key stay in process environment or memory, outside SQLite. UI and evidence exports expose only public keys.
7. Every verdict object and UI response reports authentication and authorization separately. Authentication reports passport signature and expiry. Authorization reports parent-child scope and the policy decision. Skipped checks are explicit.
8. Each wire proof binds `(method, path, sha256(canonical_body), passport_id, task_id, expires_at, nonce)`. Nonce consumption is atomic. Proof failure returns HTTP 401, policy denial returns 403, and nonce replay returns 409.
9. UI toggles and agent tools cannot mutate global policy state. Policy experiments run in ephemeral, isolated sandboxes.
10. Memory integrity baselines and clean rollback snapshots live outside the SQLite file they protect.
11. MCP pins cover `name`, `description`, `inputSchema`, `outputSchema`, and `annotations`. The project uses only synthetic canary keys and never reads host filesystem secrets for canaries.

## Security boundaries

Authentication establishes the caller and task. Valid authentication can accompany an authorization denial when the requested operation falls outside delegated scope or fails policy. A denied request never dispatches.

**External memory integrity.** The external baseline detects SQLite file tampering, including changes to the covered state visible through the WAL, while the host, TCB process, HMAC key, and external integrity artifacts remain trusted. A missing or invalid baseline or a mismatch blocks memory reads. Recovery uses a verified clean external snapshot. This control does not defend against full host or process compromise, or coordinated rollback of the database and its trusted external baseline.

**Manifest pinning.** The pin detects drift in the five declared metadata fields. A mismatch blocks the affected tool. Changes to a tool's executable code, dependencies, or behavior that preserve the declaration fall outside this check.

**Render Free.** The deployment is a disposable demonstration. Restarts, redeploys, and idle spin-down discard local filesystem changes. SQLite, baselines, snapshots, nonce state, and receipts share that lifetime even when stored in separate files. Render Free web services cannot attach a persistent disk. Export signed evidence and retain the trusted verification fingerprint before a reset when the evidence needs to survive. [Render Free storage limits](https://render.com/docs/free#local-files-lost-on-redeploy)

## Accepted residual risks

- **R5 routing provenance.** A routing value registered after the memory firewall captures its provenance snapshot can be classified as missing lineage even when the proxy knows its source. The firewall still fails closed, quarantines the candidate, and preserves the active row. The change is deferred until tenant, task, and lifetime rules for the trusted provenance handoff can be tested together.
- **Forced stop of both experiment processes (R1).** If the supervisor and worker are both forcibly stopped, the experiment directory can survive until its filesystem is reset. A startup sweep is deferred because a shared storage parent lacks durable ownership leases. Reclamation could otherwise remove another live instance's files.

See the [threat model](docs/threat-model.md) and [stage 5 review](docs/lifecycle/05-review.md) for coverage and remediation details.
