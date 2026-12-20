# AegisFlow threat model

AegisFlow mediates access to tools and persistent memory for stateful AI agents. Its security decisions use verified identity, task scope, provenance, and explicit policy. Runtime and benchmark workloads must run offline with zero external LLM API calls and less than 200 MB RAM.

## Trusted Computing Base

| Package | Responsibility |
| --- | --- |
| `packages/passport` | Verify Ed25519 task passports and enforce monotonic attenuation of tool scope, resource scope, and expiry when a parent delegates to a child. |
| `packages/ifc` | Track integrity and confidentiality per value in a provenance DAG and enforce allowed flows into tools and memory. |
| `packages/memory_fw` | Verify SQLite memory against an external integrity baseline, quarantine suspect state, and restore from a verified clean snapshot. |
| `packages/mcp_proxy` | Validate request shape and wire proofs, consume nonces atomically, pin tool manifests, evaluate policy, enforce out-of-band approvals, and mediate dispatch. |
| `packages/ledger` | Record SHA-256 hash-chained, Ed25519-signed receipts and verify exported receipts offline using trusted public keys. |

Agent requests, tool outputs, retrieved content, persisted memory under inspection, and UI inputs are untrusted. The UI, mock targets, and evaluation harness sit outside the TCB. The TCB relies on a trusted host and process runtime, trusted key provisioning, and restricted access to the external integrity artifacts. Downstream mock credentials live solely in `packages/mcp_proxy/vault.py`. Agents and tests outside the proxy receive no raw mock credentials.

## Security invariants

1. **Fail closed.** Malformed JSON, policy parse or evaluation errors, missing provenance, empty tool or resource scopes, and other enforcement errors produce `DENY` and prevent dispatch.
2. **Single canonical JSON-RPC object.** Reject batch arrays at the MCP boundary, including an array containing one request. Admit only a single canonical request object.
3. **Passport-derived identity.** Use `tenant_id`, `human_sub`, and `agent_id` exclusively from a verified Ed25519 passport. Treat identity claims in tool arguments as untrusted.
4. **Bounded JSON depth.** Enforce a maximum nesting depth of 32 before semantic inspection.
5. **Regression evidence.** Every security fix begins with a failing regression test and includes an assertion for the corresponding ledger receipt.
6. **Key isolation.** Keep Ed25519 private signing keys and the Memory Integrity HMAC key in process environment or memory, outside SQLite. UI and evidence exports may expose public keys only.
7. **Separate verdicts.** Every verdict object and UI response reports passport signature and expiry under authentication, and parent-child scope and policy decision under authorization. Show skipped checks explicitly.
8. **Request-bound proof and replay protection.** Bind each proof to `(method, path, sha256(canonical_body), passport_id, task_id, expires_at, nonce)`. Consume nonces atomically before dispatch. Return HTTP 401 for proof failure, 403 for policy denial, and 409 for nonce replay.
9. **Isolated policy experiments.** UI toggles and agent tools have no write access to global policy state. Experiments use ephemeral, isolated sandboxes.
10. **External memory integrity.** Keep both the integrity baseline and clean rollback snapshots outside the SQLite file they protect.
11. **Full manifest pinning and synthetic canaries.** Pin each tool's `name`, `description`, `inputSchema`, `outputSchema`, and `annotations`. Use synthetic canary keys exclusively and keep host filesystem secrets outside the workflow.

## SQLite external-integrity boundary

The covered attacker can change, delete, or replace the protected SQLite state, including associated journal or WAL state. The attacker lacks access to the external baseline, clean snapshots, HMAC key, and running TCB. The check covers the database state used by the firewall, including committed changes visible through the WAL. A valid baseline must identify the expected state so replacing the database with an older copy triggers an integrity failure when it differs from that baseline.

Before serving memory, verify the state against the trusted baseline. An absent or invalid baseline or an integrity mismatch blocks reads and triggers quarantine. Restore only from a verified clean external snapshot. Verification and recovery need a consistent view of SQLite, including pending journal or WAL handling, and must preserve fail-closed behavior across interrupted updates.

Compromise of the host, TCB process, key material, or external integrity store falls outside this boundary. Joint rollback of the database and trusted baseline also falls outside it. The integrity check provides tamper detection within this boundary. Database confidentiality and availability require their own controls.

## Render free-tier storage

Treat a Render free web service as a disposable demonstration. Restarts, redeploys, and idle spin-down discard local filesystem changes, including SQLite, local baselines, snapshots, nonces, and receipts. The free web service cannot attach a persistent disk. An external baseline stored beside SQLite on the same ephemeral filesystem shares its lifetime. Export signed demo evidence before reset if it needs to survive. [Render free-service documentation](https://render.com/docs/free#local-files-lost-on-redeploy)

## OWASP ASI01–ASI08 mapping

The controls below apply at AegisFlow's tool and memory boundaries. The labels follow the [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/).

| Risk | AegisFlow control and coverage |
| --- | --- |
| ASI01 · Agent Goal Hijack | Verify task identity and scope, and enforce policy and provenance at tool and memory sinks. A redirected agent objective still faces those checks. |
| ASI02 · Tool Misuse and Exploitation | Validate requests against pinned schemas, enforce scoped authorization and required approvals, and isolate mock credentials in the proxy. |
| ASI03 · Identity and Privilege Abuse | Verify passport signature and expiry, enforce attenuation, derive identity from the passport, and bind proofs to requests with atomic replay protection. |
| ASI04 · Agentic Supply Chain Vulnerabilities | Pin all five manifest fields and deny dispatch on drift. Package and runtime integrity are separate trusted deployment assumptions. |
| ASI05 · Unexpected Code Execution (RCE) | Restrict dispatch to known synthetic tools and exclude arbitrary shell and code execution from the demo surface. Host sandboxing is outside the firewall's guarantees. |
| ASI06 · Memory & Context Poisoning | Enforce value-level provenance on memory flows. Detect storage tampering with the external baseline and quarantine or restore verified state. |
| ASI07 · Insecure Inter-Agent Communication | Verify delegated authority and request proofs on mediated handoffs. Direct agent-to-agent channels fall outside this boundary. |
| ASI08 · Cascading Failures | Stop denied or unverified requests before dispatch, quarantine bad memory, isolate experiments, and capture receipts for tracing. Downstream outage recovery is outside the demo scope. |
