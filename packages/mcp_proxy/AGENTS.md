# MCP proxy scope

Inherit root AGENTS.md; use docs/plan.md as the Stage 2 contract.
- Accept one canonical JSON-RPC object for POST /mcp; reject arrays and notifications.
- Bound depth to 32 during parsing; reject duplicate keys and oversized input.
- Use RFC 8785 JCS; passport/proof metadata stays outside the JSON-RPC body.
- Verify proof binding to method, path, body hash, passport, task, expiry and nonce.
- Derive tenant, human and agent identity only from verified passports.
- Return 400 for invalid wire shape; 401 for passport/proof failure.
- Consume a verified nonce atomically before authorization; replay returns 409.
- Scope, provenance, manifest, approval or policy denial returns 403.
- Internal enforcement failures block dispatch with 500; sanitize diagnostics.
- Keep authentication and authorization checks separate; mark skipped checks explicitly.
- Cedar defaults to DENY; forbid wins; parse, validation or evaluation errors deny.
- Build policy entities/context inside the TCB, never from caller-supplied trust flags.
- Pin name, description, inputSchema, outputSchema and annotations before dispatch.
- Bind one-use out-of-band approvals to the exact request and payment tuple.
- Keep synthetic downstream credentials solely in vault.py; never expose them to tests outside this package, agents, mock targets or UI.
- Use synthetic canaries only; never inspect host filesystem secrets.
- Keep signing keys process-only, outside SQLite; use established crypto libraries.
- Record durable authorization before dispatch and a separate execution outcome.
- Policy experiments use ephemeral isolated state, keys and synthetic targets.
- UI toggles and agent tools cannot mutate or reference mutable global policy state.
- A security fix starts with a failing regression and matching ledger receipt assertion.
