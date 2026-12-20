# AegisFlow Engineering & Security Contract

## Commands
- Lint & format: `ruff check . && ruff format --check .`
- Type check: `mypy --strict packages/`
- Unit + integration tests: `pytest -q`
- Full adversarial benchmark: `python -m packages.eval_harness.cli bench --offline`
- Verify audit ledger: `python -m packages.ledger.cli verify`

## Architecture Boundaries
- `packages/passport`, `packages/ifc`, `packages/memory_fw`, `packages/mcp_proxy`, `packages/ledger` form the Trusted Computing Base (TCB).
- Downstream mock credentials MUST exist only inside `packages/mcp_proxy/vault.py`. Never pass raw secrets to agents or tests outside the proxy.
- All packages must run offline with zero external LLM API calls and <200 MB RAM.

## Non-Negotiable Security Invariants
1. Fail closed on every error: malformed JSON, policy parse failure, missing provenance, or empty resource/tool scopes MUST return `DENY`.
2. Reject JSON-RPC batch arrays at the MCP proxy boundary; accept single canonical objects only.
3. Extract `tenant_id`, `human_sub`, and `agent_id` strictly from verified Ed25519 passports—never from tool arguments.
4. Bound JSON recursion depth to <=32 before inspection.
5. Every security fix requires a failing regression test first and a matching ledger receipt assertion.

## Workflow Discipline
- Enter Plan Mode before editing >2 files or modifying cryptographic, IFC, or policy logic.
- Keep diffs small, typed (`Pydantic v2` strict), and mapped to one lifecycle PR at a time.

## Upgraded Cryptographic & Isolation Invariants (v2)
6. Keep Ed25519 private signing keys and the Memory Integrity HMAC key strictly outside SQLite (process env/memory only); expose only public keys to the UI and evidence exports.
7. Separate authentication (`PASSPORT SIGNATURE`, `EXPIRY`) from authorization (`PARENT-CHILD SCOPE`, `POLICY DECISION`) in every verdict object and UI response.
8. Bind wire proofs to (method, path, sha256(canonical_body), passport_id, task_id, expires_at, nonce) with atomic nonce consumption; return 401 for proof failure, 403 for policy deny, and 409 for nonce replay.
9. Never mutate global policy state from any UI toggle or agent tool; policy experiments MUST execute inside ephemeral, isolated experiment sandboxes.
10. Store memory integrity baselines and clean rollback snapshots outside the SQLite database file being protected.
11. Pin the full MCP tool manifest (name, description, inputSchema, outputSchema, annotations) and use synthetic canary keys only—never read host filesystem secrets.
