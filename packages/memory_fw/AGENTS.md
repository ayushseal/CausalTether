# Memory firewall scope

Inherit root AGENTS.md; use docs/plan.md as the Stage 2 contract.
- Accept tenant_id only from a verified passport identity, never arguments or stored claims.
- Scope every query, write and quarantine operation to that verified tenant.
- Reconcile writes before mutation: ownership, task, expected version, provenance and IFC.
- Missing provenance, invalid ancestors or disallowed flows produce DENY.
- Rejected candidates enter the quarantine table, never active memory.
- Verify a consistent state including committed WAL-visible changes before serving reads.
- Hold verification/use isolation; do not verify one state and serve another.
- Keep HMAC keys in process env/memory only, never SQLite, exports or UI.
- Keep authenticated integrity manifests and generation pointers outside protected SQLite.
- Keep clean rollback snapshots and their authenticated metadata outside protected SQLite.
- Restrict external artifact access; paths come from trusted deployment configuration.
- Missing/invalid baseline or mismatch blocks reads; never trust the observed DB as baseline.
- Do not trust quarantine data inside a compromised database as audit evidence.
- Preserve suspect-state hashes in the independent ledger before verified recovery.
- Restore only an authenticated external clean snapshot for the committed generation.
- Handle stale journal/WAL state and reverify the restored database before serving it.
- Interrupted publication or unavailable recovery artifacts leave memory BLOCKED.
- Record quarantine and recovery receipts without raw confidential payloads.
- Test stale database replacement, WAL tampering, cross-tenant access and interrupted updates.
- A security fix starts with a failing regression and matching ledger receipt assertion.
