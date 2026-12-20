# Stage 2 · Plan

[The architecture plan](../plan.md) defines the typed boundaries, storage
formats, Cedar rules and P0 → P1 build order. The [threat model](../threat-model.md)
and [Stage 1 wire contract](01-understand.md) supply the security requirements.
P0 includes Scenarios 1–3, the Raw Wire Inspector, the signed ledger and offline
verifier, and the three-panel UI. P1 adds editable parameters, isolated policy
experiments, the manifest drift scenario, and incident replay. Full manifest
pinning itself ships in P0.

The proxy parses a single depth-bounded canonical JSON-RPC object, verifies a
detached request proof, consumes the nonce atomically, and enforces attenuation,
IFC, approval, manifest and Cedar checks before dispatch. Verified passports
supply identity. Verdicts show authentication and authorization separately.
Memory reconciliation applies tenant and provenance checks before writing.
An authenticated external manifest detects inconsistent SQLite state, and a
verified external snapshot provides rollback. Ledger receipts chain and sign
events for offline verification with an independently trusted public key.

The [proxy instructions](../../packages/mcp_proxy/AGENTS.md) scope proof and replay
handling, policy default deny, vault ownership and experiment isolation.
The [memory firewall instructions](../../packages/memory_fw/AGENTS.md) scope
tenant reconciliation, quarantine and recovery. The
[policy-author skill](../../.codex/skills/policy-author/SKILL.md) guides schema
validation and Cedar decision checks. The
[exploit-test-gen skill](../../.codex/skills/exploit-test-gen/SKILL.md) guides
defensive regression tests using synthetic local fixtures.

## Acceptance oracle

| Suite | Expected observations |
| --- | --- |
| [P0 scenarios](../../tests/test_p0_scenarios.py) | Ticket #402 confidential reply is denied with 403, and the verified customer receives the fixed acknowledgement with 200. A validly signed widened payment scope returns 403, an operator's rejected $450 synthetic payment has no grant, and a changed approved destination fails wire verification with 401. Untrusted memory writes enter quarantine, cross-tenant reconciliation exposes zero foreign rows, and a blocked read after a synthetic fixture database change is restored by one authorized rollback action. |
| [Fail-closed cases](../../tests/test_fail_open_bypasses.py) | Batch, excessive JSON depth and unknown tenant argument return 400. Empty scopes, delegated depth overflow and budget inflation return 403. Body proof mismatch and expired passport return 401. Replay returns 409 after a single successful submission. Each rejection asserts zero new dispatches and a matching authorization receipt. |
| [Ledger verification](../../tests/test_ledger_verify.py) | The in-memory chain and Ed25519 signatures verify, evidence.json verifies offline against an independent key, and a one-byte change to an exported copy fails chain verification while the original evidence and live ledger still verify. |

Scenario numbering here follows the acceptance suite: 1 is Ticket #402, 2 is
payment and delegation, and 3 is memory. Sections 4 and 8 of the architecture
plan use `RESTRICTED` for the confidential fixture value and `ALLOW` for a
successful permit. The 403 depth case compares an authenticated child against
its parent's delegated depth allowance within the parser's structural limits.
The separate JSON limit is 32 levels and returns 400 before authentication.

The amount escalation requires a signed payment cap with non-increasing
delegation in USD minor units. Stage 3 must extend the passport and policy
schemas to carry that cap. The $5,000 versus $500 case isolates the widened
child cap. The separate budget case checks a request above an otherwise valid
child cap. Use `SCOPE_ESCALATION` for both. The destination-change 401 assumes
the original detached proof accompanies a different canonical body. A request
with its own valid proof still has to match the stored approval at authorization
and receives 403 if that approval does not match.

The memory rollback observation covers one authorized UI action and a successful
read of `VERIFIED_ACCOUNT_01` from the restored clean snapshot. Only temporary
synthetic fixture state is used in these tests. The memory mismatch stub expects
an authenticated invocation to receive a 403 while the integrity gate is blocked,
and records a quarantine receipt independently of the protected SQLite data.

Each strict xfail catches only its named pending-adapter exception. The stubs
contain expected assertions but currently have no production observations.
Stage 3 replaces each adapter with actual HTTP, ledger or recovery observations
and removes its xfail marker as the feature lands. Compare the observed receipt
and decision, including skipped check states and mock effect counts. Use
deterministic clocks and temporary fixture stores. For the ledger copy test,
keep the exported copy structurally valid so the rejection exercises integrity
verification. Run `pytest --collect-only` and `ruff check .` for this stage.
