# CausalTether

**Cryptographic execution boundaries for stateful AI agents.**

CausalTether is an offline-capable Model Context Protocol (MCP) execution proxy and SQLite memory firewall (`packages/*`) paired with a smoked-glass inspection UI (`ui/`). Before any tool call or memory operation executes, CausalTether verifies Ed25519 task passports, evaluates information-flow taint (IFC) with narrow declassification, enforces read-only AWS Cedar policies, and appends hash-chained, Ed25519-signed receipts verified offline.

- **Live Demo (Render Free):** https://causaltether.onrender.com/
  - Landing Showcase: https://causaltether.onrender.com/#/
  - Telemetry Dashboard: https://causaltether.onrender.com/#/dashboard
  - Operations Console: https://causaltether.onrender.com/#/console
  - **Free-tier cold-start & disposable session notice:** Render Free spins down inactive containers, so initial wake takes **~45–60 seconds**. Storage (`SQLite`, nonces, baselines, receipts) is ephemeral and resets on spin-down or redeploy—use **Download `evidence.json`** in the Console or Dashboard to retain signed proof bundles for offline CLI verification.

---

## Architecture Overview

Every MCP request crosses four fail-closed gates inside the Trusted Computing Base (TCB):

1. **Gate 1 — Canonical Wire & Input Guard (`packages/passport`, `packages/mcp_proxy/boundary.py`)**
   Accepts a single canonical RFC 8785 integer-only JSON-RPC 2.0 object (rejects batch arrays, floats, non-canonical whitespace, and JSON depth `> 32` with `HTTP 400`).
2. **Gate 2 — Ed25519 Passport Chain & Bound Wire Proofs (`packages/passport`, `packages/mcp_proxy/session.py`)**
   Extracts `tenant_id`, `human_sub`, and `agent_id` strictly from verified Ed25519 passports, enforces monotonic parent-to-child attenuation (`payment_cap`, `tool_scope`, `resource_scope`), and binds detached proofs over `(method, path, sha256(canonical_body), passport_id, task_id, expires_at, nonce)` with atomic SQLite nonce consumption (`401` on invalid proof/key, `409` on nonce replay).
3. **Gate 3 — Provenance DAG, Cedar PDP & Manifest Pin (`packages/ifc`, `packages/mcp_proxy/policy.py`)**
   Evaluates taint propagation and narrow declassification, enforces read-only `policies/default_policies.cedar` (`forbid`-wins / default-deny), pins 5-field MCP tool manifests (`name`, `description`, `inputSchema`, `outputSchema`, `annotations`) using synthetic canary markers, and gates high-value payments behind distinct-operator Out-of-Band Ed25519 approvals (`403` on policy/scope/manifest denial).
4. **Gate 4 — Memory Firewall & Tamper-Evident Ledger (`packages/memory_fw`, `packages/ledger`)**
   Quarantines untrusted memory writes, verifies SQLite state against external HMAC baselines stored outside the protected DB file with 1-click snapshot rollback, and appends SHA-256 hash-chained, Ed25519-signed receipts exportable as verifiable `evidence.json` bundles.

---

## Quickstart (Local Docker Compose)

Provide two **distinct** operator bearer tokens so separation-of-duties holds for `S02` Out-of-Band payment approvals:

```bash
export AEGIS_WORKBENCH_OPERATOR="replace-with-workbench-token"
export AEGIS_APPROVAL_OPERATOR="replace-with-different-approver-token"
docker compose up --build
```

Then open `http://127.0.0.1:8000` (landing), `http://127.0.0.1:8000/#/dashboard`, or `http://127.0.0.1:8000/#/console`, click **Set Token**, and paste your operator token.

---

## Local Verification Commands

```bash
# Lint, format & strict typing
ruff check . && ruff format --check .
mypy --strict packages/

# Unit + integration test suite
pytest -q

# Offline security benchmark
python -m packages.eval_harness.cli bench --offline

# Verify the committed sample evidence bundle offline
python -m packages.ledger.cli verify evidence-pack/05-verifiable-receipts/evidence.json \
  --trusted-fingerprint "$(cat evidence-pack/05-verifiable-receipts/trusted-fingerprint.txt)"

# Type check & build UI bundle
cd ui && npm ci && npx tsc --noEmit && npm run build
```

---

## Measured Benchmarks & Verification

Metrics below are recorded from `evidence-pack/04-security-benchmark.json`, Stage 5 `pytest -q`, and the live Render Free deployment:

| Check / Metric | Measured Result | Scope & Notes |
| --- | --- | --- |
| Regression suite (`pytest -q`) | **95 passed** | Unit, integration, P0/P1 workbench & Stage 5 review fixes |
| Benign false-positive rate | **0.00% (`0 / 65`)** | `25 / 25` benign workflows completed (`100.0%`) |
| Policy-denial scenarios | **4 / 4** (`HTTP 403`) | Ack without declassification, declined refund, scope escalation, manifest drift |
| Fail-closed validation checks | **10 / 10** | Malformed JSON, depth `33`, fractional JSON, missing/expired proof, empty scope |
| Enforcement-core latency (`1,000` samples) | **6.60 ms** p50 (`13.43 ms` p95 / `15.88 ms` p99) | Passport chain, IFC, Cedar PDP & durable audit |
| In-process ASGI round trip (`1,000` samples) | **21.21 ms** p50 (`42.76 ms` p95 / `49.70 ms` p99) | Full request boundary, nonce store, mock dispatch & outcome write |
| Offline ledger verification | **2,501 receipts / 46 ledgers** (`100.0%`) | Plus `33` signed receipts exported from live Render and verified (`VALID`) |
| Attack block rate (aggregate) | **Unmeasured** | `adversarial_cases_executed: 0` in benchmark corpus (`95` regression tests active) |

---

## Honest Threat-Model Boundaries

- **Single-host external integrity:** `packages/memory_fw` assumes a trusted host, TCB process, in-memory HMAC key, and external integrity storage; coordinated rollback of both SQLite and external integrity files or full host compromise is out of scope (see [`SECURITY.md`](SECURITY.md) and [`docs/threat-model.md`](docs/threat-model.md)).
- **Accepted residual risks (`docs/lifecycle/05-review.md`):**
  - **R5 (Deferred):** Custom routing values registered after firewall construction remain quarantined (`DENY`, active row preserved), though source-classification granularity is deferred until a trusted proxy-to-firewall provenance handoff interface is added.
  - **R1 (Residual simultaneous termination):** Experiment worker directories are reclaimed on parent shutdown and on supervisor pipe loss; simultaneous forcible termination of both parent and child requires filesystem reset.
- **Aggregate attack block rate:** Left unmeasured (`null` in `evidence-pack/04-security-benchmark.json`); empirical enforcement coverage is established via the `95` deterministic pytest regression/adversarial cases and `4/4` policy denials.
- **Render Free storage:** Ephemeral filesystem (`storage: "ephemeral"`); export `evidence.json` before spin-down to preserve receipts.
