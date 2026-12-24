# Stage 7 · Ship (Render Free Deployment Verification)

## Live Deployment

- **Service URL:** https://causaltether.onrender.com/
- **UI Routes:** `/#/` (Landing), `/#/dashboard` (Telemetry Dashboard), `/#/console` (Operations Console)
- **API Health & Key Endpoints:** `/api/health`, `/api/public-key`
- **Deployed Commit on `main`:** `f7dd012` (fixing `/app/policies` permissions on top of PR #8 merge `598995c`)

## Container & Permission Verification

Render Free built the multi-stage container from `Dockerfile`:

1. **Frontend Stage (`node:24-bookworm-slim`):** Ran `npm ci && npm run build` inside `ui/` using `ui/package-lock.json` and copied `/out/ui/dist` into runtime `/app/ui/dist` (matching `STATIC_DIRECTORY` in `packages/mcp_proxy/app.py`).
2. **Python Stage (`python:3.12-slim`):** Installed runtime dependencies from `pyproject.toml` including pinned `cedarpy==4.12.2`.
3. **Runtime Permission Fix (`f7dd012`):** Initial Render deployment surfaced `policy_valid: false` on `/api/health` because `COPY --chown=0:0 --chmod=0444 ... policies/` left `/app/policies` without directory traverse permission (`+x`) for unprivileged `USER 65534:65534`. Updating `Dockerfile` to `chmod 0555 /app/policies && chmod 0444 /app/policies/*` resolved this immediately.

## Live Smoke Verification (`https://causaltether.onrender.com/`)

Executed an automated end-to-end smoke check (`render_smoke_check.py`) against the deployed Render HTTPS endpoint after commit `f7dd012` went live:

| Endpoint / Flow | Observed Result |
| --- | --- |
| `GET /` (compiled `ui/dist`) | `HTTP 200` (contains `CausalTether`) |
| `GET /api/health` | `HTTP 200`, `policy_valid: true`, `storage: "ephemeral"` |
| `GET /api/public-key` | `HTTP 200`, `key_id: "ledger"`, SHA-256 fingerprint returned |
| `S01` Ticket #402 (`protected` / `benign` / `experiment`) | `HTTP 403` / `HTTP 200` / isolated worker (`experiment_mode: true`, distinct `policy_sha256`), `DELETE` `HTTP 204` |
| `S02` Payment (`protected` / OOB `approve` / `wire` / `swap`) | `HTTP 403` / `PENDING -> APPROVED` / Wire Fresh `200`, Replay `409`, 1-Byte Tamper `401` / Swapped Destination `401` |
| `S03` Memory (`protected` / `simulate-tamper` / `rollback`) | `HTTP 403` / `HTTP 403` / `HTTP 200` (`bank_routing` + `quarantine` verified) |
| `S04` Manifest Drift (`protected` / clean sibling) | `HTTP 403` (`MANIFEST_MISMATCH`) / `HTTP 200` |
| `GET /api/ledger/export/{session_id}` + local CLI | `33` signed receipts verified via `python -m packages.ledger.cli verify` → `status: "VALID"`, exit code `0` |

## Capacity & Disposable-Session Boundaries

- Render Free provides **512 MB RAM** and **ephemeral container storage**. The full 33-receipt + isolated experiment worker smoke suite completed inside the live container with zero OOM restarts (`MAX_ACTIVE_EXPERIMENTS = 2`, 1 Uvicorn worker). Exact Render Dashboard Metrics RSS peak was not scraped programmatically and should be checked directly in the Render Metrics tab.
- Inactivity spins the Free instance down (`~45–60s` cold wake), wiping `/tmp` SQLite, nonce, memory baseline, and ledger state. Export `evidence.json` and save its `--trusted-fingerprint` before reset to retain offline cryptographic proofs.
