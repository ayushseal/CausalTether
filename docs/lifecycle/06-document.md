# Stage 6 · Document

Stage 6 finalizes top-level repository documentation, lifecycle traceability across Stages 1–8, and the audit-ready Evidence Pack mapping every engineering and security invariant to committed artifacts.

## Scope Completed (Without Demo GIF/Video Recording)

Per operator direction, Stage 6 shipped complete written, empirical, and cryptographic evidence artifacts without recording a screen-capture GIF or video:

- **Top-Level [`README.md`](../../README.md):** Live Render URL (`https://causaltether.onrender.com/`), ~45–60s free-tier cold-start and disposable-session notice, 1-command `docker compose up --build` quickstart, 4-gate execution boundary summary, verified benchmark metrics from `evidence-pack/04-security-benchmark.json`, and explicit threat-model boundaries.
- **Stage 7 Deployment Record ([`docs/lifecycle/07-ship.md`](07-ship.md)):** Live endpoint smoke results (`/` `200`, `/api/health` `policy_valid: true`, `/api/public-key`, `S01`–`S04`, Wire `200`/`409`/`401`, Experiment sandbox, and `33`-receipt offline CLI verification) plus the `Dockerfile` `/app/policies` `0555` fix (`f7dd012`).
- **Executive Index ([`evidence-pack/00-executive-index.md`](../../evidence-pack/00-executive-index.md)):** Cross-references every security invariant (`AGENTS.md` / `SECURITY.md`), lifecycle stage, PR `#1`–`#9`, `02-codex-usage-ledger.csv`, `codex-code-review-settings.png`, and verifiable receipt bundles.
- **Codex & Agent Execution Ledger ([`evidence-pack/02-codex-usage-ledger.csv`](../../evidence-pack/02-codex-usage-ledger.csv)):** Updated with Stage 6–7 completion outcome while preserving recorded Codex quota snapshots.

## Verification

All documentation updates sit outside the TCB (`packages/*`) and were validated under the full CI gate (`ruff check .`, `ruff format --check .`, `mypy --strict packages/`, `pytest -q`, `packages.ledger.cli verify`, `bench --offline`, and `ui/` TypeScript + Vite build).
