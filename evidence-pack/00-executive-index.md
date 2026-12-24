# CausalTether Executive Evidence Index

This index maps every lifecycle stage, security invariant, and verification artifact in `ayushseal/CausalTether` to its committed source files and pull requests.

**Live Deployment:** https://causaltether.onrender.com/ (Render Free Docker service, commit `f7dd012` / PR #9 docs)

---

## Lifecycle & Pull Request Traceability

| Stage | Scope | PR / Commit | Primary Artifacts |
| --- | --- | --- | --- |
| **Stage 1 · Understand** | Threat model, `pyproject.toml`, Cedar smoke check | [PR #1](https://github.com/ayushseal/CausalTether/pull/1) | [`docs/threat-model.md`](../docs/threat-model.md), [`docs/lifecycle/01-understand.md`](../docs/lifecycle/01-understand.md), [`03-agents-md-and-skills/day01-status.txt`](03-agents-md-and-skills/day01-status.txt) |
| **Stage 2 · Plan** | Architecture plan, scoped `AGENTS.md`, skills, 21 TDD xfails | [PR #2](https://github.com/ayushseal/CausalTether/pull/2) | [`docs/plan.md`](../docs/plan.md), [`docs/lifecycle/02-plan.md`](../docs/lifecycle/02-plan.md), [`AGENTS.md`](../AGENTS.md) |
| **Stage 3 · Build** | Cryptographic kernel, IFC, Memory FW, MCP proxy, Ledger | [PR #3](https://github.com/ayushseal/CausalTether/pull/3) | [`packages/passport/`](../packages/passport/), [`packages/ifc/`](../packages/ifc/), [`packages/memory_fw/`](../packages/memory_fw/), [`packages/mcp_proxy/`](../packages/mcp_proxy/), [`packages/ledger/`](../packages/ledger/), [`docs/lifecycle/03-build.md`](../docs/lifecycle/03-build.md) |
| **Stage 4 · Test** | Offline eval harness, 9x latency optimization, 79 tests | [PR #4](https://github.com/ayushseal/CausalTether/pull/4) | [`packages/eval_harness/`](../packages/eval_harness/), [`docs/lifecycle/04-test.md`](../docs/lifecycle/04-test.md), [`04-security-benchmark.json`](04-security-benchmark.json), [`05-verifiable-receipts/`](05-verifiable-receipts/) |
| **P1 Backend** | Editable params, S04 rug pull, isolated experiments, replay | [PR #5](https://github.com/ayushseal/CausalTether/pull/5) | [`packages/mcp_proxy/experiments.py`](../packages/mcp_proxy/experiments.py), [`packages/mcp_proxy/workbench.py`](../packages/mcp_proxy/workbench.py), [`tests/test_p1_workbench.py`](../tests/test_p1_workbench.py) |
| **Stage 5 · Review** | Cross-tier TCB audit, `R1`–`R4` fixes (`R5` deferred), 95 tests | [PR #6](https://github.com/ayushseal/CausalTether/pull/6) | [`docs/lifecycle/05-review.md`](../docs/lifecycle/05-review.md), [`tests/test_review_regressions.py`](../tests/test_review_regressions.py), refreshed [`04-security-benchmark.json`](04-security-benchmark.json) |
| **Stage 8 · Automate** | GitHub Actions CI gate, `SECURITY.md`, Render Blueprint | [PR #7](https://github.com/ayushseal/CausalTether/pull/7) | [`.github/workflows/ci.yml`](../.github/workflows/ci.yml), [`SECURITY.md`](../SECURITY.md), [`render.yaml`](../render.yaml), [`docs/lifecycle/08-automate.md`](../docs/lifecycle/08-automate.md) |
| **UI Playground** | 5-stage landing, telemetry dashboard, smoked-glass console | [PR #8](https://github.com/ayushseal/CausalTether/pull/8) | [`ui/`](../ui/), [`.gitignore`](../.gitignore) |
| **Stage 7 Fix & Docs** | Non-root `/app/policies` `0555` fix, README, Stage 6/7 docs | `f7dd012` + **PR #9** | [`Dockerfile`](../Dockerfile), [`README.md`](../README.md), [`docs/lifecycle/06-document.md`](../docs/lifecycle/06-document.md), [`docs/lifecycle/07-ship.md`](../docs/lifecycle/07-ship.md) |

---

## Codex Capability & Governance Proof

- **Model, Reasoning Effort & Sandbox Snapshots:** Recorded chronologically in [`02-codex-usage-ledger.csv`](02-codex-usage-ledger.csv) and initial status log [`03-agents-md-and-skills/day01-status.txt`](03-agents-md-and-skills/day01-status.txt).
- **Automated PR Code Review Instructions:** [`AGENTS.md`](../AGENTS.md) and [`SECURITY.md`](../SECURITY.md) wired directly into GitHub Codex repository review settings — see screenshot [`03-agents-md-and-skills/codex-code-review-settings.png`](03-agents-md-and-skills/codex-code-review-settings.png).

---

## Offline Cryptographic Proof Artifacts

- **Committed Evidence Sample:** [`05-verifiable-receipts/evidence.json`](05-verifiable-receipts/evidence.json) paired with its independently recorded fingerprint [`05-verifiable-receipts/trusted-fingerprint.txt`](05-verifiable-receipts/trusted-fingerprint.txt) (verified in CI on every push/PR).
- **Latest Benchmark Report:** [`04-security-benchmark.json`](04-security-benchmark.json) — `0.00%` benign FPR (`0 / 65`), `4 / 4` policy denials, `10 / 10` fail-closed validation checks, `6.60 ms` core p50 (`21.21 ms` ASGI p50), and `2,501` receipts verified across `46` ledgers (`100.0%`).
- **Live Render Verification (`https://causaltether.onrender.com/`):** Verified `policy_valid: true`, `S01`–`S04`, Wire `200`/`409`/`401`, isolated experiment sandbox, and local CLI verification (`status: "VALID"`) of `33` live-exported receipts (documented in [`docs/lifecycle/07-ship.md`](../docs/lifecycle/07-ship.md); demo GIF/video omitted by user request).
