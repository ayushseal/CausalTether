# Stage 8 · Automate

## Public-repository CI

The [CI workflow](../../.github/workflows/ci.yml) runs on pushes to `main` and pull requests targeting `main`. It uses a standard GitHub-hosted Ubuntu runner, which is free for public repositories, with Python 3.12 and read-only repository permissions. The workflow needs no `OPENAI_API_KEY` or model calls. Dependency installation uses package registries. Tests and the benchmark run against offline synthetic fixtures. [GitHub Actions billing and usage](https://docs.github.com/en/actions/concepts/billing-and-usage)

Use the **Regression checks** job as a required status check on `main` to enforce the gate before merging. The job runs the following checks.

- `ruff check .` and `ruff format --check .`
- `mypy --strict packages/`
- `pytest -q --tb=short`
- `python -m packages.ledger.cli verify` against the committed sample in `evidence-pack/05-verifiable-receipts/`, using its separate trusted fingerprint fixture
- `python -m packages.eval_harness.cli bench --offline --output /tmp/benchmark.json` with a temporary sample directory
- `npm ci && npx tsc --noEmit && npm run build` from `ui/` once `ui/package.json` exists, using Node 24 and the UI lockfile

The benchmark gate checks completion of every benign workflow, expected policy denials and fail-closed validation, and verifies the generated receipt bundles. It writes a fresh sample outside the checkout so the committed ledger fixture stays intact. Latency varies by runner and is recorded for inspection. The [committed benchmark](../../evidence-pack/04-security-benchmark.json) reports zero adversarial cases and leaves the attack-block rate unmeasured.

Download `security-benchmark` from the workflow run's **Artifacts** section. The upload retains `benchmark.json` for seven days and also runs when the benchmark exits with a failed gate after writing its report.

## Codex Cloud PR review

Where Codex Cloud code review is available, connect the repository and enable automatic PR review or request it with `@codex review`. Reviewers can use `AGENTS.md`, the threat model, and the prior security review to assess changes across trust boundaries and spot missing regression evidence. GitHub Actions supplies the repeatable merge check. Maintainers evaluate the review findings and decide what to merge. [OpenAI Codex code review guidance](https://developers.openai.com/blog/custom-code-review-rules-for-codex)

## Container scaffold

The [Render Blueprint](../../render.yaml) declares one Free Docker web service with `/api/health` as its health check. Set separate private values for `AEGIS_WORKBENCH_OPERATOR` and `AEGIS_APPROVAL_OPERATOR` during setup. One non-root Uvicorn worker binds to `0.0.0.0` on Render's `PORT`, with port 8000 as the default. Node and build dependencies stay in the build stages. The runtime serves `ui/dist` when a UI build is present. [Render Blueprint reference](https://render.com/docs/blueprint-spec) [Render port binding](https://render.com/docs/web-services#port-binding)

Locally, `docker compose up --build` binds the same service at `127.0.0.1:8000` with a read-only root filesystem, a read-only policy mount, and writable `/tmp` for disposable state. The Compose health check also inspects `policy_valid`. Storage limits and experiment cleanup risks are described in [SECURITY.md](../../SECURITY.md).
