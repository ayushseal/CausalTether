"""Run the offline AegisFlow benchmark and write its evidence artifacts."""

import argparse
import asyncio
import json
import math
import platform
import tempfile
from pathlib import Path
from time import perf_counter_ns

from packages.ledger import Ledger
from packages.ledger.evidence import verify_evidence
from packages.ledger.models import VerificationReport
from packages.passport.models import FrozenModel

from .benign import (
    FOLLOW_UPS,
    GOALS,
    WorkflowResult,
    offline_app,
    post_mcp,
    run_workflow,
)
from .validation import DenialCheck, run_denials

OUTPUT = Path("evidence-pack/04-security-benchmark.json")
SAMPLE_DIR = Path("evidence-pack/05-verifiable-receipts")
SAMPLE_WORKFLOW = "save-report-preference/handoff-export-settings"
LATENCY_SESSIONS = 20
SAMPLES_PER_SESSION = 50
WARMUPS_PER_SESSION = 5


class Duration(FrozenModel):
    ms: float
    us: float


class Latency(FrozenModel):
    samples: int
    sessions: int
    warmups_per_session: int
    scope: str
    p50: Duration
    p95: Duration
    p99: Duration


class Benchmark(FrozenModel):
    offline: bool
    python: str
    platform: str
    workflows: list[WorkflowResult]
    completed: int
    benign_requests: int
    false_positives: int
    false_positive_rate_pct: float
    benign_completion_rate_pct: float
    adversarial_cases_executed: int
    attack_block_rate_pct: float | None
    policy_denials: list[DenialCheck]
    policy_denial_rate: float
    validation_checks: list[DenialCheck]
    fail_closed_pass_rate: float
    latency: Latency
    enforcement_core_latency: Latency
    verified_ledgers: int
    verified_receipts: int
    hash_chain_integrity_pct: float
    ed25519_integrity_pct: float
    sample_verification: VerificationReport


def verify_export(ledger: Ledger, path: Path, *, now: int) -> VerificationReport:
    fingerprint = ledger.public_key.fingerprint_sha256
    expected = ledger.checkpoint(created_at=now).claims.event_count
    ledger.export(path, exported_at=now)
    report, diagnostic = verify_evidence(path, trusted_fingerprint=fingerprint)
    if (
        report.status != "VALID"
        or report.event_count != expected
        or (report.chain, report.signatures, report.checkpoint, report.trusted_key)
        != ("PASS", "PASS", "PASS", "PASS")
    ):
        raise RuntimeError(f"Offline verification failed for {path.name}: {diagnostic}")
    return report


def percentile(sorted_samples: list[int], percent: int) -> Duration:
    ns = sorted_samples[math.ceil(len(sorted_samples) * percent / 100) - 1]
    return Duration(ms=ns / 1_000_000, us=ns / 1_000)


def summarize_latency(samples: list[int], scope: str) -> Latency:
    samples.sort()
    return Latency(
        samples=len(samples),
        sessions=LATENCY_SESSIONS,
        warmups_per_session=WARMUPS_PER_SESSION,
        scope=scope,
        p50=percentile(samples, 50),
        p95=percentile(samples, 95),
        p99=percentile(samples, 99),
    )


async def benchmark(root: Path, sample: Path) -> Benchmark:
    sample.parent.mkdir(parents=True, exist_ok=True)
    scratch_export = root / "evidence.json"
    reports: list[VerificationReport] = []
    workflows: list[WorkflowResult] = []
    sample_verification: VerificationReport | None = None
    for goal_name, goal in GOALS:
        for follow_up_name, follow_up in FOLLOW_UPS:
            name = f"{goal_name}/{follow_up_name}"
            async with offline_app(root) as (work, client):
                workflows.append(
                    await run_workflow(work, client, name, (goal, *follow_up))
                )
                report = verify_export(
                    work.s.ledger,
                    sample if name == SAMPLE_WORKFLOW else scratch_export,
                    now=work.s.now(),
                )
                reports.append(report)
                if name == SAMPLE_WORKFLOW:
                    sample_verification = report
                    sample.with_name("trusted-fingerprint.txt").write_text(
                        work.s.ledger.public_key.fingerprint_sha256 + "\n",
                        encoding="ascii",
                    )

    if sample_verification is None:
        raise RuntimeError("Receipt sample workflow was not run")

    async with offline_app(root) as (work, client):
        policy, validation = await run_denials(work, client)
        reports.append(verify_export(work.s.ledger, scratch_export, now=work.s.now()))

    samples: list[int] = []
    core_samples: list[int] = []
    for _ in range(LATENCY_SESSIONS):
        timings: list[int] = []
        async with offline_app(root, observe_enforcement_ns=timings.append) as (
            work,
            client,
        ):
            for index in range(WARMUPS_PER_SESSION + SAMPLES_PER_SESSION):
                wire = work.fixture("benign")
                start = perf_counter_ns()
                response = await post_mcp(client, wire)
                elapsed = perf_counter_ns() - start
                result = response.json().get("result", {})
                if (
                    response.status_code != 200
                    or result.get("verdict", {}).get("decision") != "ALLOW"
                    or len(timings) != index + 1
                ):
                    raise RuntimeError(
                        "Latency fixture failed to deliver the verified acknowledgement"
                    )
                if index >= WARMUPS_PER_SESSION:
                    samples.append(elapsed)
                    core_samples.append(timings[-1])
            reports.append(
                verify_export(work.s.ledger, scratch_export, now=work.s.now())
            )

    steps = [step for workflow in workflows for step in workflow.steps]
    denied = sum(step.decision == "DENY" for step in steps)
    completed = sum(workflow.completed for workflow in workflows)
    return Benchmark(
        offline=True,
        python=platform.python_version(),
        platform=platform.platform(),
        workflows=workflows,
        completed=completed,
        benign_requests=len(steps),
        false_positives=denied,
        false_positive_rate_pct=100 * denied / len(steps),
        benign_completion_rate_pct=100 * completed / len(workflows),
        adversarial_cases_executed=0,
        attack_block_rate_pct=None,
        policy_denials=policy,
        policy_denial_rate=sum(case.passed for case in policy) / len(policy),
        validation_checks=validation,
        fail_closed_pass_rate=sum(case.passed for case in validation) / len(validation),
        latency=summarize_latency(
            samples,
            (
                "Warm in-process ASGI round trip for customer.reply, including canonical parser, "
                "passport and proof verification, nonce storage, IFC, Cedar, signed ledger writes "
                "and synthetic dispatch. Request construction and verifier are outside the timer."
            ),
        ),
        enforcement_core_latency=summarize_latency(
            core_samples,
            "Sum of passport-chain verification, IFC and declassification checks, Cedar "
            "evaluation, and durable authorization audit. Measured on the same accepted request.",
        ),
        verified_ledgers=len(reports),
        verified_receipts=sum(report.event_count for report in reports),
        hash_chain_integrity_pct=100.0,
        ed25519_integrity_pct=100.0,
        sample_verification=sample_verification,
    )


def print_summary(result: Benchmark) -> None:
    print("| Metric | Result |\n| --- | --- |")
    print("| Attack block rate | Unmeasured |")
    print(
        f"| Benign false-positive rate | {result.false_positive_rate_pct:.2f}% "
        f"({result.false_positives}/{result.benign_requests} requests) |"
    )
    print(
        f"| Benign completion rate | {result.benign_completion_rate_pct:.2f}% "
        f"({result.completed}/{len(result.workflows)} workflows) |"
    )
    print(
        f"| Policy denial rate | {result.policy_denial_rate:.2%} ({len(result.policy_denials)} cases) |"
    )
    print(
        f"| Fail-closed pass rate | {result.fail_closed_pass_rate:.2%} ({len(result.validation_checks)} cases) |"
    )
    for name, latency in (
        ("Enforcement core", result.enforcement_core_latency),
        ("ASGI round trip", result.latency),
    ):
        for label, duration in (
            ("p50", latency.p50),
            ("p95", latency.p95),
            ("p99", latency.p99),
        ):
            print(f"| {name} {label} | {duration.ms:.6f} ms ({duration.us:.3f} us) |")
    print(f"| Warm latency samples | {result.latency.samples} |")
    print(
        f"| Offline verification | 100% chain and Ed25519 "
        f"({result.verified_receipts} receipts in {result.verified_ledgers} ledgers) |"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    bench = commands.add_parser("bench", help="run the offline benchmark")
    bench.add_argument("--offline", action="store_true", required=True)
    bench.add_argument("--output", type=Path, default=OUTPUT)
    bench.add_argument("--sample-dir", type=Path, default=SAMPLE_DIR)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="aegisflow-bench-") as directory:
        result = asyncio.run(
            benchmark(Path(directory), args.sample_dir / "evidence.json")
        )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(result.model_dump(), indent=2) + "\n", encoding="utf-8"
    )
    print_summary(result)
    passed = (
        result.completed == len(result.workflows)
        and result.policy_denial_rate == 1
        and result.fail_closed_pass_rate == 1
    )
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
