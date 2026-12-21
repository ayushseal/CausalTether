"""Acceptance tests for signed evidence and offline verification."""

import json
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from packages.ledger import Ledger
from packages.ledger.models import (
    AuthenticationChecks,
    AuthorizationChecks,
    LedgerEvent,
    Verdict,
)
from packages.passport.canonical import canonical_json
from packages.passport.keys import generate_signing_key


@pytest.fixture
def ledger(tmp_path):
    with Ledger(
        tmp_path / "ledger.sqlite", "run", "issuer", generate_signing_key()
    ) as ledger:
        for sequence, code in enumerate(("FIRST_FIXTURE", "SECOND_FIXTURE"), 1):
            receipt = ledger.append(
                LedgerEvent(
                    version=1,
                    event_id=f"event-{sequence}",
                    sequence=sequence,
                    run_id="run",
                    occurred_at=10 + sequence,
                    kind="AUTHORIZATION",
                    request_sha256=None,
                    tenant_id=None,
                    human_sub=None,
                    agent_id=None,
                    passport_id=None,
                    task_id=None,
                    policy_sha256="a" * 64,
                    manifest_sha256=None,
                    provenance_ids=[],
                    verdict=Verdict(
                        decision="DENY",
                        reason="FIXTURE",
                        ledger_receipt_id=f"event-{sequence}",
                        authentication=AuthenticationChecks(
                            passport_signature="FAIL",
                            expiry="NOT_EVALUATED",
                            wire_proof="NOT_EVALUATED",
                        ),
                        authorization=AuthorizationChecks(
                            parent_child_scope="NOT_EVALUATED",
                            policy_decision="NOT_EVALUATED",
                            provenance="NOT_EVALUATED",
                            manifest="NOT_EVALUATED",
                            approval="NOT_EVALUATED",
                        ),
                    ),
                    related_event_id=None,
                    detail_code=code,
                )
            )
            assert receipt.event.event_id == receipt.event.verdict.ledger_receipt_id
        yield ledger


def _verify(path, fingerprint):
    args = [sys.executable, "-m", "packages.ledger.cli", "verify", str(path)]
    if fingerprint is not None:
        args.extend(["--trusted-fingerprint", fingerprint])
    result = subprocess.run(args, capture_output=True, text=True, check=False)
    return result, json.loads(result.stdout)


def test_in_memory_hash_chain_and_ed25519_signatures_verify(ledger, tmp_path):
    with sqlite3.connect(tmp_path / "ledger.sqlite") as observer:
        assert observer.execute("PRAGMA journal_mode").fetchone() == ("wal",)
    receipts = list(ledger.receipts())
    assert len(receipts) == 2
    assert [row.event.sequence for row in receipts] == [1, 2]
    assert receipts[0].previous_hash == "0" * 64
    assert receipts[1].previous_hash == receipts[0].receipt_hash
    report = ledger.verify(checked_at=20)
    assert (report.chain, report.signatures, report.status) == ("PASS", "PASS", "VALID")


def test_evidence_json_verifies_offline_with_independent_public_key(ledger, tmp_path):
    fingerprint = ledger.public_key.fingerprint_sha256
    path = tmp_path / "evidence.json"
    ledger.export(path, exported_at=20)
    result, report = _verify(path, fingerprint)
    assert result.returncode == 0
    assert report["status"] == "VALID"
    assert report["event_count"] == 2
    assert all(
        report[check] == "PASS"
        for check in ("chain", "signatures", "checkpoint", "trusted_key")
    )
    result, report = _verify(path, "a" * 64)
    assert result.returncode != 0
    assert report["status"] == "UNTRUSTED"


def test_one_byte_evidence_copy_change_fails_without_changing_live_ledger(
    ledger, tmp_path
):
    fingerprint = ledger.public_key.fingerprint_sha256
    original_path = tmp_path / "evidence.json"
    altered_path = tmp_path / "evidence-copy.json"
    ledger.export(original_path, exported_at=20)
    original = original_path.read_bytes()
    altered = original.replace(b"SECOND_FIXTURE", b"SECONd_FIXTURE", 1)
    altered_path.write_bytes(altered)
    assert len(original) == len(altered)
    assert sum(a != b for a, b in zip(original, altered, strict=True)) == 1
    before = ledger.checkpoint(created_at=20)
    result, report = _verify(altered_path, fingerprint)
    assert result.returncode != 0
    assert report["status"] == "INVALID"
    assert report["chain"] == "FAIL"
    assert "$.events[1].event" in result.stderr
    assert "event-2" in result.stderr
    assert original_path.read_bytes() == original
    assert _verify(original_path, fingerprint)[1]["status"] == "VALID"
    assert ledger.checkpoint(created_at=20) == before
    assert ledger.verify(checked_at=20).status == "VALID"


@pytest.mark.parametrize(
    ("old", "new", "path"),
    [
        (b'"exported_at":20', b'"exported_at":21', "$.exported_at"),
        (b'"checked_at":20', b'"checked_at":21', "$.verification_report.checked_at"),
        (b'"created_at":20', b'"created_at":21', "$.checkpoint.claims.created_at"),
        (b'"sequence":2', b'"sequence":3', "$.events[1].event.sequence"),
        (
            b'"detail_code":"FIRST_FIXTURE"',
            b'"detail_code": "FIRST_FIXTURE"',
            "$.events[0]",
        ),
    ],
)
def test_evidence_metadata_and_canonical_bytes_are_checked(
    ledger, tmp_path, old, new, path
):
    evidence = tmp_path / "evidence.json"
    ledger.export(evidence, exported_at=20)
    raw = evidence.read_bytes()
    assert old in raw
    evidence.write_bytes(raw.replace(old, new, 1))
    result, report = _verify(evidence, ledger.public_key.fingerprint_sha256)
    assert result.returncode != 0
    assert report["status"] == "INVALID"
    assert path in result.stderr


@pytest.mark.parametrize("change", ["omit", "reorder"])
def test_removed_or_reordered_receipts_fail(ledger, tmp_path, change):
    evidence = tmp_path / "evidence.json"
    ledger.export(evidence, exported_at=20)
    bundle = json.loads(evidence.read_bytes())
    receipts = bundle["events"]
    bundle["events"] = receipts[:1] if change == "omit" else receipts[::-1]
    evidence.write_bytes(canonical_json(bundle))
    result, report = _verify(evidence, ledger.public_key.fingerprint_sha256)
    assert result.returncode != 0
    assert report["chain"] == "FAIL"


def test_corrupt_prefix_cannot_be_extended(ledger, tmp_path):
    receipt = list(ledger.receipts())[-1]
    raw_next = receipt.event.model_dump()
    raw_next.update(event_id="event-3", sequence=3)
    raw_next["verdict"]["ledger_receipt_id"] = "event-3"
    with sqlite3.connect(tmp_path / "ledger.sqlite") as writer:
        writer.execute("DELETE FROM ledger_events WHERE sequence = 1")
    with pytest.raises(ValueError, match=r"events\[0\]\.event\.sequence"):
        ledger.append(LedgerEvent.model_validate(raw_next))
    with sqlite3.connect(tmp_path / "ledger.sqlite") as observer:
        assert observer.execute("SELECT sequence FROM ledger_events").fetchall() == [
            (2,)
        ]


def test_concurrent_append_allocates_sequence_and_revalidates_cross_connection(
    ledger, tmp_path
):
    template = list(ledger.receipts())[-1].event
    ready = Barrier(2, timeout=5)

    def append(writer, name):
        ready.wait()

        def build(sequence):
            fields = template.model_dump()
            fields.update(event_id=name, sequence=sequence)
            fields["verdict"]["ledger_receipt_id"] = name
            return LedgerEvent.model_validate(fields)

        return writer.append_next(build)

    parallel_db = tmp_path / "parallel.sqlite"
    signer = generate_signing_key()
    with (
        Ledger(parallel_db, "run", "issuer", signer) as first_writer,
        Ledger(parallel_db, "run", "issuer", signer) as second_writer,
        ThreadPoolExecutor(max_workers=2) as pool,
    ):
        first = pool.submit(append, first_writer, "concurrent-first")
        second = pool.submit(append, second_writer, "concurrent-second")
        receipts = sorted(
            [first.result(timeout=10), second.result(timeout=10)],
            key=lambda receipt: receipt.event.sequence,
        )
        assert [receipt.event.sequence for receipt in receipts] == [1, 2]
        assert receipts[1].previous_hash == receipts[0].receipt_hash
        assert first_writer.verify(checked_at=20).status == "VALID"
