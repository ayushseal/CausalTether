"""Benign concurrency, JSON profile, and exported receipt verification."""

import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from random import Random
from threading import Barrier

import pytest

from packages.eval_harness.benign import scoped_read
from packages.passport import canonical_json, parse_json


def _concurrent_claims(claim):
    ready = Barrier(2, timeout=5)

    def worker():
        ready.wait()
        return claim()

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(worker) for _ in range(2)]
        return sorted(future.result(timeout=10) for future in futures)


def test_nonce_insert_is_atomic_across_sqlite_connections(proxy):
    session = proxy.session
    key = ("tenant", "passport", "local-storage-fixture")
    assert _concurrent_claims(lambda: session.consume_nonce(*key)) == [False, True]
    with session.transaction() as db:
        assert db.execute(
            "SELECT tenant, passport, nonce FROM consumed_nonces"
        ).fetchall() == [key]


def test_approval_claim_is_atomic_across_sqlite_connections(proxy):
    session = proxy.session
    payment = proxy.work.fixture("payment")
    approval = session.pending(payment.body, payment.chain)
    event = session.decide(approval, True)
    assert event.verdict.decision == "ALLOW"

    def claim():
        with session.transaction() as db:
            return session.consume_approval(db, approval)

    assert _concurrent_claims(claim) == [False, True]
    with session.transaction() as db:
        assert db.execute(
            "SELECT status FROM approvals WHERE id=?", (approval,)
        ).fetchone() == ("USED",)
    assert any(receipt.event == event for receipt in session.ledger.receipts())
    assert session.targets.refunds == []


def test_independent_scoped_reads_keep_identity_and_receipts(proxy):
    direct = scoped_read(proxy.work, "read-account")
    delegated = scoped_read(proxy.work, "delegate-account")
    ready = Barrier(2, timeout=5)

    def post(wire):
        ready.wait()
        return proxy.request("POST", "/mcp", content=wire.body, headers=wire.headers)

    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(post, (direct, delegated)))

    ledger = {
        entry.event.event_id: entry.event for entry in proxy.session.ledger.receipts()
    }
    receipt_ids = set()
    for response, passport in zip(responses, (direct, delegated), strict=True):
        assert response.status_code == 200
        result = response.json()["result"]
        assert [row["value"] for row in result["value"]] == ["VERIFIED_ACCOUNT_01"]
        verdict = result["verdict"]
        assert verdict["decision"] == "ALLOW"
        receipt = ledger[verdict["ledger_receipt_id"]]
        assert receipt.passport_id == passport.chain.passports[-1].claims.passport_id
        assert receipt.verdict.model_dump() == verdict
        assert any(
            event.related_event_id == receipt.event_id
            and event.detail_code == "COMPLETED"
            for event in ledger.values()
        )
        receipt_ids.add(receipt.event_id)
    assert len(receipt_ids) == proxy.session.dispatches == 2


@pytest.mark.parametrize(
    "value", ["two words", "tab\tline\n", "café", "cafe\u0301", "文 😀"]
)
def test_canonical_json_preserves_valid_unicode_and_string_whitespace(value):
    raw = canonical_json({"text": value})
    assert parse_json(raw, require_canonical=True) == {"text": value}


def test_seeded_canonical_round_trips():
    random = Random(402)
    alphabet = "abcd ée\u0301文😀 \t\r\n"
    for _ in range(128):
        value = {
            "text": "".join(random.choices(alphabet, k=random.randrange(64))),
            "count": random.randint(-(2**53 - 1), 2**53 - 1),
        }
        raw = canonical_json(value)
        assert parse_json(raw, require_canonical=True) == value
        assert canonical_json(parse_json(raw)) == raw


@pytest.mark.parametrize("text", ["0.0", "1.25", "1e0", "-2E3", "9007199254740992"])
def test_integer_profile_rejects_unsupported_json_numbers(text):
    with pytest.raises(ValueError):
        parse_json(f'{{"value":{text}}}'.encode())


def test_depth_boundary_and_signed_rejection(proxy):
    def nested_object(depth):
        return b'{"child":' * depth + b"0" + b"}" * depth

    assert canonical_json(parse_json(nested_object(32))) == nested_object(32)
    response = proxy.request(
        "POST",
        "/mcp",
        content=nested_object(33),
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 400
    verdict = response.json()["error"]["data"]["verdict"]
    assert verdict["reason"] == "JSON_DEPTH_LIMIT"
    assert verdict["decision"] == "DENY"
    assert verdict["authentication"]["passport_signature"] == "NOT_EVALUATED"
    recorded = list(proxy.session.ledger.receipts())[-1].event
    assert recorded.verdict.model_dump() == verdict
    assert proxy.session.dispatches == 0


def test_export_cli_rejects_one_changed_byte_without_modifying_original(
    proxy, tmp_path
):
    assert proxy.submit(proxy.work.fixture("benign"))["status"] == 200
    ledger = proxy.session.ledger
    original = tmp_path / "evidence.json"
    ledger.export(original, exported_at=proxy.session.now())
    original_bytes = original.read_bytes()
    altered = tmp_path / "altered.json"
    marker = b'"receipt_hash":"'
    offset = original_bytes.index(marker) + len(marker)
    replacement = b"1" if original_bytes[offset : offset + 1] == b"0" else b"0"
    altered.write_bytes(
        original_bytes[:offset] + replacement + original_bytes[offset + 1 :]
    )

    def verify(path):
        return subprocess.run(
            [
                sys.executable,
                "-m",
                "packages.ledger.cli",
                "verify",
                str(path),
                "--trusted-fingerprint",
                ledger.public_key.fingerprint_sha256,
            ],
            capture_output=True,
            check=False,
        )

    assert verify(original).returncode == 0
    assert verify(altered).returncode == 1
    assert original.read_bytes() == original_bytes
