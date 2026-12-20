"""Acceptance oracles for signed evidence and offline verification."""

from pathlib import Path
from typing import Any

import pytest


class LedgerAdapterPending(Exception):
    """The production ledger adapter is pending."""


pytestmark = pytest.mark.xfail(
    raises=LedgerAdapterPending, strict=True, reason="Ledger verifier adapter pending"
)


def _observe(case: str, sandbox: Path | None = None) -> dict[str, Any]:
    """Future adapter: return observations from the ledger and verifier."""
    raise LedgerAdapterPending(case, sandbox)


def test_in_memory_hash_chain_and_ed25519_signatures_verify():
    result = _observe("in_memory_signed_ledger")
    receipts = result["receipts"]
    assert len(receipts) == 2
    assert [row["event"]["sequence"] for row in receipts] == [1, 2]
    assert receipts[0]["previous_hash"] == "0" * 64
    assert receipts[1]["previous_hash"] == receipts[0]["receipt_hash"]
    assert result["verification"]["chain"] == "PASS"
    assert result["verification"]["signatures"] == "PASS"
    assert result["verification"]["status"] == "VALID"


def test_evidence_json_verifies_offline_with_independent_public_key(tmp_path):
    result = _observe("export_and_verify", tmp_path)
    assert (tmp_path / "evidence.json").is_file()
    assert result["exit_code"] == 0
    report = result["verification"]
    assert report["status"] == "VALID"
    assert report["event_count"] == 2
    assert report["trusted_key"] == "PASS"
    assert report["chain"] == "PASS"
    assert report["signatures"] == "PASS"
    assert report["checkpoint"] == "PASS"


def test_one_byte_evidence_copy_change_fails_without_changing_live_ledger(tmp_path):
    result = _observe("verify_altered_export_copy", tmp_path)
    original = (tmp_path / "evidence.json").read_bytes()
    altered = (tmp_path / "evidence-copy.json").read_bytes()
    assert len(original) == len(altered)
    assert sum(a != b for a, b in zip(original, altered, strict=True)) == 1
    assert original == result["export_bytes_before"]
    assert result["altered_exit_code"] != 0
    assert result["altered_verification"]["status"] == "INVALID"
    assert result["altered_verification"]["chain"] == "FAIL"
    assert result["original_verification"]["status"] == "VALID"
    assert result["live_checkpoint_after"] == result["live_checkpoint_before"]
    assert result["live_verification"]["status"] == "VALID"
