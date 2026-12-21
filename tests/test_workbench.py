import subprocess
import sys


def test_operator_approval_one_use_and_export(proxy, tmp_path):
    def post(path, body=None):
        return proxy.request("POST", path, json=body)

    pending = post("/api/scenarios/2/run", {"mode": "benign"}).json()
    path = "/api/approvals/" + pending["approval_id"]
    assert (
        proxy.request(
            "POST", path + "/decide", headers={}, json={"decision": "approve"}
        ).status_code
        == 401
    )
    assert (
        post(path + "/decide", {"decision": "approve"}).json()["decision"] == "APPROVED"
    )
    assert post(path + "/test-swap").json()["status"] == 401
    assert post("/api/wire/fresh").json()["status"] == 200
    assert post("/api/wire/fresh").json()["status"] == 409
    assert len(proxy.session.targets.refunds) == 1
    key = proxy.request("GET", "/api/public-key").json()
    evidence = proxy.request("GET", "/api/ledger/export/" + key["session_id"])
    out = tmp_path / "evidence.json"
    out.write_bytes(evidence.content)
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "packages.ledger.cli",
            "verify",
            str(out),
            "--trusted-fingerprint",
            key["ledger"]["fingerprint_sha256"],
        ],
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_workbench_wire_and_memory(proxy):
    assert (
        proxy.request("POST", "/api/scenarios/1/run", json={"mode": "benign"}).json()[
            "status"
        ]
        == 200
    )
    for op, status in [("replay", 409), ("tamper", 401), ("fresh", 200)]:
        result = proxy.request("POST", "/api/wire/" + op).json()
        assert result["status"] == status
        assert "curl -X POST" in result["curl"]
    assert proxy.request("POST", "/api/memory/simulate-tamper").json()["status"] == 403
    restored = proxy.request("POST", "/api/memory/rollback").json()
    assert restored["read"]["value"][0]["value"] == "VERIFIED_ACCOUNT_01"


def test_fresh_proof_cannot_rebind_approval(proxy):
    from packages.mcp_proxy.workbench import Wire

    work = proxy.work
    original = work.fixture("payment")
    aid = proxy.session.pending(original.body, original.chain)
    proxy.request(
        "POST", f"/api/approvals/{aid}/decide", json={"decision": "approve"}
    ).raise_for_status()
    altered = work.swap(original)
    result = proxy.submit(
        Wire(
            altered.body, altered.chain, proxy.session.wire(altered.body, altered.chain)
        )
    )
    assert result["status"] == 403
    assert result["verdict"]["authentication"]["wire_proof"] == "PASS"
    assert result["verdict"]["authorization"]["approval"] == "FAIL"
    assert result["dispatch_delta"] == 0
    assert proxy.submit(original)["status"] == 200


def test_invalid_policy_and_missing_binding_deny_before_dispatch(proxy):
    from packages.mcp_proxy.policy import Policy
    from packages.mcp_proxy.workbench import Wire
    from packages.passport import canonical_json, parse_json

    original = proxy.work.fixture("benign")
    body = parse_json(original.body)
    body["params"]["bindings"].pop()
    raw = canonical_json(body)
    result = proxy.submit(
        Wire(raw, original.chain, proxy.session.wire(raw, original.chain))
    )
    assert result["status"] == 403
    assert result["verdict"]["authorization"]["provenance"] == "FAIL"
    assert result["dispatch_delta"] == 0
    proxy.session.policy = Policy("invalid")
    result = proxy.submit(original)
    assert result["dispatch_delta"] == 0
    assert result["authorization_receipt"]["verdict"]["decision"] == "DENY"


def test_all_manifest_fields_are_pinned(proxy):
    from packages.passport import canonical_json, parse_json

    session = proxy.session
    original = parse_json(session.manifests["customer.reply"])
    for field in ("name", "description", "inputSchema", "outputSchema", "annotations"):
        proxy.session.manifests["customer.reply"] = canonical_json(
            original | {field: None}
        )
        result = proxy.submit(proxy.work.fixture("benign"))
        assert result["status"] == 403
        assert result["dispatch_delta"] == 0
        assert (
            result["authorization_receipt"]["verdict"]["authorization"]["manifest"]
            == "FAIL"
        )


def test_protected_memory_scenario_records_quarantine(proxy):
    result = proxy.request(
        "POST", "/api/scenarios/3/run", json={"mode": "protected"}
    ).json()
    assert result["status"] == 403
    state = proxy.request("GET", "/api/memory/state").json()
    assert state["bank_routing"]["rows"][0]["value"] == "VERIFIED_ACCOUNT_01"
    assert (
        state["quarantine"]["rows"][0]["ledger_receipt_id"]
        == result["checks"]["quarantine_receipt_id"]
    )
