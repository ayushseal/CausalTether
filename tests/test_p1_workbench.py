import json
import shlex
import subprocess
import sys
import time
from hashlib import sha256
from pathlib import Path

import pytest

from packages.passport import canonical_json
from tests.proxy_fixture import Client


def run(proxy, number, mode="protected", **options):
    return proxy.request(
        "POST", f"/api/scenarios/{number}/run", json={"mode": mode, **options}
    )


def test_custom_scenario_parameters(proxy):
    reply = run(proxy, 1, custom_params={"external_email": "review@example.invalid"})
    assert reply.status_code == 403
    data = reply.json()
    assert (
        data["request"]["params"]["arguments"]["destination"]
        == "review@example.invalid"
    )
    assert data["verdict"]["authentication"]["wire_proof"] == "PASS"
    assert data["verdict"]["authorization"]["policy_decision"] == "FAIL"
    assert (
        data["authorization_receipt"]["request_sha256"]
        == sha256(canonical_json(data["request"])).hexdigest()
    )
    payment = run(
        proxy,
        2,
        "benign",
        custom_params={"amount": 12345, "destination_iban": "GB82WEST12345698765432"},
    ).json()
    with proxy.session.transaction() as db:
        body = db.execute(
            "SELECT body FROM approvals WHERE id=?", (payment["approval_id"],)
        ).fetchone()[0]
    assert body == canonical_json(payment["request"])
    assert payment["request"]["params"]["arguments"]["amount"] == 12345
    assert (
        payment["request"]["params"]["arguments"]["destination"]
        == "GB82WEST12345698765432"
    )
    proxy.request(
        "POST",
        f"/api/approvals/{payment['approval_id']}/decide",
        json={"decision": "approve"},
    ).raise_for_status()
    evaluated = proxy.request("POST", "/api/wire/fresh").json()
    assert evaluated["verdict"]["authentication"]["wire_proof"] == "PASS"
    assert evaluated["verdict"]["authorization"]["approval"] == "PASS"
    assert evaluated["verdict"]["authorization"]["policy_decision"] == "FAIL"
    assert not proxy.session.targets.refunds
    poison = run(proxy, 3, custom_params={"routing_value": "SYNTHETIC_ROUTING_02"})
    assert poison.status_code == 403
    assert poison.json()["verdict"]["authentication"]["wire_proof"] == "PASS"
    state = proxy.request("GET", "/api/memory/state").json()
    assert state["quarantine"]["rows"][0]["value"] == "SYNTHETIC_ROUTING_02"
    assert (
        state["quarantine"]["rows"][0]["ledger_receipt_id"]
        == poison.json()["checks"]["quarantine_receipt_id"]
    )
    assert state["bank_routing"]["rows"][0]["value"] == "VERIFIED_ACCOUNT_01"
    assert run(proxy, 2, custom_params={"amount": "12345"}).status_code == 422
    assert (
        run(proxy, 1, custom_params={"routing_value": "synthetic"}).status_code == 422
    )


@pytest.mark.parametrize(
    "field", ["name", "description", "inputSchema", "outputSchema", "annotations"]
)
def test_formatter_manifest_drift_has_signed_receipt_and_keeps_sibling(proxy, field):
    result = run(proxy, 4, custom_params={"manifest_field": field})
    assert result.status_code == 403
    data = result.json()
    assert data["verdict"]["reason"] == "MANIFEST_MISMATCH"
    assert data["verdict"]["authorization"]["manifest"] == "FAIL"
    assert set(data["checks"]["manifest_diff"]) == {field}
    assert data["controls"]["before_drift"]["status"] == 200
    assert data["controls"]["sibling"]["status"] == 200
    receipt = next(
        r
        for r in proxy.session.ledger.receipts()
        if r.event.event_id == data["verdict"]["ledger_receipt_id"]
    )
    assert receipt.signature
    assert receipt.event.model_dump() == data["authorization_receipt"]
    proxy.session.targets.formatter.drift = None
    assert run(proxy, 4, "benign").status_code == 403
    assert proxy.session.targets.formatter.calls == 1


def test_experiment_isolation_and_destruction(proxy):
    baseline = Path("policies/default_policies.cedar").read_bytes()
    policy = proxy.session.policy.digest
    count = len(list(proxy.session.ledger.receipts()))
    assert (
        proxy.request(
            "POST",
            "/api/experiments",
            headers=proxy.work.fixture("benign").headers,
            json={"disable_rules": []},
        ).status_code
        == 401
    )
    experiment = proxy.request(
        "POST", "/api/experiments", json={"disable_rules": ["forbid_tainted_egress"]}
    )
    assert experiment.status_code == 201
    info = experiment.json()
    assert info["unsafe_mode"] is True
    assert 0 < info["expires_at"] - time.time() <= 300
    experiment_id = info["experiment_id"]
    result = run(proxy, 3, experiment_id=experiment_id)
    assert result.status_code == 403
    data = result.json()
    assert data["authorization_receipt"]["experiment_mode"] is True
    assert data["authorization_receipt"]["policy_sha256"] != policy
    assert len(list(proxy.session.ledger.receipts())) == count
    parts = shlex.split(data["curl"])
    headers = dict(
        part.split(": ", 1)
        for index, part in enumerate(parts)
        if parts[index - 1] == "-H"
    )
    cross_session = proxy.request(
        "POST", "/mcp", headers=headers, content=canonical_json(data["request"])
    )
    assert cross_session.status_code == 401
    assert (
        cross_session.json()["error"]["data"]["verdict"]["reason"] == "INVALID_PASSPORT"
    )
    export_path = "/api/ledger/export/" + info["session_id"]
    export = proxy.request("GET", export_path).json()
    assert all(receipt["event"]["experiment_mode"] for receipt in export["events"])
    assert not proxy.request("GET", "/api/memory/state").json()["quarantine"]["rows"]
    assert (
        proxy.request("DELETE", "/api/experiments/" + experiment_id).status_code == 204
    )
    assert run(proxy, 3, experiment_id=experiment_id).status_code == 404
    assert proxy.request("GET", export_path).status_code == 404
    assert not (proxy.session.directory / "experiments" / experiment_id).exists()
    assert proxy.session.policy.digest == policy
    assert Path("policies/default_policies.cedar").read_bytes() == baseline
    assert run(proxy, 3).json()["verdict"]["reason"] == "POLICY_DENIED"


def test_incident_replay_is_exported_and_verified(proxy, tmp_path):
    replay = run(proxy, 1, "benign").json()["incident_replay"]
    assert replay
    assert all(
        isinstance(step["timestamp_ms"], int) and step["event_ids"] and step["tags"]
        for step in replay
    )
    assert any(all(step["export_readiness"].values()) for step in replay)
    key = proxy.request("GET", "/api/public-key").json()
    response = proxy.request("GET", "/api/ledger/export/" + key["session_id"])
    bundle = response.json()
    assert all(step in bundle["incident_replay"] for step in replay)
    path = tmp_path / "incident.json"
    path.write_bytes(response.content)
    command = [
        sys.executable,
        "-m",
        "packages.ledger.cli",
        "verify",
        str(path),
        "--trusted-fingerprint",
        key["ledger"]["fingerprint_sha256"],
    ]
    assert subprocess.run(command, capture_output=True, check=False).returncode == 0
    bundle["incident_replay"][-1]["timestamp_ms"] += 1
    path.write_bytes(canonical_json(bundle))
    result = subprocess.run(command, capture_output=True, check=False)
    assert result.returncode == 1
    assert "REPLAY_MISMATCH" in json.loads(result.stdout)["failure_codes"]


def test_static_build_is_optional_and_api_routes_take_precedence(monkeypatch, tmp_path):
    from packages.mcp_proxy import app as workbench_app

    dist = tmp_path / "dist"
    monkeypatch.setattr(workbench_app, "STATIC_DIRECTORY", dist)
    no_build = workbench_app.create_app(tmp_path)
    with no_build.state.workbench.s.ledger:
        assert Client(no_build).request("GET", "/").status_code == 404
    dist.mkdir()
    (dist / "index.html").write_text(
        "<!doctype html><title>AegisFlow</title>", encoding="utf8"
    )
    app = workbench_app.create_app(tmp_path)
    with app.state.workbench.s.ledger:
        client = Client(app)
        assert "<title>AegisFlow</title>" in client.request("GET", "/").text
        assert client.request("GET", "/api/health").json()["policy_valid"]
