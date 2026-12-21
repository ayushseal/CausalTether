"""Offline fixtures for the memory kernel acceptance suite."""

import os
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from packages.ifc import Origin, ProvenancedValue, ProvenanceRecord
from packages.ledger import Ledger
from packages.memory_fw import MemoryFirewall, MemoryWriteIntent
from packages.memory_fw.storage import IntegrityManifest
from packages.passport import (
    PassportClaims,
    export_public_key,
    generate_signing_key,
    json_sha256,
    parse_json,
    sign_passport,
)


class MemoryDemo:
    def __init__(self, root: Path, ledger: Ledger):
        self.database = root / "synthetic-memory.sqlite"
        self.ledger = ledger
        issuer = generate_signing_key()
        subject = generate_signing_key()
        graph = {}
        self.values = {}
        for name, tenant, value, integrity, kind in [
            ("policy", "alice", "VERIFIED_ACCOUNT_01", "TRUSTED", "HUMAN"),
            ("external", "alice", "candidate", "UNTRUSTED", "TOOL"),
            ("subagent", "alice", "candidate", "UNTRUSTED", "AGENT"),
            ("turn", "alice", "csv", "TRUSTED", "HUMAN"),
            ("foreign", "bob", "json", "TRUSTED", "HUMAN"),
        ]:
            digest = json_sha256(value)
            graph[name] = ProvenanceRecord(
                record_id=name,
                value_sha256=digest,
                integrity=integrity,
                confidentiality="TENANT",
                origin=Origin(
                    kind=kind,
                    source_id=name,
                    tenant_id=tenant,
                    task_id="task",
                    source_sha256=digest,
                ),
                parent_ids=[],
                transform_id=None,
                created_at=1,
            )
            self.values[name] = ProvenancedValue(value=value, provenance_id=name)
        self.firewall = MemoryFirewall(
            self.database,
            root / "private",
            database_id="demo",
            integrity_key=os.urandom(32),
            issuers={"issuer": issuer.public_key()},
            provenance=graph,
            ledger=ledger,
            run_id="demo",
            policy_sources={"policy"},
            clock=lambda: 10,
        )
        self.firewall.initialize()

        def actor(tenant, tools=None):
            return [
                sign_passport(
                    PassportClaims(
                        version=1,
                        passport_id=tenant,
                        tenant_id=tenant,
                        human_sub="operator",
                        agent_id=tenant,
                        task_id="task",
                        issuer_key_id="issuer",
                        subject_public_key=export_public_key(subject.public_key()),
                        parent_passport_id=None,
                        parent_claims_sha256=None,
                        tool_scope=tools or ["memory.read", "memory.write"],
                        resource_scope=["bank_routing", "report_format"],
                        payment_cap=0,
                        issued_at=1,
                        expires_at=20,
                        delegation_depth=0,
                        max_delegation_depth=0,
                    ),
                    issuer,
                )
            ]

        self.writer = actor("alice", ["memory.write"])
        self.alice, self.bob = actor("alice"), actor("bob")
        assert self.write(self.alice, "bank_routing", "policy", 0).reason == "ACCEPTED"

    def write(self, actor, key, source, version):
        return self.firewall.write(
            actor,
            MemoryWriteIntent(
                memory_id=key,
                task_id="task",
                expected_version=version,
                candidate=self.values[source],
            ),
        )

    def snapshot_id(self):
        return IntegrityManifest.model_validate(
            parse_json(self.firewall.manifest_path.read_bytes())
        ).claims.snapshot_id

    def change_synthetic_account(self):
        with closing(sqlite3.connect(self.database)) as conn:
            cursor = conn.execute(
                """UPDATE memory_records SET value='"CHANGED_FIXTURE"' WHERE tenant_id='alice' AND key='bank_routing'"""
            )
            assert cursor.rowcount == 1
            conn.commit()


@pytest.fixture
def memory_demo(tmp_path):
    with Ledger(
        tmp_path / "ledger.sqlite", "demo", "audit", generate_signing_key()
    ) as ledger:
        yield MemoryDemo(tmp_path, ledger)
