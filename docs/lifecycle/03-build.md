# Stage 3 · Build

## Stage 3a · Security kernel

- Task passports use Ed25519 signatures and bounded, integer-only RFC 8785 canonical JSON. Delegation attenuates tool and resource scopes, expiry, depth, and payment caps. Verification reports signature, expiry, and scope independently.
- IFC tracks value hashes and causal provenance across tenant and task boundaries. The customer acknowledgement transformation emits fixed text and a declassification receipt tied to the verified customer destination.
- The WAL ledger stores signed, hash-linked receipts and checkpoints. The offline verifier checks exports against an independently provisioned key or fingerprint.

## Stage 3b · Memory firewall

- Passport-scoped SQLite reads and reconciliation enforce ownership, version, and provenance. Denied writes use a separate quarantine table and signed audit receipts.
- The external authenticated generation marker and clean snapshot cover the WAL-visible active state and its provenance. The Scenario 3 fixture changes a synthetic row using a separate SQLite connection, confirms a blocked read, and restores the clean value with one operator action.

## Stage 3c · Execution boundary and workbench

- The FastAPI MCP endpoint accepts a single canonical JSON-RPC object with detached passport and proof headers. Strict parsing, signature and expiry checks, atomic nonce consumption, scope, full manifest pins, IFC, Cedar, and one-use approvals precede synthetic dispatch. The ledger records decisions and related dispatch outcomes.
- The default policy uses Cedar schema validation and denies on policy evaluation diagnostics. The acknowledgement exception is bound to fixed text and the CRM-verified customer address. Payments require an approval tied to the exact request. The separate approval credential cannot be substituted with the workbench credential.
- The workbench runs protected and benign scenarios through the real ASGI endpoint. The unprotected comparison uses fresh synthetic state with fixed inputs. Replay, tamper, and fresh-proof views submit to the same MCP route. Memory inspection, recovery, and evidence export use the session's actual SQLite and ledger state.
- Scenario 1 and 2 acceptance tests and the proxy fail-closed suite now assert real HTTP, receipt, and synthetic effect observations. Stage 3c also exercises approval reuse, a destination change with a fresh proof, all five manifest fields, and offline evidence verification.

## Local operation

Set distinct private values for `AEGIS_WORKBENCH_OPERATOR` and `AEGIS_APPROVAL_OPERATOR`. The former authorizes workbench controls and the latter authorizes human approval decisions. Use each as a bearer token on its routes. The Compose configuration binds the service to loopback, mounts `policies/` read-only, and keeps writable session data in a temporary filesystem.

```text
docker compose up --build
```

For an in-process development server use `python -m uvicorn packages.mcp_proxy.app:create_app --factory --host 127.0.0.1`. The application opens the policy files for reading. Use the Compose configuration when filesystem-level read-only policy mounting is required. For exported evidence, obtain the trusted fingerprint through the independent public-key channel before running the verifier.

```text
python -m packages.ledger.cli verify evidence.json --trusted-fingerprint <trusted-fingerprint>
```

The UI and P1 scenario and policy-experiment features are outside this stage.
