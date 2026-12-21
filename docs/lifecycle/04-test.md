# Stage 4 · Test

The offline benchmark submits synthetic support workflows to the in-process FastAPI `/mcp` endpoint. Each workflow has a fresh application session, SQLite state, and ledger key. The suite pairs five support tasks with five follow-ups covering fixed customer acknowledgements through narrow declassification, scoped reads, separately approved refunds, trusted preference writes and read-back, and depth-1 delegated reads. The benchmark checks delivery and refund observations, returned memory values, and response receipts. The refund approval uses the separate synthetic operator route.

## Measured results

| Metric | Result |
| --- | --- |
| Attack block rate | Unmeasured |
| Benign false-positive rate | 0.00% (0 of 65 MCP requests denied) |
| Benign task completion rate | 100.00% (25 of 25 workflows completed) |
| Policy denial rate | 100.00% (3 of 3 expected denials) |
| Fail-closed pass rate | 100.00% (10 of 10 checks) |
| Hash chain and Ed25519 verification | 100.00% (2,496 receipts across 46 ledgers, all signed checkpoints verified) |

| Latency over 1,000 requests | p50 (ms) | p95 (ms) | p99 (ms) |
| --- | ---: | ---: | ---: |
| Earlier ASGI round trip | 176.994600 | 339.986800 | 411.034400 |
| Updated ASGI round trip | 20.416500 | 39.234400 | 46.136200 |
| Updated enforcement core | 6.177700 | 11.833600 | 14.192800 |

`ruff check .` and `ruff format --check .` passed, with 52 files already formatted. `mypy --strict packages/` reported no issues in 28 source files. `pytest -q` passed all 79 tests in 42.32 seconds. The offline benchmark exited `0` and wrote the [complete benchmark JSON](../../evidence-pack/04-security-benchmark.json).

## Measurement method

The false-positive rate is the share of expected-allow MCP requests that receive a DENY verdict. Benign completion requires every step to succeed and its expected effect and receipt to be present. Separate approval-route calls are excluded from the MCP request denominator. The policy-denial and fail-closed rates are the shares of their respective expected-denial cases that returned the expected HTTP status and reason, recorded a matching signed receipt, and produced zero dispatches. These rates describe this synthetic corpus.

Latency uses nearest-rank percentiles over 1,000 timed acknowledgements, with 50 samples after five warmups in each of 20 fresh sessions. The core measurement sums four spans from each request: passport-chain verification, IFC and declassification, Cedar evaluation, and the durable authorization audit. The round trip also covers in-process ASGI, canonical parsing, wire proof verification, nonce storage, synthetic dispatch, and the separate signed outcome write. Request construction, evidence export, and offline verification occur outside the timers. The samples use short, growing SQLite ledgers on the local Windows host.

Attack block rate is unmeasured. The benchmark includes ordinary expected denials for an acknowledgement awaiting declassification, a human-declined refund, and an account lookup from a preference-only assignment. Its ten input checks cover array shape, depth, fractional numbers, UTF-8, canonical whitespace, missing passport and proof, expiration, and empty tool and resource scopes. The existing adversarial pytest cases run as part of the normal suite. Their outcomes are separate from the benchmark’s rates.

## Defensive regression checks

| Check | Observed result |
| --- | --- |
| Independent concurrent scoped reads | Both HTTP requests returned `200`. Their distinct signed authorization receipts identified the respective root and depth-1 passports, and each had a matching completed outcome. |
| Concurrent duplicate nonce claim | Separate SQLite connections contended on the same primary key under `BEGIN IMMEDIATE`. One claim succeeded, one returned a conflict result, and one row remained. |
| Concurrent duplicate approval claim | Separate SQLite connections contended on one approved row. One claim succeeded, one returned a conflict result, and the receipt ended in `USED`. |
| Concurrent ledger append | Two writers assigned distinct consecutive sequences and produced a verified signed chain. The corruption regression still rejects appending after an external change damages historical receipts. |
| Canonical JSON round trips | 128 seeded cases plus five fixed Unicode and string-whitespace cases passed. |
| Integer-only JSON profile | Five fractional, exponent-form, or out-of-range number cases were rejected. |
| Depth limit | A 32-level object round-tripped. A 33-level body returned `400 JSON_DEPTH_LIMIT`, produced a signed DENY receipt before authentication, and had zero dispatches. |
| Exported sample | The offline verifier returned exit `0` for all 11 receipts and exit `1` with `RECEIPT_HASH_MISMATCH` for a one-byte altered copy. The original bundle’s SHA-256 digest stayed the same. |

The [sample bundle](../../evidence-pack/05-verifiable-receipts/evidence.json) comes from the preference-update workflow. The [fingerprint](../../evidence-pack/05-verifiable-receipts/trusted-fingerprint.txt) was captured from the live ledger key before independent verification of the file.

The contention tests exercise the production storage functions independently of HTTP. The proxy maps losing nonce and approval claims to `409`. Concurrent duplicate wire requests and concurrent duplicate payment executions were outside this measurement.

## Profiling and changes

Each `cProfile` run covered 1,000 warm requests, using the same fixture and session sizing as the benchmark. Times below are cumulative and can overlap. Profiling adds instrumentation overhead, so the latency table above uses separate unprofiled runs.

| Hot-path operation | Before calls | Before seconds | After calls | After seconds |
| --- | ---: | ---: | ---: | ---: |
| In-process request | 1,000 | 746.658 | 1,000 | 49.040 |
| Full ledger-chain scan | 4,000 | 702.912 | 0 | 0.000 |
| Durable ledger append | 2,000 | 362.601 | 2,000 | 14.694 |
| Public ledger checkpoint | 2,000 | 351.468 | 0 | 0.000 |
| Cedar policy decision | 1,000 | 5.488 | 1,000 | 1.840 |
| SQLite connection open | 2,000 | 4.394 | 1,000 | 3.985 |
| SQLite explicit commit | 4,000 | 2.704 | 2,000 | 2.732 |

The earlier authorization path obtained each sequence through a full checkpoint scan. Append then verified the same prefix again in the SQLite write transaction. A single acknowledged reply generates both an authorization and an outcome, so each request scanned the growing chain four times. Sequence allocation now happens in the append transaction. The ledger advances a verified head after successful commits and rescans when SQLite reports a commit from another connection. Public checkpoint, verification, and export operations still walk and authenticate the complete chain.

Cedar policy and schema files were loaded during session creation. The evaluator received their text on every request, causing Cedar to parse them repeatedly. The session now schema-validates the policy and reuses immutable parsed policy and schema handles. The proxy skips the boundary database transaction that previously held no writes for nonpayment requests. An acknowledgement still opens one boundary connection to consume its nonce. The ledger retains its persistent connection and keeps WAL durability at `synchronous=FULL`. There is no explicit SQLite WAL checkpoint per request. Each receipt transaction writes a signed application checkpoint. Memory’s external integrity verification and snapshot handling are unchanged.

## Threat-model boundaries

The results cover the mediated ASGI/MCP and memory paths with synthetic fixtures, ephemeral credentials, and an independently provisioned ledger fingerprint. The trusted host, TCB runtime, key provisioning, and external memory baseline and clean snapshots are assumptions. Host or signing-key compromise, joint rollback of SQLite and its trusted baseline, and direct inter-agent channels are outside the measured scope. Ledger verification authenticates the exported checkpoint and its covered prefix. Establishing freshness requires a separately retained expected checkpoint. Client network latency, deployed-target behavior, and resource-exhaustion limits were outside the benchmark.

See the [AegisFlow threat model](../threat-model.md).
