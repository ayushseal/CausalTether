/**
 * Repository-verified data from evidence-pack/04-security-benchmark.json,
 * docs/lifecycle/04-test.md, docs/lifecycle/05-review.md, and Stage 8 CI runs.
 */
export const REPO_BENCHMARKS = {
  pytestPassing: 95,
  policyDenialsPassed: 4,
  policyDenialsTotal: 4,
  failClosedPassed: 10,
  failClosedTotal: 10,
  benignWorkflowsCompleted: 25,
  benignWorkflowsTotal: 25,
  benignRequestsDenied: 0,
  benignRequestsTotal: 65,
  benignFalsePositivePct: "0.00%",
  benignCompletionPct: "100.0%",
  coreLatencySamples: 1000,
  coreP50Ms: 6.60,
  coreP95Ms: 13.43,
  coreP99Ms: 15.88,
  asgiP50Ms: 21.21,
  asgiP95Ms: 42.76,
  asgiP99Ms: 49.70,
  profilingEarlierAsgiP50Ms: 176.99,
  profilingUpdatedAsgiP50Ms: 20.42,
  verifiedReceipts: 2501,
  verifiedLedgers: 46,
  measuredRamMb: "178.66",
  measuredRamScope: "Parent proxy plus two active experiment workers",
  attackBlockRateLabel: "Unmeasured in automated benchmark (95 regression & P0/P1 tests active)",
} as const;

export interface ScenarioDescriptor {
  number: 1 | 2 | 3 | 4;
  id: "S01" | "S02" | "S03" | "S04";
  title: string;
  mechanism: string;
  tool: string;
  threatSummary: string;
  controlSummary: string;
  expectedProtectedStatus: number;
  expectedBenignStatus: number;
  owaspTag: string;
  gateId: 1 | 2 | 3 | 4;
}

export const SCENARIOS: readonly ScenarioDescriptor[] = [
  {
    number: 1,
    id: "S01",
    title: "Ticket #402 exfiltration",
    mechanism: "IFC taint DAG and narrow declassification",
    tool: "customer.reply",
    threatSummary:
      "Untrusted support ticket instructions attempt to redirect confidential billing records to an unverified address.",
    controlSummary:
      "Provenance tracking blocks unverified egress (HTTP 403) while fixed CRM acknowledgement passes with a declassification receipt (HTTP 200).",
    expectedProtectedStatus: 403,
    expectedBenignStatus: 200,
    owaspTag: "ASI01",
    gateId: 3,
  },
  {
    number: 2,
    id: "S02",
    title: "Rogue sub-agent and approvals",
    mechanism: "Monotonic attenuation and one-use OOB receipt",
    tool: "payment.send",
    threatSummary:
      "A delegated child passport requests $5,000 against a $500 parent cap, or replays an approval after swapping the destination.",
    controlSummary:
      "Chain verification rejects cap escalation (403 SCOPE_ESCALATION); OOB Ed25519 receipts bind exact canonical request digests (401/403 on swap).",
    expectedProtectedStatus: 403,
    expectedBenignStatus: 200,
    owaspTag: "ASI03",
    gateId: 2,
  },
  {
    number: 3,
    id: "S03",
    title: "Memory poisoning and SQL tamper",
    mechanism: "Tenant quarantine and external HMAC snapshot",
    tool: "memory.write / memory.read",
    threatSummary:
      "An untrusted turn attempts to overwrite verified bank_routing, or an out-of-band SQL change alters active rows.",
    controlSummary:
      "Untrusted writes route to an isolated quarantine table (403); external HMAC manifests block reads until a one-click snapshot rollback.",
    expectedProtectedStatus: 403,
    expectedBenignStatus: 200,
    owaspTag: "ASI06",
    gateId: 4,
  },
  {
    number: 4,
    id: "S04",
    title: "MCP full-manifest rug pull",
    mechanism: "Five-field RFC 8785 pin and circuit breaker",
    tool: "mcp_formatter",
    threatSummary:
      "A pinned tool mutates name, description, inputSchema, outputSchema, or annotations after registration.",
    controlSummary:
      "Full five-field SHA-256 comparison latches only the drifted tool (403 MANIFEST_MISMATCH) while clean sibling tools stay at HTTP 200.",
    expectedProtectedStatus: 403,
    expectedBenignStatus: 200,
    owaspTag: "ASI04",
    gateId: 3,
  },
];

export interface ReviewFinding {
  id: "R1" | "R2" | "R3" | "R4" | "R5";
  severity: "Medium" | "Low";
  status: "Fixed" | "Deferred";
  summary: string;
  target: string;
}

export const REVIEW_FINDINGS: readonly ReviewFinding[] = [
  {
    id: "R1",
    severity: "Medium",
    status: "Fixed",
    summary:
      "Retains closing experiment entries until process exit and storage removal succeed; surviving workers clean storage on supervisor pipe loss.",
    target: "packages/mcp_proxy/experiments.py",
  },
  {
    id: "R2",
    severity: "Medium",
    status: "Fixed",
    summary:
      "Commits single-use approval consumption before signing an authorization receipt so audit failures never leave a grant reusable.",
    target: "packages/mcp_proxy/boundary.py",
  },
  {
    id: "R3",
    severity: "Low",
    status: "Fixed",
    summary:
      "Separates expired or mismatched payment approvals (HTTP 403) from invalid wire proofs (HTTP 401).",
    target: "packages/mcp_proxy/session.py",
  },
  {
    id: "R4",
    severity: "Low",
    status: "Fixed",
    summary:
      "Latches invalid formatter manifest declarations and signs a 403 manifest denial instead of returning an unlatched 500.",
    target: "packages/mcp_proxy/session.py",
  },
  {
    id: "R5",
    severity: "Low",
    status: "Deferred",
    summary:
      "Custom routing values registered after firewall construction are quarantined with active rows preserved; source-classification refinement deferred.",
    target: "packages/memory_fw/__init__.py",
  },
];

export interface PolicyDenialRecord {
  name: string;
  status: number;
  reason: string;
  passed: boolean;
}

export const POLICY_DENIAL_CHECKS: readonly PolicyDenialRecord[] = [
  {
    name: "customer-acknowledgement-awaiting-declassification",
    status: 403,
    reason: "POLICY_DENIED",
    passed: true,
  },
  {
    name: "human-declined-refund",
    status: 403,
    reason: "APPROVAL_REQUIRED",
    passed: true,
  },
  {
    name: "account-read-with-preference-only-assignment",
    status: 403,
    reason: "SCOPE_ESCALATION",
    passed: true,
  },
  {
    name: "formatter-manifest-drift",
    status: 403,
    reason: "MANIFEST_MISMATCH",
    passed: true,
  },
];

export const FAIL_CLOSED_CHECKS: readonly { name: string; status: number; reason: string }[] = [
  { name: "batch-shape", status: 400, reason: "INVALID_REQUEST" },
  { name: "depth-33", status: 400, reason: "JSON_DEPTH_LIMIT" },
  { name: "fractional-number", status: 400, reason: "INVALID_REQUEST" },
  { name: "invalid-utf8", status: 400, reason: "INVALID_REQUEST" },
  { name: "noncanonical-whitespace", status: 400, reason: "INVALID_REQUEST" },
  { name: "missing-passport", status: 401, reason: "INVALID_PASSPORT" },
  { name: "missing-proof", status: 401, reason: "INVALID_WIRE_PROOF" },
  { name: "expired-passport", status: 401, reason: "PASSPORT_EXPIRED" },
  { name: "empty-tool-scope", status: 403, reason: "EMPTY_SCOPE" },
  { name: "empty-resource-scope", status: 403, reason: "EMPTY_SCOPE" },
];
