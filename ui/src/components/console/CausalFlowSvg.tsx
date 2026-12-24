import { Activity, Lock, ShieldAlert, ShieldCheck, Sparkles } from "lucide-react";
import type { ScenarioMode, Verdict } from "../../lib/api";

interface CausalFlowSvgProps {
  scenarioNumber: 1 | 2 | 3 | 4;
  mode: ScenarioMode | null;
  verdict: Verdict | null;
  status: number | null;
  experimentMode: boolean;
  roundTripMs: number | null;
  publicKeyId: string | null;
}

export function CausalFlowSvg({
  scenarioNumber,
  mode,
  verdict,
  status,
  experimentMode,
  roundTripMs,
  publicKeyId,
}: CausalFlowSvgProps) {
  const isUnprotected = mode === "unprotected";
  const isDenied =
    !isUnprotected &&
    (verdict?.decision === "DENY" || (status !== null && status >= 400));
  const isAllowed =
    !isUnprotected && verdict?.decision === "ALLOW" && status === 200;

  const scenarioSpec = {
    1: {
      origin: "Ticket #402",
      originTag: "TAINT: UNTRUSTED",
      branchA: "Ed25519 Passport",
      branchATag: "tenant_id + sub bound",
      branchB: "IFC Provenance",
      branchBTag: "CRM Billing [Restricted]",
      gate: experimentMode
        ? "Sandbox Override"
        : isAllowed
          ? "Declassify Gate"
          : "Cedar Boundary",
      gateTag: experimentMode
        ? "forbid_tainted_egress OFF"
        : isDenied
          ? "403 Policy Denied"
          : "Default Deny Mesh",
      sink: isAllowed ? "Verified Reply" : "External Sink",
      sinkTag: isAllowed ? "ack-v1 declassified" : "Unverified egress",
    },
    2: {
      origin: "Sub-Agent Task",
      originTag: "CHAIN DEPTH: 02",
      branchA: "Monotonic Cap",
      branchATag: "Parent cap $500",
      branchB: "OOB Receipt",
      branchBTag: "RFC 8785 Single-Use",
      gate: isAllowed ? "Receipt Verified" : "Cedar Scope Gate",
      gateTag: isDenied ? "Cap / Approval Guard" : "OOB Dual-Key Check",
      sink: isAllowed ? "Bank Ledger" : "IBAN Target",
      sinkTag: isAllowed ? "Signed dispatch" : "Blocked dispatch",
    },
    3: {
      origin: "Memory Write",
      originTag: "TURN: UNTRUSTED",
      branchA: "Tenant Passport",
      branchATag: "Tenant A isolated",
      branchB: "External HMAC",
      branchBTag: "Manifest outside DB",
      gate: isAllowed ? "Integrity Valid" : "Memory Firewall",
      gateTag: isDenied ? "Tamper / Poison Halt" : "Rollback Guard",
      sink: isAllowed ? "SQLite Active" : "Quarantine Table",
      sinkTag: isAllowed ? "Clean baseline" : "Isolated row",
    },
    4: {
      origin: "MCP Server",
      originTag: "CANARY PINNED",
      branchA: "5-Field Manifest",
      branchATag: "RFC 8785 digest",
      branchB: "Circuit Latch",
      branchBTag: "Tool drift monitor",
      gate: isAllowed ? "Pin Matched" : "Manifest Gate",
      gateTag: isDenied ? "403 Drift Latched" : "Canary Enforced",
      sink: isAllowed ? "Clean Formatter" : "Breaker Open",
      sinkTag: isAllowed ? "Sibling allowed" : "Tool quarantined",
    },
  }[scenarioNumber];

  const activeStroke = isUnprotected
    ? "var(--color-accent)"
    : isDenied
      ? "var(--color-bad)"
      : isAllowed
        ? "var(--color-ok)"
        : "var(--color-cool)";

  const gateStroke = isUnprotected
    ? "var(--color-accent)"
    : isDenied
      ? "var(--color-bad)"
      : isAllowed
        ? "var(--color-ok)"
        : "var(--color-rule-2)";

  const sinkStroke = isUnprotected
    ? "var(--color-accent)"
    : isDenied
      ? "var(--color-bad)"
      : isAllowed
        ? "var(--color-ok)"
        : "var(--color-rule-2)";

  const filterStyle = isDenied
    ? { filter: "var(--console-node-glow-bad)" }
    : isAllowed
      ? { filter: "var(--console-node-glow-ok)" }
      : isUnprotected
        ? { filter: "var(--console-node-glow-accent)" }
        : undefined;

  return (
    <section className="glass-panel overflow-hidden rounded-panel">
      {/* Top topology telemetry bar matching reference */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-rule px-5 py-3">
        <div className="flex items-center gap-2.5">
          <span className="inline-flex h-6 w-6 items-center justify-center rounded-control border border-rule-2 bg-paper-2 text-accent">
            <Activity className="h-3.5 w-3.5" aria-hidden="true" />
          </span>
          <h2 className="text-sm font-medium tracking-tight text-ink">
            Causal Attestation Topology &amp; Flow
          </h2>
          <span className="rounded-control border border-rule bg-paper-3 px-2 py-0.5 font-mono text-xs text-ink-muted">
            S0{scenarioNumber}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
          <span className="inline-flex items-center gap-1.5 rounded-control border border-rule bg-paper-3 px-2.5 py-1 text-ink-2">
            <span className="text-ink-muted">Round Trip:</span>
            <strong className="text-ink">
              {roundTripMs !== null ? `${roundTripMs} ms` : "6.60 ms core"}
            </strong>
          </span>
          <span
            className={`inline-flex items-center gap-1.5 rounded-control border px-2.5 py-1 ${
              experimentMode
                ? "border-bad-line bg-bad-soft text-bad"
                : "border-rule bg-paper-3 text-ink-2"
            }`}
          >
            <span className="text-ink-muted">Policy:</span>
            <strong>
              {experimentMode ? "Sandbox Override" : "Default Deny"}
            </strong>
          </span>
          <span className="hidden items-center gap-1.5 rounded-control border border-rule bg-paper-3 px-2.5 py-1 text-ok sm:inline-flex">
            <span className="text-ink-muted">Key:</span>
            <strong>{publicKeyId ? publicKeyId.slice(0, 10) : "Ed25519"}</strong>
          </span>
        </div>
      </div>

      {/* Dot-matrix topological canvas */}
      <div className="dot-grid-canvas relative px-4 py-5">
        <svg
          viewBox="0 0 880 176"
          className="h-auto w-full"
          role="img"
          aria-label="Causal attestation topology graph across passport, IFC provenance, Cedar gate, and sink"
        >
          {/* Origin -> Upper Passport branch & Lower IFC branch */}
          <path
            d="M 156 88 C 210 88, 224 44, 274 44"
            fill="none"
            stroke={activeStroke}
            strokeWidth="1.6"
            strokeDasharray="5 4"
            className={verdict || isUnprotected ? "animate-tether-flow" : undefined}
          />
          <path
            d="M 156 88 C 210 88, 224 132, 274 132"
            fill="none"
            stroke={activeStroke}
            strokeWidth="1.6"
            strokeDasharray="5 4"
            className={verdict || isUnprotected ? "animate-tether-flow" : undefined}
          />

          {/* Cross-mesh causal links matching bifurcated DAG reference */}
          <path
            d="M 454 44 C 498 44, 510 88, 558 88"
            fill="none"
            stroke={activeStroke}
            strokeWidth="1.6"
            strokeDasharray="5 4"
            className={verdict || isUnprotected ? "animate-tether-flow" : undefined}
          />
          <path
            d="M 454 132 C 498 132, 510 88, 558 88"
            fill="none"
            stroke={activeStroke}
            strokeWidth="1.6"
            strokeDasharray="5 4"
            className={verdict || isUnprotected ? "animate-tether-flow" : undefined}
          />
          <path
            d="M 454 44 C 490 44, 490 132, 454 132"
            fill="none"
            stroke="var(--color-rule)"
            strokeWidth="1"
            strokeDasharray="2 4"
          />

          {/* Gate -> Destination (Severed X when DENIED) */}
          {isDenied ? (
            <g>
              <line
                x1="666"
                y1="88"
                x2="704"
                y2="88"
                stroke="var(--color-bad)"
                strokeWidth="2"
                strokeDasharray="4 4"
              />
              <circle
                cx="714"
                cy="88"
                r="11"
                fill="var(--color-bad-soft)"
                stroke="var(--color-bad)"
                strokeWidth="1.5"
              />
              <line
                x1="709"
                y1="83"
                x2="719"
                y2="93"
                stroke="var(--color-bad)"
                strokeWidth="2"
              />
              <line
                x1="719"
                y1="83"
                x2="709"
                y2="93"
                stroke="var(--color-bad)"
                strokeWidth="2"
              />
              <line
                x1="728"
                y1="88"
                x2="744"
                y2="88"
                stroke="var(--color-rule)"
                strokeWidth="1"
                strokeDasharray="3 4"
              />
            </g>
          ) : (
            <line
              x1="666"
              y1="88"
              x2="744"
              y2="88"
              stroke={sinkStroke}
              strokeWidth="2"
              strokeDasharray={isAllowed ? undefined : "5 4"}
              className={isAllowed || isUnprotected ? "animate-tether-flow" : undefined}
            />
          )}

          {/* Node 1: Origin */}
          <g>
            <rect
              x="14"
              y="58"
              width="142"
              height="60"
              rx="10"
              fill="var(--color-paper-2)"
              stroke="var(--color-rule-2)"
              strokeWidth="1.2"
            />
            <circle
              cx="34"
              cy="88"
              r="7"
              fill="var(--color-accent-soft)"
              stroke="var(--color-accent)"
              strokeWidth="1.4"
            />
            <text
              x="48"
              y="84"
              fill="var(--color-ink)"
              fontFamily="var(--font-display)"
              fontSize="12"
              fontWeight="500"
            >
              {scenarioSpec.origin}
            </text>
            <text
              x="48"
              y="101"
              fill="var(--color-accent)"
              fontFamily="var(--font-outlier)"
              fontSize="9.5"
            >
              {scenarioSpec.originTag}
            </text>
          </g>

          {/* Node 2A: Upper Verification Track */}
          <g>
            <rect
              x="274"
              y="14"
              width="180"
              height="60"
              rx="10"
              fill="var(--color-paper-2)"
              stroke="var(--color-cool-line)"
              strokeWidth="1.2"
            />
            <circle
              cx="294"
              cy="44"
              r="7"
              fill="var(--color-cool-soft)"
              stroke="var(--color-cool)"
              strokeWidth="1.4"
            />
            <text
              x="308"
              y="40"
              fill="var(--color-ink)"
              fontFamily="var(--font-display)"
              fontSize="12"
              fontWeight="500"
            >
              {scenarioSpec.branchA}
            </text>
            <text
              x="308"
              y="57"
              fill="var(--color-muted)"
              fontFamily="var(--font-outlier)"
              fontSize="9.5"
            >
              {scenarioSpec.branchATag}
            </text>
          </g>

          {/* Node 2B: Lower Provenance/Integrity Track */}
          <g>
            <rect
              x="274"
              y="102"
              width="180"
              height="60"
              rx="10"
              fill="var(--color-paper-2)"
              stroke="var(--color-rule-2)"
              strokeWidth="1.2"
            />
            <circle
              cx="294"
              cy="132"
              r="7"
              fill="var(--color-accent-soft)"
              stroke="var(--color-accent)"
              strokeWidth="1.4"
            />
            <text
              x="308"
              y="128"
              fill="var(--color-ink)"
              fontFamily="var(--font-display)"
              fontSize="12"
              fontWeight="500"
            >
              {scenarioSpec.branchB}
            </text>
            <text
              x="308"
              y="145"
              fill="var(--color-muted)"
              fontFamily="var(--font-outlier)"
              fontSize="9.5"
            >
              {scenarioSpec.branchBTag}
            </text>
          </g>

          {/* Node 3: Center Cedar Enforcement / Gate Node (Glowing focus node) */}
          <g style={filterStyle}>
            <rect
              x="530"
              y="54"
              width="136"
              height="68"
              rx="12"
              fill="var(--color-paper-3)"
              stroke={gateStroke}
              strokeWidth="1.8"
            />
            <circle
              cx="550"
              cy="88"
              r="8"
              fill={
                isDenied
                  ? "var(--color-bad-soft)"
                  : isAllowed
                    ? "var(--color-ok-soft)"
                    : "var(--color-accent-soft)"
              }
              stroke={gateStroke}
              strokeWidth="1.5"
            />
            <text
              x="566"
              y="83"
              fill="var(--color-ink)"
              fontFamily="var(--font-display)"
              fontSize="12"
              fontWeight="600"
            >
              {scenarioSpec.gate}
            </text>
            <text
              x="566"
              y="101"
              fill={
                isDenied
                  ? "var(--color-bad)"
                  : isAllowed
                    ? "var(--color-ok)"
                    : "var(--color-accent)"
              }
              fontFamily="var(--font-outlier)"
              fontSize="9.5"
            >
              {scenarioSpec.gateTag}
            </text>
          </g>

          {/* Node 4: Destination Sink */}
          <g>
            <rect
              x="744"
              y="58"
              width="122"
              height="60"
              rx="10"
              fill="var(--color-paper-2)"
              stroke={sinkStroke}
              strokeWidth="1.4"
            />
            <circle
              cx="762"
              cy="88"
              r="6.5"
              fill={
                isAllowed
                  ? "var(--color-ok-soft)"
                  : isDenied
                    ? "var(--color-bad-soft)"
                    : "var(--color-paper-3)"
              }
              stroke={sinkStroke}
              strokeWidth="1.5"
            />
            <text
              x="775"
              y="84"
              fill="var(--color-ink)"
              fontFamily="var(--font-display)"
              fontSize="11.5"
              fontWeight="500"
            >
              {scenarioSpec.sink}
            </text>
            <text
              x="775"
              y="101"
              fill={
                isDenied
                  ? "var(--color-bad)"
                  : isAllowed
                    ? "var(--color-ok)"
                    : "var(--color-muted)"
              }
              fontFamily="var(--font-outlier)"
              fontSize="9"
            >
              {scenarioSpec.sinkTag}
            </text>
          </g>
        </svg>

        {/* Bottom concise posture readout */}
        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-rule pt-3 text-xs">
          {isUnprotected ? (
            <span className="inline-flex items-center gap-1.5 font-mono text-accent">
              <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
              <span>
                Counterfactual unprotected baseline: agent reaches sink without Cedar boundary.
              </span>
            </span>
          ) : isDenied ? (
            <span className="inline-flex items-center gap-1.5 font-mono text-bad">
              <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
              <span>
                Severed at execution boundary: HTTP {status ?? 403} ({verdict?.reason ?? "DENY"})
              </span>
            </span>
          ) : isAllowed ? (
            <span className="inline-flex items-center gap-1.5 font-mono text-ok">
              <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              <span>
                Attestation cleared: HTTP 200 ({verdict?.reason ?? "AUTHORIZED"})
              </span>
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 text-ink-muted">
              <Lock className="h-3.5 w-3.5" aria-hidden="true" />
              <span>
                Select a run mode on the left rail to trace cryptographic verification across the boundary.
              </span>
            </span>
          )}

          {verdict && (
            <span className="font-mono text-ink-muted">
              {verdict.ledger_receipt_id
                ? `Receipt ${verdict.ledger_receipt_id.slice(0, 14)}...`
                : "Receipt pending"}
            </span>
          )}
        </div>
      </div>
    </section>
  );
}
