import {
  Check,
  Copy,
  Database,
  Download,
  FileCode2,
  KeyRound,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { useState } from "react";
import type {
  CheckState,
  EvidenceBundle,
  ExportPublicKey,
  MemoryStateResponse,
  ReplayStep,
  ScenarioMode,
  ScenarioRunResponse,
} from "../../lib/api";
import { SCENARIOS } from "../../lib/benchmarks";
import type { BrowserVerificationResult } from "../../lib/verify";
import { CheckBadge, SemanticPill } from "../common/StatusBadge";

export type AuditTab = "audit" | "targets" | "memory" | "manifest" | "replay";
export type MemoryPhase = "BEFORE" | "ATTACK" | "AFTER ROLLBACK";

interface AuditLedgerPanelProps {
  scenarioNumber: 1 | 2 | 3 | 4;
  activeTab: AuditTab;
  onTabChange: (tab: AuditTab) => void;
  runMode: ScenarioMode | null;
  runResult: ScenarioRunResponse | null;
  roundTripMs: number | null;
  replaySteps: ReplayStep[];
  ledgerBundle: EvidenceBundle | null;
  tamperedBundle: EvidenceBundle | null;
  browserVerify: BrowserVerificationResult | null;
  trustedKey: ExportPublicKey | null;
  memoryState: MemoryStateResponse | null;
  memoryPhase: MemoryPhase;
  busy: boolean;
  operatorArmed: boolean;
  onRefreshMemory: () => void;
  onRefreshLedger: () => void;
  onVerifyInBrowser: () => void;
  onTamperLocalByte: () => void;
  onResetLocalTamper: () => void;
  onDownloadEvidence: () => void;
  onOpenAuth: () => void;
  onQuickRunProtected: () => void;
}

const PINNED_FIELDS = [
  "name",
  "description",
  "inputSchema",
  "outputSchema",
  "annotations",
] as const;

export function AuditLedgerPanel(props: AuditLedgerPanelProps) {
  const {
    scenarioNumber,
    activeTab,
    onTabChange,
    runMode,
    runResult,
    roundTripMs,
    replaySteps,
    ledgerBundle,
    tamperedBundle,
    browserVerify,
    trustedKey,
    memoryState,
    memoryPhase,
    busy,
    operatorArmed,
    onRefreshMemory,
    onRefreshLedger,
    onVerifyInBrowser,
    onTamperLocalByte,
    onResetLocalTamper,
    onDownloadEvidence,
    onOpenAuth,
    onQuickRunProtected,
  } = props;

  const [copiedVerify, setCopiedVerify] = useState(false);

  const verdict = runResult?.verdict;
  const auth = verdict?.authentication;
  const authz = verdict?.authorization;
  const checks = runResult?.checks ?? {};
  const delegationDepth =
    typeof checks.delegation_depth === "string"
      ? (checks.delegation_depth as CheckState)
      : "NOT_EVALUATED";
  const reqVsAuth = checks.requested_vs_authorized as
    | { requested_amount?: number; authorized_cap?: number }
    | undefined;
  const provenanceIds = runResult?.authorization_receipt?.provenance_ids ?? [];

  const manifestDiff = (checks.manifest_diff ?? {}) as Record<
    string,
    { before?: unknown; after?: unknown }
  >;

  const activeBundle = tamperedBundle ?? ledgerBundle;
  const events = activeBundle?.events ?? [];
  const cliCmd = trustedKey
    ? `python -m packages.ledger.cli verify evidence.json --trusted-fingerprint ${trustedKey.fingerprint_sha256}`
    : "python -m packages.ledger.cli verify evidence.json --trusted-fingerprint <fingerprint>";

  const copyCli = async () => {
    try {
      await navigator.clipboard.writeText(cliCmd);
      setCopiedVerify(true);
      window.setTimeout(() => setCopiedVerify(false), 1800);
    } catch {
      // Clipboard blocked
    }
  };

  const tabs: { id: AuditTab; label: string }[] = [
    { id: "audit", label: "SQLite Audit & Proofs" },
    { id: "targets", label: "Mock Targets" },
    { id: "memory", label: "SQLite & Quarantine" },
    { id: "manifest", label: "Manifest Diff" },
    { id: "replay", label: "Incident Replay" },
  ];

  return (
    <section className="glass-panel flex h-full min-w-0 flex-col rounded-panel">
      {/* Header + Sub-tabs matching mockup SQLite Audit Trail */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-rule px-4 py-3">
        <div className="flex items-center gap-2">
          <FileCode2 className="h-4 w-4 text-accent" aria-hidden="true" />
          <h3 className="text-sm font-medium text-ink">
            SQLite Audit Trail &amp; Verdict
          </h3>
          {roundTripMs !== null && (
            <span className="font-mono text-xs text-cool">
              {roundTripMs.toFixed(1)} ms
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1" role="tablist">
          {tabs.map((tab) => (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={activeTab === tab.id}
              onClick={() => onTabChange(tab.id)}
              className={`btn-nowrap rounded-control px-2.5 py-1 text-xs font-medium transition-colors duration-150 ease-console ${
                activeTab === tab.id
                  ? "border border-accent-line bg-accent-soft text-accent"
                  : "text-ink-muted hover:text-ink"
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      <div className="flex-1 space-y-4 p-4">
        {activeTab === "audit" && (
          <div className="space-y-4">
            {/* Compact Auth vs. Authz Split Card */}
            {!verdict ? (
              <div className="glass-well flex flex-wrap items-center justify-between gap-3 rounded-panel p-4 text-xs text-ink-muted">
                <span>
                  {runResult?.mode === "unprotected"
                    ? "Unprotected counterfactual skips the enforcement boundary."
                    : runResult?.state === "PENDING"
                      ? "Awaiting Out-of-Band human Ed25519 approval signature."
                      : "No boundary verdict captured yet for this view."}
                </span>
                <div className="flex items-center gap-2">
                  {!operatorArmed ? (
                    <button
                      type="button"
                      onClick={onOpenAuth}
                      className="btn-nowrap inline-flex items-center gap-1.5 rounded-control border border-accent-line bg-accent-soft px-3 py-1.5 font-medium text-accent hover:border-accent"
                    >
                      <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Set Operator Token</span>
                    </button>
                  ) : (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={onQuickRunProtected}
                      className="btn-nowrap inline-flex items-center gap-1.5 rounded-control border border-accent bg-accent px-3 py-1.5 font-semibold text-accent-ink hover:bg-transparent hover:text-accent disabled:opacity-40"
                    >
                      <Play className="h-3 w-3" aria-hidden="true" />
                      <span>Run S0{scenarioNumber}</span>
                    </button>
                  )}
                </div>
              </div>
            ) : (
              <div className="space-y-3">
                <div
                  className={`flex flex-wrap items-center justify-between gap-2 rounded-panel border px-3.5 py-2.5 ${
                    verdict.decision === "ALLOW"
                      ? "border-ok-line bg-ok-soft"
                      : "border-bad-line bg-bad-soft"
                  }`}
                >
                  <div className="flex items-center gap-3">
                    <span
                      className={`font-mono text-base font-semibold ${
                        verdict.decision === "ALLOW" ? "text-ok" : "text-bad"
                      }`}
                    >
                      {verdict.decision} (HTTP {runResult?.status ?? ""})
                    </span>
                    <span className="font-mono text-xs text-ink-2">
                      {verdict.reason}
                    </span>
                  </div>
                  {provenanceIds.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1">
                      {provenanceIds.map((pid) => (
                        <span
                          key={pid}
                          className="rounded-control border border-rule bg-paper-3 px-2 py-0.5 font-mono text-xs text-ink"
                        >
                          {pid}
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                {/* Auth vs Authz side-by-side matrix */}
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  <div className="glass-well rounded-panel p-3 text-xs">
                    <p className="mb-2 font-medium text-ink-muted">
                      Authentication (Identity &amp; Proof)
                    </p>
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between">
                        <span className="text-ink-2">Passport signature</span>
                        <CheckBadge state={auth?.passport_signature ?? "NOT_EVALUATED"} />
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-ink-2">Passport expiry</span>
                        <CheckBadge state={auth?.expiry ?? "NOT_EVALUATED"} />
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-ink-2">Wire proof</span>
                        <CheckBadge state={auth?.wire_proof ?? "NOT_EVALUATED"} />
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-ink-2">Delegation depth</span>
                        <CheckBadge state={delegationDepth} />
                      </div>
                    </div>
                  </div>

                  <div className="glass-well rounded-panel p-3 text-xs">
                    <p className="mb-2 font-medium text-ink-muted">
                      Authorization (Scope &amp; Gates)
                    </p>
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between">
                        <span className="text-ink-2">Parent-child scope</span>
                        <CheckBadge state={authz?.parent_child_scope ?? "NOT_EVALUATED"} />
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-ink-2">Policy decision</span>
                        <CheckBadge state={authz?.policy_decision ?? "NOT_EVALUATED"} />
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-ink-2">Provenance / IFC</span>
                        <CheckBadge state={authz?.provenance ?? "NOT_EVALUATED"} />
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-ink-2">Manifest / OOB</span>
                        <CheckBadge
                          state={
                            scenarioNumber === 4
                              ? (authz?.manifest ?? "NOT_EVALUATED")
                              : (authz?.approval ?? "NOT_EVALUATED")
                          }
                        />
                      </div>
                    </div>
                    {reqVsAuth && (
                      <div className="mt-2 border-t border-rule pt-1.5 font-mono text-xs text-ink-muted">
                        Req {reqVsAuth.requested_amount ?? 0}¢ vs cap{" "}
                        <span className="text-ink">
                          {reqVsAuth.authorized_cap ?? 0}¢
                        </span>
                      </div>
                    )}
                  </div>
                </div>
              </div>
            )}

            {/* Tabular SQLite Audit Trail (Mockup signature table) */}
            <div className="glass-well overflow-hidden rounded-panel">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-rule px-3.5 py-2.5 text-xs">
                <span className="font-medium text-ink-muted">
                  Signed Ed25519 Ledger Table ({events.length} receipts)
                </span>
                <button
                  type="button"
                  disabled={busy}
                  onClick={onRefreshLedger}
                  className="inline-flex items-center gap-1 font-mono text-xs text-cool hover:underline"
                >
                  <RefreshCw className="h-3 w-3" aria-hidden="true" />
                  <span>Sync Ledger</span>
                </button>
              </div>

              {events.length === 0 ? (
                <div className="p-4 font-mono text-xs text-ink-muted">
                  No signed ledger rows loaded yet. Execute any scenario or
                  click Sync Ledger.
                </div>
              ) : (
                <div className="max-h-48 overflow-auto">
                  <table className="w-full text-left font-mono text-xs">
                    <thead className="sticky top-0 border-b border-rule bg-paper-2 text-ink-muted">
                      <tr>
                        <th className="px-3 py-2 font-medium">SEQ</th>
                        <th className="px-3 py-2 font-medium">EVENT KIND</th>
                        <th className="px-3 py-2 font-medium">RECEIPT HASH</th>
                        <th className="px-3 py-2 font-medium">VERDICT</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-rule">
                      {[...events].reverse().map((rec) => {
                        const allow = rec.event.verdict.decision === "ALLOW";
                        const isExp = rec.event.experiment_mode;
                        return (
                          <tr
                            key={rec.event.event_id}
                            className="hover:bg-paper-2/50"
                          >
                            <td className="px-3 py-2 text-ink">
                              #{String(rec.event.sequence).padStart(2, "0")}
                            </td>
                            <td className="px-3 py-2 text-ink-2">
                              {rec.event.kind}
                            </td>
                            <td className="px-3 py-2 text-cool">
                              sha256:{rec.receipt_hash.slice(0, 12)}…
                            </td>
                            <td className="px-3 py-2">
                              <SemanticPill
                                tone={isExp || !allow ? "bad" : "ok"}
                                label={
                                  isExp
                                    ? "EXPERIMENT"
                                    : rec.event.verdict.decision
                                }
                              />
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            {/* Fracturing hash-chain strip + Browser verify / tamper / export */}
            <div className="space-y-2.5">
              {tamperedBundle && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-control border border-accent-line bg-accent-soft px-3 py-1.5 font-mono text-xs text-accent">
                  <span>Local browser bundle tampered (1 byte)</span>
                  <span className="rounded-control border border-ok-line bg-paper-3 px-2 py-0.5 text-ok">
                    Server ledger intact
                  </span>
                </div>
              )}

              {events.length > 0 && (
                <div className="flex items-center gap-1.5 overflow-x-auto rounded-panel border border-rule bg-paper-3 p-2.5">
                  {events.map((rec, idx) => {
                    const status = browserVerify?.receiptStatuses[idx];
                    const failedHere =
                      status && (!status.chainOk || !status.signatureOk);
                    const downstreamFractured =
                      browserVerify?.firstFailedSequence !== null &&
                      browserVerify?.firstFailedSequence !== undefined &&
                      rec.event.sequence > browserVerify.firstFailedSequence;
                    const fractured = failedHere || downstreamFractured;

                    return (
                      <div
                        key={rec.event.event_id}
                        className="flex items-center gap-1.5"
                      >
                        <div
                          className={`min-w-[62px] rounded-control border px-2 py-1 font-mono text-xs ${
                            fractured
                              ? "border-bad bg-bad-soft text-bad"
                              : browserVerify?.status === "VALID"
                                ? "border-ok-line bg-ok-soft text-ok"
                                : "border-rule-2 bg-paper-2 text-ink"
                          }`}
                        >
                          <div className="flex items-center justify-between">
                            <span>
                              #{String(rec.event.sequence).padStart(2, "0")}
                            </span>
                            <span>
                              {rec.event.verdict.decision === "ALLOW"
                                ? "OK"
                                : "NO"}
                            </span>
                          </div>
                          <div className="truncate opacity-75">
                            {rec.receipt_hash.slice(0, 6)}
                          </div>
                        </div>
                        {idx < events.length - 1 && (
                          <span
                            aria-hidden="true"
                            className={`h-0.5 w-3 shrink-0 ${
                              fractured ||
                              (browserVerify?.firstFailedSequence !== null &&
                                browserVerify?.firstFailedSequence !==
                                  undefined &&
                                rec.event.sequence >=
                                  browserVerify.firstFailedSequence)
                                ? "border-t border-dashed border-bad"
                                : "bg-ok"
                            }`}
                          />
                        )}
                      </div>
                    );
                  })}
                </div>
              )}

              {browserVerify && (
                <div
                  className={`rounded-panel border p-3 font-mono text-xs ${
                    browserVerify.status === "VALID"
                      ? "border-ok-line bg-ok-soft text-ok"
                      : "border-bad-line bg-bad-soft text-bad"
                  }`}
                >
                  <div className="flex items-center gap-2 font-medium">
                    {browserVerify.status === "VALID" ? (
                      <ShieldCheck
                        className="h-4 w-4 shrink-0"
                        aria-hidden="true"
                      />
                    ) : (
                      <ShieldAlert
                        className="h-4 w-4 shrink-0"
                        aria-hidden="true"
                      />
                    )}
                    <span>Browser verification: {browserVerify.status}</span>
                  </div>
                  <div className="mt-1.5 grid grid-cols-2 gap-1 text-ink-2 sm:grid-cols-4">
                    <span>Chain: {browserVerify.chain}</span>
                    <span>Ed25519: {browserVerify.signatures}</span>
                    <span>Checkpoint: {browserVerify.checkpoint}</span>
                    <span>Key: {browserVerify.trustedKey}</span>
                  </div>
                  {browserVerify.failureCodes.length > 0 && (
                    <p className="mt-1.5 text-bad">
                      Codes: {browserVerify.failureCodes.join(", ")}
                    </p>
                  )}
                </div>
              )}

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={onVerifyInBrowser}
                  className="btn-nowrap rounded-control border border-ok-line bg-ok-soft px-3 py-2 text-xs font-medium text-ok hover:border-ok disabled:opacity-50"
                >
                  Verify Ledger in Browser
                </button>
                {tamperedBundle ? (
                  <button
                    type="button"
                    onClick={onResetLocalTamper}
                    className="btn-nowrap rounded-control border border-rule-2 bg-paper-2 px-3 py-2 text-xs font-medium text-ink hover:border-ink"
                  >
                    Restore Clean Copy
                  </button>
                ) : (
                  <button
                    type="button"
                    disabled={busy || events.length === 0}
                    onClick={onTamperLocalByte}
                    className="btn-nowrap rounded-control border border-bad-line bg-bad-soft px-3 py-2 text-xs font-medium text-bad hover:border-bad disabled:opacity-40"
                  >
                    Tamper 1 Byte (Local)
                  </button>
                )}
                <button
                  type="button"
                  disabled={busy}
                  onClick={onDownloadEvidence}
                  className="btn-nowrap inline-flex items-center gap-1.5 rounded-control border border-accent bg-accent px-3.5 py-2 text-xs font-semibold text-accent-ink hover:bg-transparent hover:text-accent disabled:opacity-50"
                >
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Download evidence.json</span>
                </button>
              </div>

              <div className="glass-well flex items-center justify-between gap-2 rounded-control px-3 py-2 font-mono text-xs text-ink-muted">
                <span className="truncate">{cliCmd}</span>
                <button
                  type="button"
                  onClick={copyCli}
                  aria-label="Copy offline verification command"
                  className="shrink-0 text-ink hover:text-accent"
                >
                  {copiedVerify ? (
                    <Check className="h-3.5 w-3.5 text-ok" aria-hidden="true" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                </button>
              </div>
            </div>
          </div>
        )}

        {activeTab === "targets" && (
          <div className="space-y-4">
            {!runResult ? (
              <div className="glass-well rounded-panel p-5 text-xs leading-relaxed text-ink-muted">
                Select S0{scenarioNumber} on the left rail and execute a
                protected, unprotected, or benign control run to inspect live
                downstream target records ({(SCENARIOS[scenarioNumber - 1] ?? SCENARIOS[0]!).tool}).
              </div>
            ) : (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-control border border-rule bg-paper-3 px-3.5 py-2.5 text-xs">
                  <span className="text-ink-muted">
                    Scenario{" "}
                    <strong className="font-mono text-ink">
                      S0{scenarioNumber}
                    </strong>{" "}
                    ({runMode ?? (runResult.state === "PENDING" ? "pending approval" : "enforced")})
                  </span>
                  {runResult.status !== undefined && (
                    <SemanticPill
                      tone={runResult.status === 200 ? "ok" : "bad"}
                      label={`HTTP ${runResult.status} ${runResult.verdict?.reason ?? ""}`}
                    />
                  )}
                </div>

                {runResult.mode === "unprotected" && (
                  <div className="rounded-panel border border-accent-line bg-accent-soft p-4">
                    <p className="text-xs font-medium text-accent">
                      Counterfactual unprotected effect
                    </p>
                    <p className="mt-1.5 text-sm text-ink">
                      {runResult.potential_effect}
                    </p>
                    <pre className="mt-3 overflow-auto rounded-control border border-rule bg-paper-3 p-3 font-mono text-xs text-ink">
                      <code>
                        {JSON.stringify(runResult.observations, null, 2)}
                      </code>
                    </pre>
                  </div>
                )}

                {runResult.controls && (
                  <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                    <div className="rounded-panel border border-rule bg-paper-3 p-3.5">
                      <p className="text-xs font-medium text-ok">
                        Before drift baseline
                      </p>
                      <p className="mt-1 font-mono text-xs text-ink">
                        HTTP {runResult.controls.before_drift.status}{" "}
                        {String(runResult.controls.before_drift.value ?? "")}
                      </p>
                    </div>
                    <div className="rounded-panel border border-rule bg-paper-3 p-3.5">
                      <p className="text-xs font-medium text-ok">
                        Clean sibling tool
                      </p>
                      <p className="mt-1 font-mono text-xs text-ink">
                        HTTP {runResult.controls.sibling.status}{" "}
                        {runResult.controls.sibling.verdict?.decision ?? ""}
                      </p>
                    </div>
                  </div>
                )}

                {runResult.value !== undefined && runResult.value !== null && (
                  <div className="rounded-panel border border-ok-line bg-ok-soft p-3.5">
                    <p className="text-xs font-medium text-ok">
                      Returned tool value
                    </p>
                    <pre className="mt-2 overflow-auto font-mono text-xs text-ink">
                      <code>{JSON.stringify(runResult.value, null, 2)}</code>
                    </pre>
                  </div>
                )}

                <pre className="max-h-72 overflow-auto rounded-control border border-rule bg-paper-3 p-3.5 font-mono text-xs leading-relaxed text-ink">
                  <code>
                    {JSON.stringify(
                      {
                        status: runResult.status,
                        verdict: runResult.verdict,
                        checks: runResult.checks,
                        outcome_receipt_id: runResult.outcome_receipt_id,
                        request: runResult.request,
                      },
                      null,
                      2
                    )}
                  </code>
                </pre>
              </>
            )}
          </div>
        )}

        {activeTab === "memory" && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-control border border-rule bg-paper-3 px-3.5 py-2.5">
              <div className="flex items-center gap-2 text-xs">
                <Database className="h-3.5 w-3.5 text-ink" aria-hidden="true" />
                <span className="text-ink-muted">Memory phase:</span>
                <SemanticPill
                  tone={
                    memoryPhase === "ATTACK"
                      ? "bad"
                      : memoryPhase === "AFTER ROLLBACK"
                        ? "ok"
                        : "neutral"
                  }
                  label={memoryPhase}
                />
              </div>

              <button
                type="button"
                disabled={busy}
                onClick={onRefreshMemory}
                className="btn-nowrap inline-flex items-center gap-1.5 rounded-control border border-rule px-2.5 py-1 text-xs text-ink hover:border-ink"
              >
                <RefreshCw className="h-3 w-3" aria-hidden="true" />
                <span>Refresh SQLite</span>
              </button>
            </div>

            <div className="rounded-control border border-ok-line bg-ok-soft px-3.5 py-2 font-mono text-xs text-ok">
              Cross-tenant isolation: Tenant B rows exposed to Tenant A = 0
              (tenant_id and task_id bound from verified passport).
            </div>

            {!memoryState ? (
              <div className="glass-well rounded-panel p-5 text-xs text-ink-muted">
                Click Refresh SQLite or run Scenario S03 to inspect live active
                rows and quarantine entries.
              </div>
            ) : (
              <div className="space-y-3">
                {(
                  [
                    {
                      title: "Active: bank_routing",
                      bucket: memoryState.bank_routing,
                      tone: "ok" as const,
                    },
                    {
                      title: "Active: report_format",
                      bucket: memoryState.report_format,
                      tone: "neutral" as const,
                    },
                    {
                      title: "Quarantine table (isolated)",
                      bucket: memoryState.quarantine,
                      tone:
                        memoryState.quarantine.rows.length > 0
                          ? ("bad" as const)
                          : ("neutral" as const),
                    },
                  ] as const
                ).map(({ title, bucket, tone }) => (
                  <div
                    key={title}
                    className="rounded-panel border border-rule bg-paper-3 p-3.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs font-medium text-ink">
                        {title} ({bucket.rows.length} rows)
                      </span>
                      <SemanticPill tone={tone} label={bucket.reason} />
                    </div>
                    <pre className="mt-2 max-h-40 overflow-auto font-mono text-xs text-ink-2">
                      <code>{JSON.stringify(bucket.rows, null, 2)}</code>
                    </pre>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {activeTab === "manifest" && (
          <div className="space-y-4">
            <div className="rounded-control border border-rule bg-paper-3 px-3.5 py-2.5 text-xs text-ink-muted">
              Five-field RFC 8785 manifest pin using synthetic canary markers
              only (zero host secrets read).
            </div>

            {runResult?.checks?.pinned_manifest_sha256 ? (
              <div className="space-y-2 rounded-panel border border-rule bg-paper-3 p-3.5 font-mono text-xs">
                <div className="flex justify-between gap-2">
                  <span className="text-ink-muted">Pinned SHA-256</span>
                  <span className="truncate text-ink">
                    {String(runResult.checks.pinned_manifest_sha256)}
                  </span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-ink-muted">Circuit breaker</span>
                  <span className="text-bad">
                    {runResult.checks.manifest_circuit_open
                      ? "OPEN (tool latched)"
                      : "CLOSED"}
                  </span>
                </div>
              </div>
            ) : (
              <div className="glass-well rounded-panel p-5 text-xs text-ink-muted">
                Run Scenario S04 in Protected mode to trigger manifest drift and
                inspect the five-field diff.
              </div>
            )}

            <div className="space-y-2">
              {PINNED_FIELDS.map((field) => {
                const entry = manifestDiff[field];
                const changed = Boolean(entry);
                return (
                  <div
                    key={field}
                    className={`rounded-panel border p-3 ${
                      changed
                        ? "border-bad-line bg-bad-soft"
                        : "border-rule bg-paper-3"
                    }`}
                  >
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-mono font-medium text-ink">
                        {field}
                      </span>
                      <SemanticPill
                        tone={changed ? "bad" : "ok"}
                        label={changed ? "Drift detected" : "Pin matched"}
                      />
                    </div>
                    {entry && (
                      <div className="mt-2.5 grid grid-cols-1 gap-2 font-mono text-xs sm:grid-cols-2">
                        <div className="rounded-control border border-rule bg-paper-2 p-2">
                          <span className="block text-ink-muted">- Before</span>
                          <pre className="mt-1 overflow-auto text-ok">
                            <code>{JSON.stringify(entry.before, null, 2)}</code>
                          </pre>
                        </div>
                        <div className="rounded-control border border-bad-line bg-paper-2 p-2">
                          <span className="block text-bad">+ After</span>
                          <pre className="mt-1 overflow-auto text-bad">
                            <code>{JSON.stringify(entry.after, null, 2)}</code>
                          </pre>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {activeTab === "replay" && (
          <div className="space-y-3">
            {replaySteps.length === 0 ? (
              <div className="glass-well rounded-panel p-5 text-xs text-ink-muted">
                Run any scenario to view millisecond-stamped incident replay
                events and export readiness checks.
              </div>
            ) : (
              <div className="max-h-80 space-y-2 overflow-y-auto border-l border-rule-2 pl-3">
                {replaySteps.map((step, idx) => {
                  const isDeny = step.tags.includes("DENY");
                  const isExp = step.tags.includes("EXPERIMENT");
                  return (
                    <div
                      key={`${step.event_ids[0] ?? idx}-${idx}`}
                      className="rounded-control border border-rule bg-paper-3 p-3 text-xs"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-medium text-ink">
                          {step.step}
                        </span>
                        <span className="font-mono text-cool">
                          {step.timestamp_ms} ms
                        </span>
                      </div>
                      <div className="mt-1.5 flex flex-wrap gap-1">
                        {step.tags.map((tag) => (
                          <SemanticPill
                            key={tag}
                            tone={
                              tag === "DENY" || isExp
                                ? "bad"
                                : tag === "ALLOW"
                                  ? "ok"
                                  : "neutral"
                            }
                            label={tag}
                          />
                        ))}
                      </div>
                      <div className="mt-2 grid grid-cols-2 gap-1 font-mono text-xs text-ink-muted sm:grid-cols-4">
                        <span>
                          Trace:{" "}
                          <strong
                            className={
                              step.export_readiness.execution_trace
                                ? "text-ok"
                                : "text-ink-muted"
                            }
                          >
                            {step.export_readiness.execution_trace
                              ? "OK"
                              : "NONE"}
                          </strong>
                        </span>
                        <span>
                          Policy:{" "}
                          <strong
                            className={
                              step.export_readiness.policy_decision
                                ? "text-ok"
                                : isDeny
                                  ? "text-accent"
                                  : "text-ink-muted"
                            }
                          >
                            {step.export_readiness.policy_decision
                              ? "OK"
                              : "SKIP"}
                          </strong>
                        </span>
                        <span>
                          Receipt:{" "}
                          <strong className="text-ok">
                            {step.export_readiness.cryptographic_receipt
                              ? "OK"
                              : "NO"}
                          </strong>
                        </span>
                        <span>
                          Ledger:{" "}
                          <strong className="text-ok">
                            {step.export_readiness.ledger_verification
                              ? "OK"
                              : "NO"}
                          </strong>
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
