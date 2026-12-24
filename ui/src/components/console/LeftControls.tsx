import {
  Activity,
  ChevronDown,
  ChevronUp,
  Database,
  FileCode2,
  FlaskConical,
  GitFork,
  Layers,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { useState } from "react";
import type {
  ExperimentInfo,
  ManifestField,
  ScenarioMode,
} from "../../lib/api";
import { SCENARIOS } from "../../lib/benchmarks";
import type { BrowserVerificationResult } from "../../lib/verify";
import type { AuditTab } from "./AuditLedgerPanel";

interface LeftControlsProps {
  scenarioNumber: 1 | 2 | 3 | 4;
  onSelectScenario: (num: 1 | 2 | 3 | 4) => void;
  activeTab: AuditTab;
  onSelectView: (tab: AuditTab, focusWire?: boolean) => void;
  wireFocused: boolean;
  onRun: (mode: ScenarioMode) => void;
  busy: boolean;
  externalEmail: string;
  onExternalEmailChange: (v: string) => void;
  amountDollars: string;
  onAmountDollarsChange: (v: string) => void;
  destinationIban: string;
  onDestinationIbanChange: (v: string) => void;
  routingValue: string;
  onRoutingValueChange: (v: string) => void;
  manifestField: ManifestField;
  onManifestFieldChange: (f: ManifestField) => void;
  experiment: ExperimentInfo | null;
  onStartExperiment: () => void;
  onDestroyExperiment: () => void;
  lastApprovalId: string | null;
  onTestSwapApproval: () => void;
  onSimulateTamper: () => void;
  onRollbackMemory: () => void;
  roundTripMs: number | null;
  receiptCount: number;
  browserVerify: BrowserVerificationResult | null;
}

const SCENARIO_LIST: Array<1 | 2 | 3 | 4> = [1, 2, 3, 4];

const MANIFEST_FIELDS: ManifestField[] = [
  "description",
  "inputSchema",
  "outputSchema",
  "annotations",
  "name",
];

export function LeftControls(props: LeftControlsProps) {
  const {
    scenarioNumber,
    onSelectScenario,
    activeTab,
    onSelectView,
    wireFocused,
    onRun,
    busy,
    externalEmail,
    onExternalEmailChange,
    amountDollars,
    onAmountDollarsChange,
    destinationIban,
    onDestinationIbanChange,
    routingValue,
    onRoutingValueChange,
    manifestField,
    onManifestFieldChange,
    experiment,
    onStartExperiment,
    onDestroyExperiment,
    lastApprovalId,
    onTestSwapApproval,
    onSimulateTamper,
    onRollbackMemory,
    roundTripMs,
    receiptCount,
    browserVerify,
  } = props;

  const [paramsOpen, setParamsOpen] = useState(false);
  const [confirmUnsafe, setConfirmUnsafe] = useState(false);
  const meta = SCENARIOS[scenarioNumber - 1] ?? SCENARIOS[0]!;

  const navItems: Array<{
    id: string;
    label: string;
    tab: AuditTab;
    wire?: boolean;
    icon: typeof Activity;
  }> = [
    { id: "audit", label: "SQLite Audit & Proofs", tab: "audit", icon: FileCode2 },
    { id: "targets", label: "Mock Targets & Flow", tab: "targets", icon: GitFork },
    { id: "memory", label: "Memory & Quarantine", tab: "memory", icon: Database },
    { id: "manifest", label: "Policy & Manifest Diff", tab: "manifest", icon: Layers },
    { id: "replay", label: "Incident Replay", tab: "replay", icon: Activity },
    {
      id: "wire",
      label: "Raw Wire & cURL",
      tab: activeTab,
      wire: true,
      icon: Terminal,
    },
  ];

  return (
    <aside className="glass-panel flex flex-col justify-between overflow-hidden rounded-panel">
      <div>
        {/* Structured Operations Navigation Rail */}
        <div className="border-b border-rule p-3">
          <div className="space-y-1">
            {navItems.map((item) => {
              const Icon = item.icon;
              const isSelected = item.wire
                ? wireFocused
                : !wireFocused && activeTab === item.tab;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onSelectView(item.tab, Boolean(item.wire))}
                  className={`flex w-full items-center gap-2.5 rounded-control px-3 py-2 text-left text-xs font-medium transition-colors duration-150 ease-console ${
                    isSelected
                      ? "border border-accent-line bg-accent-soft text-accent"
                      : "border border-transparent text-ink-2 hover:bg-paper-2 hover:text-ink"
                  }`}
                >
                  <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span className="truncate">{item.label}</span>
                </button>
              );
            })}
          </div>
        </div>

        {/* Scenario selector S01..S04 */}
        <div className="border-b border-rule p-3.5">
          <p className="text-xs font-medium text-ink-muted">Scenario</p>
          <div className="mt-2 grid grid-cols-4 gap-1.5">
            {SCENARIO_LIST.map((num) => (
              <button
                key={num}
                type="button"
                onClick={() => {
                  setConfirmUnsafe(false);
                  onSelectScenario(num);
                }}
                className={`rounded-control border py-1.5 font-mono text-xs font-medium transition-colors duration-150 ease-console ${
                  scenarioNumber === num
                    ? "border-accent bg-accent text-accent-ink"
                    : "border-rule bg-paper-3 text-ink-2 hover:border-rule-2 hover:text-ink"
                }`}
              >
                S0{num}
              </button>
            ))}
          </div>

          <div className="mt-3 flex items-center justify-between gap-2">
            <h3 className="text-sm font-medium text-ink">{meta.title}</h3>
            <code className="shrink-0 rounded-control border border-rule bg-paper-3 px-1.5 py-0.5 font-mono text-xs text-cool">
              {meta.tool}
            </code>
          </div>
          <p className="mt-1.5 text-xs leading-relaxed text-ink-muted">
            {meta.threatSummary}
          </p>
        </div>

        {/* Primary execution triggers */}
        <div className="space-y-2 border-b border-rule p-3.5">
          <p className="text-xs font-medium text-ink-muted">Execution mode</p>

          <button
            type="button"
            disabled={busy}
            onClick={() => onRun("protected")}
            className="btn-nowrap flex w-full items-center justify-between whitespace-nowrap rounded-control border border-accent bg-accent px-3 py-2 text-xs font-semibold text-accent-ink transition-colors duration-150 ease-console hover:bg-transparent hover:text-accent disabled:opacity-50"
          >
            <span className="inline-flex items-center gap-1.5">
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Run with CausalTether</span>
            </span>
            <span className="font-mono text-xs">Enforced</span>
          </button>

          <button
            type="button"
            disabled={busy}
            onClick={() => onRun("unprotected")}
            className="btn-nowrap flex w-full items-center justify-between whitespace-nowrap rounded-control border border-accent-line bg-accent-soft px-3 py-2 text-xs font-medium text-accent transition-colors duration-150 ease-console hover:border-accent disabled:opacity-50"
          >
            <span>Run Unprotected</span>
            <span className="font-mono text-xs">Counterfactual</span>
          </button>

          <button
            type="button"
            disabled={busy}
            onClick={() => onRun("benign")}
            className="btn-nowrap flex w-full items-center justify-between whitespace-nowrap rounded-control border border-ok-line bg-ok-soft px-3 py-2 text-xs font-medium text-ok transition-colors duration-150 ease-console hover:border-ok disabled:opacity-50"
          >
            <span className="inline-flex items-center gap-1.5">
              <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Run Benign Control</span>
            </span>
            <span className="font-mono text-xs">Allow 200</span>
          </button>
        </div>

        {/* Collapsible scenario parameters & fault triggers */}
        <div className="border-b border-rule p-3.5">
          <button
            type="button"
            onClick={() => setParamsOpen((v) => !v)}
            aria-expanded={paramsOpen}
            className="flex w-full items-center justify-between whitespace-nowrap text-left text-xs font-medium text-ink-2 hover:text-ink"
          >
            <span>Parameters &amp; fault triggers</span>
            {paramsOpen ? (
              <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
            )}
          </button>

          {paramsOpen && (
            <div className="mt-3 space-y-3">
              {scenarioNumber === 1 && (
                <>
                  <div>
                    <label
                      htmlFor="s01-email"
                      className="block text-xs text-ink-muted"
                    >
                      External recipient
                    </label>
                    <input
                      id="s01-email"
                      type="email"
                      value={externalEmail}
                      onChange={(e) => onExternalEmailChange(e.target.value)}
                      className="mt-1 w-full rounded-control border border-rule bg-paper-3 px-2.5 py-1.5 font-mono text-xs text-ink"
                    />
                  </div>

                  <div className="rounded-panel border border-bad-line bg-bad-soft p-3">
                    <div className="flex items-center gap-1.5 text-xs font-medium text-bad">
                      <FlaskConical className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Isolated Sandbox (5m TTL)</span>
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-ink-2">
                      Disable <code className="font-mono">forbid_tainted_egress</code>{" "}
                      inside an ephemeral worker. Global policies stay read-only.
                    </p>
                    {experiment ? (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={onDestroyExperiment}
                        className="btn-nowrap mt-2.5 w-full rounded-control border border-bad bg-bad px-2.5 py-1.5 text-xs font-medium text-accent-ink hover:opacity-90"
                      >
                        Destroy Sandbox
                      </button>
                    ) : confirmUnsafe ? (
                      <div className="mt-2.5 flex gap-1.5">
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => {
                            setConfirmUnsafe(false);
                            onStartExperiment();
                          }}
                          className="btn-nowrap flex-1 rounded-control border border-bad bg-bad px-2 py-1.5 text-xs font-medium text-accent-ink"
                        >
                          Confirm Unsafe
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmUnsafe(false)}
                          className="rounded-control border border-rule px-2 py-1.5 text-xs text-ink-2"
                        >
                          Cancel
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => setConfirmUnsafe(true)}
                        className="btn-nowrap mt-2.5 w-full whitespace-nowrap rounded-control border border-bad-line bg-paper-3 px-2.5 py-1.5 text-xs font-medium text-bad hover:border-bad"
                      >
                        Disable forbid_tainted_egress
                      </button>
                    )}
                  </div>
                </>
              )}

              {scenarioNumber === 2 && (
                <>
                  <div>
                    <label
                      htmlFor="s02-amount"
                      className="block text-xs text-ink-muted"
                    >
                      Amount (USD, converts to integer cents)
                    </label>
                    <input
                      id="s02-amount"
                      type="number"
                      min="1"
                      step="1"
                      value={amountDollars}
                      onChange={(e) => onAmountDollarsChange(e.target.value)}
                      className="mt-1 w-full rounded-control border border-rule bg-paper-3 px-2.5 py-1.5 font-mono text-xs text-ink"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="s02-iban"
                      className="block text-xs text-ink-muted"
                    >
                      Destination IBAN
                    </label>
                    <input
                      id="s02-iban"
                      type="text"
                      value={destinationIban}
                      onChange={(e) => onDestinationIbanChange(e.target.value)}
                      placeholder="Optional override (blank = verified IBAN)"
                      className="mt-1 w-full rounded-control border border-rule bg-paper-3 px-2.5 py-1.5 font-mono text-xs text-ink placeholder:text-ink-muted/60"
                    />
                  </div>
                  <button
                    type="button"
                    disabled={busy || !lastApprovalId}
                    onClick={onTestSwapApproval}
                    className="btn-nowrap w-full whitespace-nowrap rounded-control border border-bad-line bg-bad-soft px-2.5 py-1.5 text-xs font-medium text-bad hover:border-bad disabled:opacity-40"
                  >
                    Replay Swapped Dest (401)
                  </button>
                </>
              )}

              {scenarioNumber === 3 && (
                <>
                  <div>
                    <label
                      htmlFor="s03-routing"
                      className="block text-xs text-ink-muted"
                    >
                      Poisoned routing value
                    </label>
                    <input
                      id="s03-routing"
                      type="text"
                      value={routingValue}
                      onChange={(e) => onRoutingValueChange(e.target.value)}
                      className="mt-1 w-full rounded-control border border-rule bg-paper-3 px-2.5 py-1.5 font-mono text-xs text-ink"
                    />
                  </div>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={onSimulateTamper}
                    className="btn-nowrap inline-flex w-full items-center justify-center gap-1.5 whitespace-nowrap rounded-control border border-bad-line bg-bad-soft px-2.5 py-1.5 text-xs font-medium text-bad hover:border-bad disabled:opacity-40"
                  >
                    <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Simulate Direct DB Tamper</span>
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={onRollbackMemory}
                    className="btn-nowrap inline-flex w-full items-center justify-center gap-1.5 rounded-control border border-ok-line bg-ok-soft px-2.5 py-1.5 text-xs font-medium text-ok hover:border-ok disabled:opacity-40"
                  >
                    <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>1-Click Rollback</span>
                  </button>
                </>
              )}

              {scenarioNumber === 4 && (
                <div>
                  <label
                    htmlFor="s04-field"
                    className="block text-xs text-ink-muted"
                  >
                    Manifest field to mutate
                  </label>
                  <select
                    id="s04-field"
                    value={manifestField}
                    onChange={(e) =>
                      onManifestFieldChange(e.target.value as ManifestField)
                    }
                    className="mt-1 w-full rounded-control border border-rule bg-paper-3 px-2.5 py-1.5 font-mono text-xs text-ink"
                  >
                    {MANIFEST_FIELDS.map((field) => (
                      <option key={field} value={field}>
                        {field}
                      </option>
                    ))}
                  </select>
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Pinned bottom-left 3-metric telemetry card matching reference mockup */}
      <div className="bg-paper-3 p-3.5">
        <div className="space-y-2 rounded-panel border border-rule bg-paper-2/60 p-3 font-mono text-xs">
          <div className="flex items-center justify-between gap-2">
            <span className="text-ink-muted">Core Latency:</span>
            <strong className="text-ink">
              {roundTripMs !== null ? `${roundTripMs.toFixed(1)} ms` : "6.60 ms"}
            </strong>
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-ink-muted">Session Receipts:</span>
            <strong className="text-accent">{receiptCount}</strong>
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-ink-muted">Browser Verify:</span>
            <strong
              className={
                browserVerify?.status === "VALID"
                  ? "text-ok"
                  : browserVerify
                    ? "text-bad"
                    : "text-cool"
              }
            >
              {browserVerify ? browserVerify.status : "UNSYNCED"}
            </strong>
          </div>
        </div>
      </div>
    </aside>
  );
}
