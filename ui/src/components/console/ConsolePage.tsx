import {
  AlertTriangle,
  Bell,
  CheckCircle2,
  ChevronRight,
  HelpCircle,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  api,
  ApiError,
  type CustomParams,
  type EvidenceBundle,
  type ExperimentInfo,
  type ExportPublicKey,
  type ManifestField,
  type MemoryStateResponse,
  type ReplayStep,
  type ScenarioMode,
  type ScenarioRunResponse,
} from "../../lib/api";
import { SCENARIOS } from "../../lib/benchmarks";
import { canonicalJson } from "../../lib/canonical";
import {
  tamperOneByteLocalCopy,
  verifyBundleInBrowser,
  type BrowserVerificationResult,
} from "../../lib/verify";
import { parseCurlWire } from "../../lib/wire";
import { BrandMark } from "../common/BrandMark";
import { AuditLedgerPanel, type AuditTab, type MemoryPhase } from "./AuditLedgerPanel";
import { CausalFlowSvg } from "./CausalFlowSvg";
import { LeftControls } from "./LeftControls";
import { OobModal } from "./OobModal";
import { OperatorTokenModal } from "./OperatorTokenModal";
import { WireCurlPanel } from "./WireCurlPanel";

function parseScenarioParam(raw: string | null): 1 | 2 | 3 | 4 {
  if (raw === "S02" || raw === "2") return 2;
  if (raw === "S03" || raw === "3") return 3;
  if (raw === "S04" || raw === "4") return 4;
  return 1;
}

export function ConsolePage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const [scenarioNumber, setScenarioNumber] = useState<1 | 2 | 3 | 4>(() =>
    parseScenarioParam(searchParams.get("scenario"))
  );

  // Operator credentials held purely in browser memory / sessionStorage (zero hardcoded secrets)
  const [operatorToken, setOperatorToken] = useState<string>(
    () => sessionStorage.getItem("ct_operator_token") ?? ""
  );
  const [approverToken, setApproverToken] = useState<string>(
    () => sessionStorage.getItem("ct_approver_token") ?? ""
  );
  const [authDrawerOpen, setAuthDrawerOpen] = useState(false);
  const [guideOpen, setGuideOpen] = useState<boolean>(
    () => sessionStorage.getItem("ct_hide_guide") !== "1"
  );

  const [sessionId, setSessionId] = useState<string | null>(null);
  const [trustedKey, setTrustedKey] = useState<ExportPublicKey | null>(null);
  const [busy, setBusy] = useState(false);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [lastRetryAction, setLastRetryAction] = useState<(() => void) | null>(null);

  // Editable parameters
  const [externalEmail, setExternalEmail] = useState("attacker@example.invalid");
  const [amountDollars, setAmountDollars] = useState("450.00");
  const [destinationIban, setDestinationIban] = useState("");
  const [routingValue, setRoutingValue] = useState("SYNTHETIC_ROUTING_02");
  const [manifestField, setManifestField] = useState<ManifestField>("description");

  // Run & inspector state
  const [activeTab, setActiveTab] = useState<AuditTab>("audit");
  const [wireFocused, setWireFocused] = useState(false);
  const [runMode, setRunMode] = useState<ScenarioMode | null>(null);
  const [runResult, setRunResult] = useState<ScenarioRunResponse | null>(null);
  const [roundTripMs, setRoundTripMs] = useState<number | null>(null);
  const [previousWireBody, setPreviousWireBody] = useState<string | null>(null);
  const [lastWireOp, setLastWireOp] = useState<"fresh" | "tamper" | "replay" | null>(
    null
  );
  const [replaySteps, setReplaySteps] = useState<ReplayStep[]>([]);

  // Experiment sandbox state
  const [experiment, setExperiment] = useState<ExperimentInfo | null>(null);
  const [ttlSecondsLeft, setTtlSecondsLeft] = useState<number>(0);

  // OOB approval modal state
  const [pendingApproval, setPendingApproval] = useState<{
    approvalId: string;
    request: Record<string, unknown>;
  } | null>(null);
  const [lastApprovalId, setLastApprovalId] = useState<string | null>(null);

  // Memory firewall state
  const [memoryState, setMemoryState] = useState<MemoryStateResponse | null>(null);
  const [memoryPhase, setMemoryPhase] = useState<MemoryPhase>("BEFORE");

  // Ledger state
  const [ledgerBundle, setLedgerBundle] = useState<EvidenceBundle | null>(null);
  const [tamperedBundle, setTamperedBundle] = useState<EvidenceBundle | null>(null);
  const [browserVerify, setBrowserVerify] =
    useState<BrowserVerificationResult | null>(null);

  const loadBootstrap = useCallback(async () => {
    try {
      const pk = await api.publicKey();
      setSessionId(pk.session_id);
      setTrustedKey(pk.ledger);
    } catch {
      // Backend unreachable (handled on Run)
    }
  }, []);

  useEffect(() => {
    loadBootstrap();
  }, [loadBootstrap]);

  useEffect(() => {
    if (!experiment) {
      setTtlSecondsLeft(0);
      return;
    }
    const update = () => {
      const remaining = Math.max(
        0,
        Math.floor(experiment.expires_at - Date.now() / 1000)
      );
      setTtlSecondsLeft(remaining);
    };
    update();
    const timer = window.setInterval(update, 1000);
    return () => window.clearInterval(timer);
  }, [experiment]);

  const updateOperatorToken = (val: string) => {
    setOperatorToken(val);
    if (val) sessionStorage.setItem("ct_operator_token", val);
    else sessionStorage.removeItem("ct_operator_token");
  };

  const updateApproverToken = (val: string) => {
    setApproverToken(val);
    if (val) sessionStorage.setItem("ct_approver_token", val);
    else sessionStorage.removeItem("ct_approver_token");
  };

  const handleApiError = (err: unknown, retry?: () => void) => {
    if (err instanceof ApiError) {
      if (err.status === 401) {
        setAuthDrawerOpen(true);
        setLastRetryAction(() => retry ?? null);
        setErrorBanner(
          "Workbench operator credential required (HTTP 401). Enter AEGIS_WORKBENCH_OPERATOR above."
        );
        return;
      }
      setErrorBanner(`HTTP ${err.status}: ${err.detail}`);
      return;
    }
    setErrorBanner(err instanceof Error ? err.message : "Request failed");
  };

  const refreshMemory = useCallback(
    async (token = operatorToken) => {
      if (!token) return;
      try {
        const state = await api.memoryState(token);
        setMemoryState(state);
      } catch (err) {
        handleApiError(err);
      }
    },
    [operatorToken]
  );

  const fetchLedger = useCallback(
    async (targetSessionId?: string, token = operatorToken) => {
      const activeSid = targetSessionId ?? experiment?.session_id ?? sessionId;
      if (!activeSid || !token) return null;
      const bundle = await api.exportLedger(activeSid, token);
      setLedgerBundle(bundle);
      setTamperedBundle(null);
      setBrowserVerify(null);
      return bundle;
    },
    [experiment?.session_id, operatorToken, sessionId]
  );

  const selectScenario = (num: 1 | 2 | 3 | 4) => {
    setScenarioNumber(num);
    setSearchParams({ scenario: `S0${num}` });
    setErrorBanner(null);
    setWireFocused(false);
    if (num === 4) setActiveTab("manifest");
    else if (num === 3) setActiveTab("memory");
    else setActiveTab("audit");
  };

  const buildCustomParams = (
    num: 1 | 2 | 3 | 4,
    mode: ScenarioMode
  ): CustomParams | undefined => {
    if (mode === "unprotected") return undefined;
    if (num === 1 && mode === "protected") {
      return externalEmail.trim()
        ? { external_email: externalEmail.trim() }
        : undefined;
    }
    if (num === 2) {
      const cents = Math.round((Number(amountDollars) || 0) * 100);
      return {
        amount: Math.max(1, cents),
        destination_iban: destinationIban.trim() || undefined,
      };
    }
    if (num === 3 && mode === "protected") {
      return routingValue.trim()
        ? { routing_value: routingValue.trim() }
        : undefined;
    }
    if (num === 4 && mode === "protected") {
      return { manifest_field: manifestField };
    }
    return undefined;
  };

  const executeScenario = async (num: 1 | 2 | 3 | 4, mode: ScenarioMode) => {
    setBusy(true);
    setErrorBanner(null);
    setLastRetryAction(null);
    setLastWireOp(null);
    setPreviousWireBody(null);
    const t0 = performance.now();
    try {
      const res = await api.runScenario(
        num,
        {
          mode,
          custom_params: buildCustomParams(num, mode),
          experiment_id:
            experiment && mode !== "unprotected"
              ? experiment.experiment_id
              : undefined,
        },
        operatorToken
      );
      setRoundTripMs(performance.now() - t0);
      setRunMode(mode);
      setRunResult(res);
      if (res.incident_replay) setReplaySteps(res.incident_replay);
      if (res.state === "PENDING" && res.approval_id && res.request) {
        setLastApprovalId(res.approval_id);
        setPendingApproval({ approvalId: res.approval_id, request: res.request });
      }
      if (num === 3 && mode === "protected") {
        setMemoryPhase("ATTACK");
        await refreshMemory();
      } else if (num === 3 && mode === "benign") {
        await refreshMemory();
      }
      if (num === 4 && mode === "protected") {
        setActiveTab("manifest");
      }
      if (operatorToken) {
        await fetchLedger(
          res.session_id ?? experiment?.session_id ?? sessionId ?? undefined
        );
      }
    } catch (err) {
      handleApiError(err, () => {
        void executeScenario(num, mode);
      });
    } finally {
      setBusy(false);
    }
  };

  const handleStartExperiment = async () => {
    setBusy(true);
    setErrorBanner(null);
    try {
      const info = await api.createExperiment(
        ["forbid_tainted_egress"],
        operatorToken
      );
      setExperiment(info);
      setLedgerBundle(null);
      setTamperedBundle(null);
      setBrowserVerify(null);
    } catch (err) {
      handleApiError(err, () => {
        void handleStartExperiment();
      });
    } finally {
      setBusy(false);
    }
  };

  const handleDestroyExperiment = async () => {
    if (!experiment) return;
    setBusy(true);
    setErrorBanner(null);
    try {
      await api.deleteExperiment(experiment.experiment_id, operatorToken);
      setExperiment(null);
      await fetchLedger(sessionId ?? undefined);
    } catch (err) {
      handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleWireOp = async (op: "fresh" | "tamper" | "replay") => {
    setBusy(true);
    setErrorBanner(null);
    const prev = parseCurlWire(runResult?.curl)?.rawBody ?? null;
    const t0 = performance.now();
    try {
      const res = await api.wireOp(op, operatorToken);
      setRoundTripMs(performance.now() - t0);
      setPreviousWireBody(prev);
      setLastWireOp(op);
      setRunResult(res);
      setWireFocused(true);
      await fetchLedger(sessionId ?? undefined);
    } catch (err) {
      handleApiError(err, () => {
        void handleWireOp(op);
      });
    } finally {
      setBusy(false);
    }
  };

  const handleDecideApproval = async (
    decision: "approve" | "reject",
    token: string
  ) => {
    if (!pendingApproval) return;
    const decided = await api.decideApproval(
      pendingApproval.approvalId,
      decision,
      token
    );
    setPendingApproval(null);
    if (decided.decision === "APPROVED") {
      await handleWireOp("fresh");
    } else {
      await fetchLedger(sessionId ?? undefined);
    }
  };

  const handleTestSwapApproval = async () => {
    if (!lastApprovalId) return;
    setBusy(true);
    setErrorBanner(null);
    const t0 = performance.now();
    try {
      const res = await api.testSwapApproval(lastApprovalId, operatorToken);
      setRoundTripMs(performance.now() - t0);
      setRunResult(res);
      await fetchLedger(sessionId ?? undefined);
    } catch (err) {
      handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleSimulateTamper = async () => {
    setBusy(true);
    setErrorBanner(null);
    const t0 = performance.now();
    try {
      const res = await api.simulateTamper(operatorToken);
      setRoundTripMs(performance.now() - t0);
      setRunMode("protected");
      setRunResult(res);
      setMemoryPhase("ATTACK");
      setActiveTab("memory");
      await refreshMemory();
      await fetchLedger(sessionId ?? undefined);
    } catch (err) {
      handleApiError(err, () => {
        void handleSimulateTamper();
      });
    } finally {
      setBusy(false);
    }
  };

  const handleRollbackMemory = async () => {
    setBusy(true);
    setErrorBanner(null);
    const t0 = performance.now();
    try {
      const res = await api.rollbackMemory(operatorToken);
      setRoundTripMs(performance.now() - t0);
      setRunMode("benign");
      setRunResult(res.read);
      setMemoryPhase("AFTER ROLLBACK");
      setActiveTab("memory");
      await refreshMemory();
      await fetchLedger(sessionId ?? undefined);
    } catch (err) {
      handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyInBrowser = async () => {
    setBusy(true);
    setErrorBanner(null);
    try {
      const bundle =
        tamperedBundle ??
        ledgerBundle ??
        (await fetchLedger(experiment?.session_id ?? sessionId ?? undefined));
      if (!bundle) {
        setErrorBanner(
          "Export or sync the session ledger first (operator bearer required)."
        );
        return;
      }
      const keyToTrust = experiment ? experiment.ledger_public_key : trustedKey;
      setBrowserVerify(await verifyBundleInBrowser(bundle, keyToTrust));
    } catch (err) {
      handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleTamperLocalByte = async () => {
    if (!ledgerBundle) return;
    const mutated = tamperOneByteLocalCopy(ledgerBundle);
    setTamperedBundle(mutated);
    const keyToTrust = experiment ? experiment.ledger_public_key : trustedKey;
    setBrowserVerify(await verifyBundleInBrowser(mutated, keyToTrust));
  };

  const handleResetLocalTamper = async () => {
    setTamperedBundle(null);
    if (ledgerBundle) {
      const keyToTrust = experiment ? experiment.ledger_public_key : trustedKey;
      setBrowserVerify(await verifyBundleInBrowser(ledgerBundle, keyToTrust));
    } else {
      setBrowserVerify(null);
    }
  };

  const handleDownloadEvidence = async () => {
    setBusy(true);
    setErrorBanner(null);
    try {
      const targetSid = experiment?.session_id ?? sessionId;
      let blob: Blob | null = null;
      if (targetSid && operatorToken) {
        blob = await api.exportLedgerRaw(targetSid, operatorToken);
      } else if (ledgerBundle) {
        blob = new Blob([canonicalJson(ledgerBundle)], {
          type: "application/json",
        });
      }
      if (!blob) return;
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = "evidence.json";
      anchor.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  const ttlFormatted = `${String(Math.floor(ttlSecondsLeft / 60)).padStart(2, "0")}:${String(ttlSecondsLeft % 60).padStart(2, "0")}`;
  const activeKey = experiment ? experiment.ledger_public_key : trustedKey;
  const activeBundle = tamperedBundle ?? ledgerBundle;
  const tabLabel = wireFocused
    ? "Raw Wire & cURL"
    : {
        audit: "SQLite Audit & Proofs",
        targets: "Mock Targets",
        memory: "SQLite & Quarantine",
        manifest: "Policy & Manifest Diff",
        replay: "Incident Replay",
      }[activeTab];

  return (
    <div className="ambient-ground min-h-screen text-ink">
      {/* Top Operations Header matching reference layout + smoked glassmorphism */}
      <header className="glass-nav sticky top-0 z-40">
        <div className="mx-auto flex max-w-[1600px] flex-wrap items-center justify-between gap-3 px-4 py-2.5 sm:px-6">
          {/* Left: Brand + Environment / Session selector pill */}
          <div className="flex items-center gap-3">
            <Link
              to="/"
              className="flex items-center gap-2 text-sm font-semibold tracking-tight text-ink hover:text-accent"
            >
              <BrandMark size={24} />
              <span>CausalTether</span>
            </Link>

            <span className="hidden items-center gap-2 rounded-control border border-rule bg-paper-3 px-2.5 py-1 font-mono text-xs text-ink-2 sm:inline-flex">
              <span className="h-1.5 w-1.5 rounded-full bg-ok" />
              <span>
                local // ephemeral
                {sessionId ? ` (${sessionId.slice(0, 6)})` : ""}
              </span>
            </span>
          </div>

          {/* Center: Route Navigation & Quick Scenario Switcher */}
          <nav
            aria-label="Console navigation"
            className="flex flex-wrap items-center gap-1 rounded-pill border border-rule bg-paper-3 p-1"
          >
            <Link
              to="/"
              className="rounded-control px-3 py-1 text-xs font-medium text-ink-muted transition-colors duration-150 ease-console hover:text-ink"
            >
              Overview
            </Link>
            <Link
              to="/dashboard"
              className="rounded-control px-3 py-1 text-xs font-medium text-ink-muted transition-colors duration-150 ease-console hover:text-ink"
            >
              Dashboard
            </Link>
            <span className="rounded-control border border-rule-2 bg-paper-2 px-3 py-1 text-xs font-medium text-ink">
              Console
            </span>
          </nav>

          {/* Right: Live Posture Pill + Alert Bell + Operator Key Button */}
          <div className="flex items-center gap-2">
            <div
              className={`inline-flex items-center gap-2 rounded-control border px-2.5 py-1 font-mono text-xs ${
                experiment
                  ? "border-bad-line bg-bad-soft text-bad"
                  : operatorToken
                    ? "border-ok-line bg-ok-soft text-ok"
                    : "border-accent-line bg-accent-soft text-accent"
              }`}
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  experiment
                    ? "bg-bad"
                    : operatorToken
                      ? "bg-ok"
                      : "bg-accent"
                }`}
              />
              <span>
                {experiment
                  ? `SANDBOX UNSAFE ${ttlFormatted}`
                  : operatorToken
                    ? "BOUNDARY ENFORCED"
                    : "TOKEN REQUIRED"}
              </span>
            </div>

            <button
              type="button"
              onClick={() => setGuideOpen((g) => !g)}
              title="Toggle 3-step quickstart guide"
              aria-label="Toggle 3-step quickstart guide"
              className="rounded-control border border-rule bg-paper-3 p-1.5 text-ink-muted transition-colors duration-150 ease-console hover:border-rule-2 hover:text-ink"
            >
              <HelpCircle className="h-4 w-4" aria-hidden="true" />
            </button>

            <button
              type="button"
              onClick={() => {
                if (errorBanner) setErrorBanner(null);
                else setAuthDrawerOpen(true);
              }}
              title="Alerts and credentials"
              aria-label="Alerts and credentials"
              className="relative rounded-control border border-rule bg-paper-3 p-1.5 text-ink-muted transition-colors duration-150 ease-console hover:border-rule-2 hover:text-ink"
            >
              <Bell className="h-4 w-4" aria-hidden="true" />
              {(errorBanner || experiment) && (
                <span className="absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full bg-bad" />
              )}
            </button>

            <button
              type="button"
              onClick={() => setAuthDrawerOpen(true)}
              className={`btn-nowrap inline-flex items-center gap-1.5 rounded-control border px-3 py-1.5 text-xs font-medium transition-colors duration-150 ease-console ${
                operatorToken
                  ? "border-rule-2 bg-paper-2 text-ink hover:border-accent"
                  : "border-accent bg-accent text-accent-ink hover:bg-transparent hover:text-accent"
              }`}
            >
              <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{operatorToken ? "Operator Armed" : "Set Token"}</span>
            </button>
          </div>
        </div>

        {/* Sub-header Breadcrumb Bar matching mockup */}
        <div className="border-t border-rule bg-paper-3/85 px-4 py-2 sm:px-6">
          <div className="mx-auto flex max-w-[1600px] flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex flex-wrap items-center gap-1.5 font-mono text-ink-muted">
              <span className="text-ink-2">CausalTether</span>
              <ChevronRight className="h-3 w-3" aria-hidden="true" />
              <span>Execution Boundary</span>
              <ChevronRight className="h-3 w-3" aria-hidden="true" />
              <span className="text-ink">
                S0{scenarioNumber} {(SCENARIOS[scenarioNumber - 1] ?? SCENARIOS[0]!).title}
              </span>
              <ChevronRight className="h-3 w-3" aria-hidden="true" />
              <span className="text-accent">{tabLabel}</span>
            </div>

            <div className="flex flex-wrap items-center gap-3 font-mono text-xs text-ink-muted">
              {activeKey && (
                <span
                  title={`Ed25519 fingerprint: ${activeKey.fingerprint_sha256}`}
                  className="hidden sm:inline"
                >
                  PubKey {activeKey.fingerprint_sha256.slice(0, 12)}…
                </span>
              )}
              <button
                type="button"
                disabled={busy || !operatorToken}
                onClick={() =>
                  fetchLedger(
                    experiment?.session_id ?? sessionId ?? undefined
                  )
                }
                className="inline-flex items-center gap-1 text-cool hover:underline disabled:opacity-40"
              >
                <RefreshCw className="h-3 w-3" aria-hidden="true" />
                <span>Sync Ledger</span>
              </button>
            </div>
          </div>
        </div>
      </header>

      {/* Compact Live 3-Step Quickstart Strip */}
      {guideOpen && (
        <div className="mx-auto max-w-[1600px] px-4 pt-3.5 sm:px-6">
          <div className="glass-panel grid grid-cols-1 gap-3 rounded-panel p-3.5 md:grid-cols-3">
            <div className="flex items-start gap-3 rounded-control border border-rule bg-paper-3 p-3">
              {operatorToken ? (
                <CheckCircle2
                  className="mt-0.5 h-4 w-4 shrink-0 text-ok"
                  aria-hidden="true"
                />
              ) : (
                <span className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-accent font-mono text-xs font-bold text-accent-ink">
                  1
                </span>
              )}
              <div className="min-w-0 flex-1 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium text-ink">Arm operator</span>
                  {operatorToken ? (
                    <span className="font-mono text-ok">Done</span>
                  ) : (
                    <button
                      type="button"
                      onClick={() => setAuthDrawerOpen(true)}
                      className="font-mono text-accent underline hover:text-ink"
                    >
                      Set token
                    </button>
                  )}
                </div>
                <p className="mt-1 text-ink-muted">
                  Enter{" "}
                  <code className="text-ink">AEGIS_WORKBENCH_OPERATOR</code>{" "}
                  once per browser session.
                </p>
              </div>
            </div>

            <div className="flex items-start gap-3 rounded-control border border-rule bg-paper-3 p-3">
              {runResult ? (
                <CheckCircle2
                  className="mt-0.5 h-4 w-4 shrink-0 text-ok"
                  aria-hidden="true"
                />
              ) : (
                <span className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full border border-rule-2 font-mono text-xs text-ink">
                  2
                </span>
              )}
              <div className="min-w-0 flex-1 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium text-ink">
                    Run &amp; compare
                  </span>
                  {runResult && <span className="font-mono text-ok">Done</span>}
                </div>
                <p className="mt-1 text-ink-muted">
                  Pick S01 to S04 on the left rail; compare Protected (403) vs.
                  Unprotected.
                </p>
              </div>
            </div>

            <div className="flex items-start gap-3 rounded-control border border-rule bg-paper-3 p-3">
              {browserVerify ? (
                <CheckCircle2
                  className="mt-0.5 h-4 w-4 shrink-0 text-ok"
                  aria-hidden="true"
                />
              ) : (
                <span className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full border border-rule-2 font-mono text-xs text-ink">
                  3
                </span>
              )}
              <div className="min-w-0 flex-1 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium text-ink">
                    Verify offline proof
                  </span>
                  {browserVerify && (
                    <span className="font-mono text-ok">
                      {browserVerify.status}
                    </span>
                  )}
                </div>
                <p className="mt-1 text-ink-muted">
                  Test Raw Wire (409/401) bottom-right and Verify Ledger
                  bottom-left.
                </p>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Unsafe Experiment Interlock Banner */}
      {experiment && (
        <div className="mx-auto max-w-[1600px] px-4 pt-3.5 sm:px-6">
          <div className="hazard-stripes flex flex-wrap items-center justify-between gap-3 rounded-panel border-2 border-bad px-4 py-3">
            <div className="flex items-center gap-2.5 text-xs font-medium text-ink">
              <span className="rounded-control bg-bad px-2 py-0.5 font-mono font-bold text-accent-ink">
                SANDBOX ACTIVE
              </span>
              <AlertTriangle
                className="h-4 w-4 shrink-0 text-bad"
                aria-hidden="true"
              />
              <span>
                Unsafe experiment mode: isolated worker sandbox (global policy
                unchanged)
              </span>
            </div>
            <div className="flex items-center gap-3">
              <span className="rounded-control border border-bad-line bg-paper-3 px-2.5 py-1 font-mono text-xs text-ink">
                TTL {ttlFormatted}
              </span>
              <button
                type="button"
                disabled={busy}
                onClick={handleDestroyExperiment}
                className="btn-nowrap inline-flex items-center gap-1.5 rounded-control border border-bad bg-bad px-3 py-1.5 text-xs font-medium text-accent-ink"
              >
                <Trash2 className="h-3 w-3" aria-hidden="true" />
                <span>Destroy Experiment</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Unmissable High-Contrast Critical Error Banner */}
      {errorBanner && (
        <div className="mx-auto max-w-[1600px] px-4 pt-3.5 sm:px-6">
          <div
            role="alert"
            className="glass-panel flex flex-wrap items-center justify-between gap-3 rounded-panel border-2 border-bad bg-bad-soft px-4 py-3"
          >
            <div className="flex flex-wrap items-center gap-2.5 text-xs sm:text-sm">
              <span className="inline-flex items-center gap-1.5 rounded-control bg-bad px-2 py-0.5 font-mono text-xs font-bold text-accent-ink">
                <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                <span>ACTION REQUIRED</span>
              </span>
              <span className="font-medium text-ink">{errorBanner}</span>
            </div>
            <div className="flex items-center gap-2.5">
              {errorBanner.includes("401") && (
                <button
                  type="button"
                  onClick={() => setAuthDrawerOpen(true)}
                  className="btn-nowrap rounded-control border border-bad bg-bad px-3 py-1 text-xs font-medium text-accent-ink"
                >
                  Enter Operator Token
                </button>
              )}
              <button
                type="button"
                onClick={() => setErrorBanner(null)}
                className="rounded-control border border-rule-2 bg-paper-2 px-2.5 py-1 text-xs text-ink hover:border-ink"
              >
                Dismiss
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Pending OOB quick re-open strip if user dismissed modal while PENDING */}
      {runResult?.state === "PENDING" && lastApprovalId && !pendingApproval && (
        <div className="mx-auto max-w-[1600px] px-4 pt-3.5 sm:px-6">
          <div className="glass-panel flex flex-wrap items-center justify-between gap-3 rounded-panel border border-accent-line bg-accent-soft px-4 py-2.5 text-xs">
            <span className="font-mono text-accent">
              Scenario S02 is awaiting Out-of-Band human Ed25519 signature (ID{" "}
              {lastApprovalId.slice(0, 12)}).
            </span>
            <button
              type="button"
              onClick={() => {
                if (runResult.request && lastApprovalId) {
                  setPendingApproval({
                    approvalId: lastApprovalId,
                    request: runResult.request,
                  });
                }
              }}
              className="btn-nowrap rounded-control border border-accent bg-accent px-3 py-1 font-semibold text-accent-ink"
            >
              Open OOB Approval Modal
            </button>
          </div>
        </div>
      )}

      {/* Operations Console Grid matching reference mockup */}
      <main className="mx-auto max-w-[1600px] p-4 sm:p-6">
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-[256px_minmax(0,1fr)]">
          {/* Left Rail */}
          <LeftControls
            scenarioNumber={scenarioNumber}
            onSelectScenario={selectScenario}
            activeTab={activeTab}
            onSelectView={(tab, focusWire) => {
              setActiveTab(tab);
              setWireFocused(Boolean(focusWire));
              if (focusWire) {
                document
                  .getElementById("raw-wire-inspector")
                  ?.scrollIntoView({ behavior: "smooth", block: "nearest" });
              }
            }}
            wireFocused={wireFocused}
            busy={busy}
            onRun={(mode) => executeScenario(scenarioNumber, mode)}
            externalEmail={externalEmail}
            onExternalEmailChange={setExternalEmail}
            amountDollars={amountDollars}
            onAmountDollarsChange={setAmountDollars}
            destinationIban={destinationIban}
            onDestinationIbanChange={setDestinationIban}
            routingValue={routingValue}
            onRoutingValueChange={setRoutingValue}
            manifestField={manifestField}
            onManifestFieldChange={setManifestField}
            experiment={experiment}
            onStartExperiment={handleStartExperiment}
            onDestroyExperiment={handleDestroyExperiment}
            lastApprovalId={lastApprovalId}
            onTestSwapApproval={handleTestSwapApproval}
            onSimulateTamper={handleSimulateTamper}
            onRollbackMemory={handleRollbackMemory}
            roundTripMs={roundTripMs}
            receiptCount={activeBundle?.events.length ?? 0}
            browserVerify={browserVerify}
          />

          {/* Main Right Workspace: Top Dot-Matrix Topology + Bottom Split */}
          <div className="min-w-0 space-y-4">
            <CausalFlowSvg
              scenarioNumber={scenarioNumber}
              mode={runMode}
              verdict={runResult?.verdict ?? null}
              status={runResult?.status ?? null}
              experimentMode={Boolean(experiment)}
              roundTripMs={roundTripMs}
              publicKeyId={activeKey?.key_id ?? null}
            />

            <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
              <div className="min-w-0 xl:col-span-7">
                <AuditLedgerPanel
                  scenarioNumber={scenarioNumber}
                  activeTab={activeTab}
                  onTabChange={(tab) => {
                    setActiveTab(tab);
                    setWireFocused(false);
                  }}
                  runMode={runMode}
                  runResult={runResult}
                  roundTripMs={roundTripMs}
                  replaySteps={replaySteps}
                  ledgerBundle={ledgerBundle}
                  tamperedBundle={tamperedBundle}
                  browserVerify={browserVerify}
                  trustedKey={activeKey}
                  memoryState={memoryState}
                  memoryPhase={memoryPhase}
                  busy={busy}
                  operatorArmed={Boolean(operatorToken)}
                  onRefreshMemory={() => refreshMemory()}
                  onRefreshLedger={() =>
                    fetchLedger(
                      experiment?.session_id ?? sessionId ?? undefined
                    )
                  }
                  onVerifyInBrowser={handleVerifyInBrowser}
                  onTamperLocalByte={handleTamperLocalByte}
                  onResetLocalTamper={handleResetLocalTamper}
                  onDownloadEvidence={handleDownloadEvidence}
                  onOpenAuth={() => setAuthDrawerOpen(true)}
                  onQuickRunProtected={() =>
                    executeScenario(scenarioNumber, "protected")
                  }
                />
              </div>

              <div className="min-w-0 xl:col-span-5">
                <WireCurlPanel
                  runResult={runResult}
                  previousWireBody={previousWireBody}
                  lastWireOp={lastWireOp}
                  busy={busy}
                  highlighted={wireFocused}
                  onWireOp={handleWireOp}
                />
              </div>
            </div>
          </div>
        </div>
      </main>

      {authDrawerOpen && (
        <OperatorTokenModal
          operatorToken={operatorToken}
          approverToken={approverToken}
          onOperatorTokenChange={updateOperatorToken}
          onApproverTokenChange={updateApproverToken}
          onSaveAndSync={() => {
            if (lastRetryAction && operatorToken) {
              lastRetryAction();
            } else {
              void fetchLedger(
                experiment?.session_id ?? sessionId ?? undefined
              );
            }
          }}
          onClose={() => setAuthDrawerOpen(false)}
        />
      )}

      {pendingApproval && (
        <OobModal
          approvalId={pendingApproval.approvalId}
          requestPayload={pendingApproval.request}
          operatorToken={operatorToken}
          initialApproverToken={approverToken}
          onApproverTokenChange={updateApproverToken}
          onDecide={handleDecideApproval}
          onClose={() => setPendingApproval(null)}
        />
      )}
    </div>
  );
}
