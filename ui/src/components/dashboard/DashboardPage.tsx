import { ArrowRight, Download, KeyRound, RefreshCw, ShieldAlert, ShieldCheck } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  api,
  ApiError,
  type EvidenceBundle,
  type HealthResponse,
  type MemoryStateResponse,
  type PublicKeyResponse,
} from "../../lib/api";
import {
  FAIL_CLOSED_CHECKS,
  POLICY_DENIAL_CHECKS,
  REPO_BENCHMARKS,
  REVIEW_FINDINGS,
  SCENARIOS,
} from "../../lib/benchmarks";
import { canonicalJson } from "../../lib/canonical";
import { verifyBundleInBrowser, type BrowserVerificationResult } from "../../lib/verify";
import { SemanticPill } from "../common/StatusBadge";
import { TopNav } from "../common/TopNav";

export function DashboardPage() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [pubKey, setPubKey] = useState<PublicKeyResponse | null>(null);
  const [operatorToken, setOperatorToken] = useState<string>(
    () => sessionStorage.getItem("ct_operator_token") ?? ""
  );
  const [memoryState, setMemoryState] = useState<MemoryStateResponse | null>(null);
  const [bundle, setBundle] = useState<EvidenceBundle | null>(null);
  const [verifyReport, setVerifyReport] = useState<BrowserVerificationResult | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const loadPublic = useCallback(async () => {
    try {
      const [h, pk] = await Promise.all([api.health(), api.publicKey()]);
      setHealth(h);
      setPubKey(pk);
    } catch {
      // Static preview fallback when API is unreachable
    }
  }, []);

  useEffect(() => {
    loadPublic();
  }, [loadPublic]);

  const syncOperatorState = useCallback(
    async (token: string) => {
      if (!token || !pubKey?.session_id) return;
      setBusy(true);
      setErrorMsg(null);
      try {
        const [mem, exp] = await Promise.all([
          api.memoryState(token),
          api.exportLedger(pubKey.session_id, token),
        ]);
        setMemoryState(mem);
        setBundle(exp);
        setVerifyReport(await verifyBundleInBrowser(exp, pubKey.ledger));
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          setErrorMsg("Invalid AEGIS_WORKBENCH_OPERATOR token (HTTP 401).");
        } else {
          setErrorMsg(err instanceof Error ? err.message : "Failed to sync session state");
        }
      } finally {
        setBusy(false);
      }
    },
    [pubKey]
  );

  const updateToken = (val: string) => {
    setOperatorToken(val);
    if (val) sessionStorage.setItem("ct_operator_token", val);
    else sessionStorage.removeItem("ct_operator_token");
  };

  const downloadBundle = () => {
    if (!bundle) return;
    const blob = new Blob([canonicalJson(bundle)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "evidence.json";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="ambient-ground min-h-screen text-ink">
      <TopNav />

      <main className="mx-auto grid max-w-[1440px] grid-cols-1 gap-5 px-4 py-6 sm:px-6 lg:grid-cols-12">
        {/* Left Navigation & Session Rail (sticky compact rail, zero bottom void) */}
        <aside className="glass-panel rounded-panel p-5 lg:sticky lg:top-[74px] lg:col-span-3 lg:self-start">
          <div className="space-y-5">
            <div>
              <h1 className="text-xl font-medium text-ink">
                Telemetry dashboard
              </h1>
              <p className="mt-1 text-sm text-ink-muted">
                Live proxy posture, verified benchmarks, and Stage 5 remediation
                status.
              </p>
            </div>

            {/* Live Health & Key Status */}
            <div className="glass-well space-y-3 rounded-panel p-4 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-ink-muted">Proxy policy</span>
                <SemanticPill
                  tone={health?.policy_valid ? "ok" : "accent"}
                  label={health?.policy_valid ? "Valid" : "Offline"}
                />
              </div>
              <div className="flex items-center justify-between">
                <span className="text-ink-muted">Storage</span>
                <span className="font-mono text-ink">
                  {health?.storage ?? "ephemeral"}
                </span>
              </div>
              {pubKey && (
                <div>
                  <span className="block text-ink-muted">
                    Ed25519 fingerprint
                  </span>
                  <code className="mt-1 block break-all font-mono text-cool">
                    {pubKey.ledger.fingerprint_sha256}
                  </code>
                </div>
              )}
            </div>

            {/* Optional Operator Sync */}
            <div className="glass-well space-y-2.5 rounded-panel p-4">
              <label
                htmlFor="dash-operator-token"
                className="flex items-center gap-1.5 text-xs font-medium text-ink"
              >
                <KeyRound className="h-3.5 w-3.5 text-accent" aria-hidden="true" />
                <span>Sync live session state</span>
              </label>
              <p className="text-xs leading-relaxed text-ink-muted">
                Uses your server&apos;s{" "}
                <code className="text-ink">AEGIS_WORKBENCH_OPERATOR</code> env
                variable.
              </p>
              <input
                id="dash-operator-token"
                type="password"
                value={operatorToken}
                onChange={(e) => updateToken(e.target.value)}
                placeholder="AEGIS_WORKBENCH_OPERATOR"
                className="w-full rounded-control border border-rule bg-paper-3 px-3 py-2 font-mono text-xs text-ink placeholder:text-ink-muted/60"
              />
              <button
                type="button"
                disabled={busy || !operatorToken || !pubKey}
                onClick={() => syncOperatorState(operatorToken)}
                className="inline-flex w-full items-center justify-center gap-1.5 rounded-control border border-rule-2 bg-paper px-3 py-2 text-xs font-medium text-ink hover:border-accent disabled:opacity-45"
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{busy ? "Syncing..." : "Fetch memory & ledger"}</span>
              </button>
              {errorMsg && (
                <p className="font-mono text-xs text-bad">{errorMsg}</p>
              )}
            </div>

            {/* Quick Scenario Launchers */}
            <div className="space-y-2 border-t border-rule pt-4">
              <h2 className="text-xs font-medium text-ink-muted">
                Launch scenario in console
              </h2>
              {SCENARIOS.map((s) => (
                <Link
                  key={s.id}
                  to={`/console?scenario=${s.id}`}
                  className="flex items-center justify-between rounded-control border border-rule bg-paper-2 px-3 py-2 text-xs text-ink-2 hover:border-rule-2 hover:text-ink"
                >
                  <span>
                    <strong className="mr-2 font-mono text-accent">
                      {s.id}
                    </strong>
                    {s.title}
                  </span>
                  <ArrowRight className="h-3.5 w-3.5 text-ink-muted" aria-hidden="true" />
                </Link>
              ))}
            </div>

            <div className="glass-well space-y-1.5 rounded-panel p-3.5 text-xs">
              <p className="font-medium text-ink">Trusted computing base</p>
              <p className="font-mono text-ink-muted">
                passport, ifc, memory_fw, mcp_proxy, ledger
              </p>
              <p className="text-ink-muted">
                Keys stay outside SQLite; Render Free resets session storage on
                redeploy.
              </p>
            </div>
          </div>
        </aside>

        {/* Main Telemetry Pane */}
        <section className="space-y-5 lg:col-span-9">
          {/* Live Session Posture */}
          <div className="glass-panel rounded-panel p-6">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-xl font-medium text-ink">
                  Session posture and evidence verification
                </h2>
                <p className="mt-1 text-sm text-ink-muted">
                  Inspect live SQLite memory integrity and Ed25519 ledger
                  verification when an operator token is armed.
                </p>
              </div>
              {bundle && (
                <button
                  type="button"
                  onClick={downloadBundle}
                  className="inline-flex items-center gap-2 rounded-control border border-accent bg-accent px-4 py-2 text-xs font-medium text-accent-ink hover:bg-transparent hover:text-accent"
                >
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Download evidence.json</span>
                </button>
              )}
            </div>

            <div className="mt-5 grid grid-cols-1 gap-4 sm:grid-cols-4">
              <div className="rounded-panel border border-rule bg-paper-3 p-4">
                <span className="text-xs text-ink-muted">Active routing rows</span>
                <div className="mt-1 font-mono text-2xl text-ink">
                  {memoryState ? memoryState.bank_routing.rows.length : "Pending"}
                </div>
              </div>
              <div className="rounded-panel border border-rule bg-paper-3 p-4">
                <span className="text-xs text-ink-muted">Quarantined entries</span>
                <div className="mt-1 font-mono text-2xl text-accent">
                  {memoryState ? memoryState.quarantine.rows.length : "Pending"}
                </div>
              </div>
              <div className="rounded-panel border border-rule bg-paper-3 p-4">
                <span className="text-xs text-ink-muted">Session receipts</span>
                <div className="mt-1 font-mono text-2xl text-ink">
                  {bundle ? bundle.events.length : "Pending"}
                </div>
              </div>
              <div className="rounded-panel border border-rule bg-paper-3 p-4">
                <span className="text-xs text-ink-muted">Browser verify</span>
                <div className="mt-1 flex items-center gap-1.5 font-mono text-lg">
                  {verifyReport ? (
                    verifyReport.status === "VALID" ? (
                      <span className="inline-flex items-center gap-1.5 text-ok">
                        <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                        <span>VALID</span>
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1.5 text-bad">
                        <ShieldAlert className="h-4 w-4" aria-hidden="true" />
                        <span>{verifyReport.status}</span>
                      </span>
                    )
                  ) : (
                    <span className="text-ink-muted">Unsynced</span>
                  )}
                </div>
              </div>
            </div>
          </div>

          {/* Hindsight-style Benchmark Bars */}
          <div className="glass-panel rounded-panel p-6">
            <h2 className="text-xl font-medium text-ink">
              Offline benchmark and profiling comparison
            </h2>
            <p className="mt-1 text-sm text-ink-muted">
              Measured over 1,000 warm requests across 20 ephemeral sessions.
            </p>

            <div className="mt-6 space-y-5">
              <div>
                <div className="mb-1 flex justify-between text-xs">
                  <span className="text-ink-2">
                    Core enforcement p50 (passport + IFC + Cedar + audit)
                  </span>
                  <span className="font-mono text-ok">
                    {REPO_BENCHMARKS.coreP50Ms.toFixed(2)} ms
                  </span>
                </div>
                <div className="h-3 w-full rounded-control bg-paper-3">
                  <div
                    className="h-full rounded-control bg-ok"
                    style={{ width: "4%" }}
                  />
                </div>
              </div>

              <div>
                <div className="mb-1 flex justify-between text-xs">
                  <span className="text-ink-2">
                    Updated ASGI round trip p50 (Stage 4 cached handles)
                  </span>
                  <span className="font-mono text-cool">
                    {REPO_BENCHMARKS.profilingUpdatedAsgiP50Ms} ms
                  </span>
                </div>
                <div className="h-3 w-full rounded-control bg-paper-3">
                  <div
                    className="h-full rounded-control bg-cool"
                    style={{ width: "12%" }}
                  />
                </div>
              </div>

              <div>
                <div className="mb-1 flex justify-between text-xs">
                  <span className="text-ink-muted">
                    Earlier ASGI round trip p50 (before chain cache)
                  </span>
                  <span className="font-mono text-ink-muted">
                    {REPO_BENCHMARKS.profilingEarlierAsgiP50Ms} ms
                  </span>
                </div>
                <div className="h-3 w-full rounded-control bg-paper-3">
                  <div
                    className="h-full rounded-control bg-rule-2"
                    style={{ width: "100%" }}
                  />
                </div>
              </div>
            </div>

            <div className="mt-6 grid grid-cols-1 gap-4 border-t border-rule pt-5 md:grid-cols-2">
              <div>
                <h3 className="text-sm font-medium text-ink">
                  Expected policy denials (4 / 4)
                </h3>
                <ul className="mt-2.5 space-y-1.5 font-mono text-xs">
                  {POLICY_DENIAL_CHECKS.map((item) => (
                    <li
                      key={item.name}
                      className="flex items-center justify-between gap-2 text-ink-2"
                    >
                      <span className="truncate">{item.name}</span>
                      <span className="shrink-0 text-bad">
                        {item.status} {item.reason}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>

              <div>
                <h3 className="text-sm font-medium text-ink">
                  Fail-closed input validation (10 / 10)
                </h3>
                <ul className="mt-2.5 space-y-1.5 font-mono text-xs">
                  {FAIL_CLOSED_CHECKS.map((item) => (
                    <li
                      key={item.name}
                      className="flex items-center justify-between gap-2 text-ink-2"
                    >
                      <span>{item.name}</span>
                      <span className="text-accent">
                        {item.status} {item.reason}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </div>

          {/* Stage 5 Security Audit Findings & Remediation */}
          <div className="glass-panel rounded-panel p-6">
            <h2 className="text-xl font-medium text-ink">
              Stage 5 security audit remediation (R1–R5)
            </h2>
            <div className="mt-4 overflow-x-auto">
              <table className="w-full border-collapse text-left text-sm">
                <thead>
                  <tr className="border-b border-rule text-xs font-medium text-ink-muted">
                    <th className="py-2 pr-4">Finding</th>
                    <th className="py-2 pr-4">Severity</th>
                    <th className="py-2 pr-4">Status</th>
                    <th className="py-2 pr-4">Module</th>
                    <th className="py-2">Resolution</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-rule text-xs">
                  {REVIEW_FINDINGS.map((row) => (
                    <tr key={row.id}>
                      <td className="py-3 pr-4 font-mono font-medium text-ink">
                        {row.id}
                      </td>
                      <td className="py-3 pr-4 text-ink-2">{row.severity}</td>
                      <td className="py-3 pr-4">
                        <SemanticPill
                          tone={row.status === "Fixed" ? "ok" : "accent"}
                          label={row.status}
                        />
                      </td>
                      <td className="py-3 pr-4 font-mono text-cool">
                        {row.target}
                      </td>
                      <td className="py-3 text-ink-muted">{row.summary}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>
      </main>
    </div>
  );
}
