import {
  ArrowRight,
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  Layers,
  Lock,
  ShieldCheck,
} from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { REPO_BENCHMARKS, SCENARIOS } from "../../lib/benchmarks";
import { TopNav } from "../common/TopNav";
import { StageVisualBackdrop } from "./StageVisualBackdrop";

interface GateSpec {
  id: 1 | 2 | 3 | 4;
  title: string;
  modulePath: string;
  statusCodes: string;
  invariant: string;
}

const GATES: readonly GateSpec[] = [
  {
    id: 1,
    title: "Agent call intake and canonical parser",
    modulePath: "packages/mcp_proxy/boundary.py",
    statusCodes: "HTTP 400 INVALID_REQUEST / DEPTH_LIMIT",
    invariant:
      "Accepts one canonical JSON-RPC 2.0 object, rejects batch arrays, bounds nesting to 32 levels, and enforces integer-only UTF-16 key ordering.",
  },
  {
    id: 2,
    title: "Ed25519 passport chain and atomic nonce",
    modulePath: "packages/passport/verification.py",
    statusCodes: "HTTP 401 INVALID_WIRE_PROOF / 409 NONCE_REPLAY",
    invariant:
      "Derives tenant, human subject, and agent identity strictly from verified Ed25519 chains, checks monotonic caps, and consumes nonces once.",
  },
  {
    id: 3,
    title: "AWS Cedar PDP, IFC taint, and OOB approval",
    modulePath: "policies/default_policies.cedar",
    statusCodes: "HTTP 403 POLICY_DENIED / MANIFEST_MISMATCH",
    invariant:
      "Enforces default-deny Cedar rules with validated policy handles, IFC provenance lineage, five-field manifest pins, and single-use receipts.",
  },
  {
    id: 4,
    title: "Signed SQLite ledger and external rollback",
    modulePath: "packages/ledger/__init__.py",
    statusCodes: "SHA-256 chain + Ed25519 + HMAC snapshot",
    invariant:
      "Persists hash-linked signed receipts while isolating Ed25519 signing keys, HMAC baselines, and clean snapshots outside SQLite.",
  },
];

const CHAPTER_IDS = ["ch-01", "ch-02", "ch-03", "ch-04", "ch-05"] as const;

const TICKET_LABELS: readonly string[] = [
  "ZERO-KEY SANDBOX",
  "ED25519 + NONCE",
  "CEDAR DEFAULT DENY",
  "S01 TO S04 LIVE",
  "EVIDENCE.JSON",
];

const CLI_CMD =
  "python -m packages.ledger.cli verify evidence.json --trusted-fingerprint <fingerprint>";

export function LandingPage() {
  const [activeChapter, setActiveChapter] = useState<number>(1);
  const [stageProgress, setStageProgress] = useState<number>(0);
  const [activeGate, setActiveGate] = useState<1 | 2 | 3 | 4>(3);
  const [copiedCli, setCopiedCli] = useState(false);

  useEffect(() => {
    const sections = CHAPTER_IDS.map((id) =>
      document.getElementById(id)
    ).filter((el): el is HTMLElement => el !== null);

    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
          }
        });
      },
      { threshold: [0.1] }
    );

    sections.forEach((s) => observer.observe(s));

    const reducedMotion = window.matchMedia(
      "(prefers-reduced-motion: reduce)"
    ).matches;

    const computeScrollTarget = () => {
      if (sections.length < 2) return 0;
      const anchorY = window.scrollY + window.innerHeight * 0.45;
      const centers = sections.map(
        (el) => el.offsetTop + el.offsetHeight * 0.5
      );
      if (anchorY <= centers[0]!) return 0;
      const lastIdx = centers.length - 1;
      if (anchorY >= centers[lastIdx]!) return lastIdx;
      for (let i = 0; i < lastIdx; i++) {
        const start = centers[i]!;
        const end = centers[i + 1]!;
        if (anchorY >= start && anchorY <= end) {
          const span = Math.max(1, end - start);
          return i + (anchorY - start) / span;
        }
      }
      return 0;
    };

    let current = computeScrollTarget();
    let target = current;
    let rafId = 0;
    setStageProgress(current);
    setActiveChapter(Math.min(5, Math.max(1, Math.round(current) + 1)));

    const tick = () => {
      rafId = 0;
      const diff = target - current;
      if (Math.abs(diff) < 0.0008) {
        current = target;
        setStageProgress(current);
        setActiveChapter(Math.min(5, Math.max(1, Math.round(current) + 1)));
        return;
      }
      current += diff * 0.095;
      setStageProgress(current);
      setActiveChapter(Math.min(5, Math.max(1, Math.round(current) + 1)));
      rafId = window.requestAnimationFrame(tick);
    };

    const onScroll = () => {
      target = computeScrollTarget();
      if (reducedMotion) {
        current = Math.round(target);
        setStageProgress(current);
        setActiveChapter(Math.min(5, Math.max(1, Math.round(current) + 1)));
        return;
      }
      if (!rafId) {
        rafId = window.requestAnimationFrame(tick);
      }
    };

    window.addEventListener("scroll", onScroll, { passive: true });
    window.addEventListener("resize", onScroll, { passive: true });

    return () => {
      observer.disconnect();
      window.removeEventListener("scroll", onScroll);
      window.removeEventListener("resize", onScroll);
      if (rafId) window.cancelAnimationFrame(rafId);
    };
  }, []);

  const scrollToChapter = (num: number) => {
    const clamped = Math.max(1, Math.min(5, num));
    document
      .getElementById(`ch-0${clamped}`)
      ?.scrollIntoView({ behavior: "smooth" });
  };

  const copyCli = async () => {
    try {
      await navigator.clipboard.writeText(CLI_CMD);
      setCopiedCli(true);
      window.setTimeout(() => setCopiedCli(false), 1800);
    } catch {
      // Clipboard blocked
    }
  };

  const selectedGate = GATES.find((g) => g.id === activeGate) ?? GATES[0]!;
  const ticketLabel =
    TICKET_LABELS[activeChapter - 1] ?? TICKET_LABELS[0]!;

  return (
    <div className="ambient-ground min-h-screen text-ink">
      <TopNav />

      {/* Scroll-choreographed 5-pose photorealistic human backdrop matching video_2.mp4 */}
      <StageVisualBackdrop progress={stageProgress} />

      <main className="pointer-events-none relative mx-auto max-w-[1440px]">
        {/* ==================================================================
            STAGE 01 / 05 : HERO (Front Bust + Bold Watermark + Lifted CTA Lockup)
           ================================================================== */}
        <section
          id="ch-01"
          className="relative flex min-h-[calc(100vh-58px)] flex-col justify-end px-6 pb-10 pt-6 sm:px-10 sm:pb-12"
        >
          {/* Intensified architectural brand mark framing left & right of centered head */}
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-x-0 top-10 z-[15] flex justify-center overflow-hidden select-none opacity-85 sm:top-14"
            style={{ maskImage: "var(--watermark-split-mask)" }}
          >
            <span
              className="whitespace-nowrap font-condensed font-bold uppercase tracking-[-0.04em] text-watermark"
              style={{ fontSize: "clamp(5.4rem, 17.5vw, 16rem)", lineHeight: 0.85 }}
            >
              CausalTether
            </span>
          </div>

          {/* Lower-Center Hero Headline, Description & Lifted Action Buttons (zero hard partition box) */}
          <div
            className="pointer-events-auto relative z-20 mx-auto max-w-4xl px-6 pb-2 pt-6 text-center"
            style={{ backgroundImage: "var(--hero-vignette)" }}
          >
            <h1
              className="font-sans font-medium leading-[1.03] tracking-[-0.03em] text-ink"
              style={{ fontSize: "clamp(2.05rem, 3.85vw, 3.45rem)" }}
            >
              Cryptographic execution boundaries for stateful AI agents.
            </h1>

            <p className="mx-auto mt-3 max-w-2xl text-sm leading-relaxed text-ink sm:text-base">
              An offline-capable MCP proxy and memory firewall that verifies
              Ed25519 task passports, tracks data provenance, enforces Cedar
              policies, and logs tamper-evident receipts before any tool runs.
            </p>

            <div className="mt-5 flex flex-wrap items-center justify-center gap-4">
              <Link
                to="/console"
                className="inline-flex items-center gap-2 whitespace-nowrap rounded-control border border-accent bg-accent px-5 py-2.5 text-sm font-medium text-accent-ink transition-colors duration-150 ease-console hover:bg-transparent hover:text-accent"
              >
                <span>Open live console</span>
                <ArrowRight className="h-4 w-4" aria-hidden="true" />
              </Link>
              <Link
                to="/dashboard"
                className="glass-panel inline-flex items-center gap-2 whitespace-nowrap rounded-control px-5 py-2.5 text-sm font-medium text-ink transition-colors duration-150 ease-console hover:border-accent"
              >
                <span>View telemetry dashboard</span>
              </Link>
            </div>
          </div>
        </section>

        {/* ==================================================================
            STAGE 02 / 05 : HUD REACH (Pivot Right + Center Reticle Ring)
           ================================================================== */}
        <section
          id="ch-02"
          className="reveal-section relative flex min-h-screen items-center px-6 py-24 sm:px-10"
        >
          <div className="grid w-full grid-cols-1 items-center gap-8 lg:grid-cols-12">
            {/* Left Heading & 4-Gate Inspector */}
            <div className="glass-panel pointer-events-auto relative z-20 rounded-panel p-5 lg:col-span-4">
              <h2 className="font-condensed text-4xl font-bold uppercase leading-[0.95] tracking-tight text-ink sm:text-5xl">
                One proxy for keys, taint and policy.
              </h2>
              <p className="mt-3 text-sm leading-relaxed text-ink-2 sm:text-base">
                Inspect every hard gate cleared before a downstream tool sees a
                single byte or credential.
              </p>

              <div className="mt-5 space-y-2.5">
                {GATES.map((gate) => {
                  const selected = gate.id === activeGate;
                  return (
                    <button
                      key={gate.id}
                      type="button"
                      onMouseEnter={() => setActiveGate(gate.id)}
                      onClick={() => setActiveGate(gate.id)}
                      className={`flex w-full items-center justify-between rounded-control border px-4 py-3 text-left transition-colors duration-150 ease-console ${
                        selected
                          ? "glass-well border-accent text-ink"
                          : "border-rule bg-paper-3 text-ink-2 hover:border-rule-2 hover:text-ink"
                      }`}
                    >
                      <span className="text-sm font-medium">
                        <span className="mr-2.5 font-mono text-accent">
                          0{gate.id}
                        </span>
                        {gate.title}
                      </span>
                      <span className="ml-3 shrink-0 font-mono text-xs text-ink-muted">
                        {selected ? "Active" : "Inspect"}
                      </span>
                    </button>
                  );
                })}
              </div>

              <div className="glass-well mt-4 rounded-control p-4">
                <div className="font-mono text-xs text-cool">
                  {selectedGate.modulePath}
                </div>
                <div className="mt-1 font-mono text-xs text-accent">
                  {selectedGate.statusCodes}
                </div>
                <p className="mt-2 text-sm leading-relaxed text-ink-2">
                  {selectedGate.invariant}
                </p>
              </div>
            </div>

            {/* Center Glowing Orbital Reticle aligned beside Stage 02 fingertip */}
            <div className="pointer-events-auto relative z-20 flex items-center justify-center lg:col-span-4 lg:-translate-x-10">
              <div className="glass-panel relative flex h-60 w-60 flex-col items-center justify-center rounded-full border-accent-line p-6 text-center sm:h-64 sm:w-64">
                <svg
                  viewBox="0 0 200 200"
                  aria-hidden="true"
                  className="pointer-events-none absolute inset-0 h-full w-full"
                >
                  <circle
                    cx="100"
                    cy="100"
                    r="92"
                    fill="none"
                    stroke="var(--color-accent)"
                    strokeOpacity="0.48"
                    strokeWidth="1.5"
                    strokeDasharray="18 10 4 10"
                  />
                  <circle
                    cx="100"
                    cy="100"
                    r="76"
                    fill="none"
                    stroke="var(--color-cool)"
                    strokeOpacity="0.38"
                    strokeWidth="1"
                  />
                </svg>
                <span className="font-mono text-xs text-ink-muted">
                  Core median
                </span>
                <span className="mt-1 font-condensed text-5xl font-bold text-ink">
                  {REPO_BENCHMARKS.coreP50Ms.toFixed(2)} ms
                </span>
                <span className="mt-1 font-mono text-sm text-ok">
                  0.00% FPR (0/65)
                </span>
                <span className="mt-2 font-mono text-xs text-accent">
                  Gate 0{selectedGate.id} armed
                </span>
              </div>
            </div>

            {/* Right Status Pillar leaving space for figure silhouette */}
            <div className="pointer-events-auto relative z-20 hidden flex-col items-end self-start pt-4 text-right lg:col-span-4 lg:flex">
              <div className="glass-panel rounded-control px-4 py-3 font-mono text-xs">
                <div className="text-ink-muted">CEDAR PDP ENGINE</div>
                <div className="mt-1 text-base font-medium text-ink">
                  ON : DEFAULT DENY
                </div>
                <div className="mt-1 text-ok">
                  Zero raw proxy secrets to agents
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* ==================================================================
            STAGE 03 / 05 : HOW IT WORKS (Left Slab + Right 3 Spacious Cards)
           ================================================================== */}
        <section
          id="ch-03"
          className="reveal-section relative flex min-h-screen items-center px-6 py-24 sm:px-10"
        >
          <div className="grid w-full grid-cols-1 items-center gap-8 lg:grid-cols-12">
            {/* Open left space for figure holding the gold-rimmed Security Slab */}
            <div className="hidden lg:col-span-5 lg:block" aria-hidden="true" />

            {/* Right Stacked Headline & 3-Step Horizontal Row matching video_2.mp4 00:08 */}
            <div className="pointer-events-auto relative z-20 lg:col-span-7">
              <h2 className="font-condensed text-5xl font-bold uppercase leading-[0.94] tracking-tight text-ink sm:text-6xl">
                Proof, policy, and signed ledger.
              </h2>
              <p className="mt-3 max-w-2xl text-base leading-relaxed text-ink-2">
                Three deterministic stages inspect every agent invocation before
                a single external action executes.
              </p>

              <div className="mt-8 grid grid-cols-1 gap-5 md:grid-cols-3">
                <div className="glass-panel rounded-panel p-6">
                  <div className="flex items-center justify-between font-mono text-xs text-accent">
                    <span>STEP 01</span>
                    <Lock className="h-4 w-4" aria-hidden="true" />
                  </div>
                  <h3 className="mt-3 font-condensed text-3xl font-bold uppercase text-ink">
                    Sign Wire Proof
                  </h3>
                  <p className="mt-3 text-sm leading-relaxed text-ink-2">
                    Bind method, path, canonical SHA-256 body, passport ID, task
                    ID, and one-time nonce before dispatch.
                  </p>
                  <div className="mt-5 border-t border-rule pt-3 font-mono text-xs text-ink-muted">
                    400 / 401 / 409 fail-closed
                  </div>
                </div>

                <div className="glass-panel rounded-panel p-6">
                  <div className="flex items-center justify-between font-mono text-xs text-cool">
                    <span>STEP 02</span>
                    <Layers className="h-4 w-4" aria-hidden="true" />
                  </div>
                  <h3 className="mt-3 font-condensed text-3xl font-bold uppercase text-ink">
                    Tether Provenance
                  </h3>
                  <p className="mt-3 text-sm leading-relaxed text-ink-2">
                    Evaluate AWS Cedar default-deny policies, IFC taint lineage,
                    five-field manifest pins, and OOB human approvals.
                  </p>
                  <div className="mt-5 border-t border-rule pt-3 font-mono text-xs text-ink-muted">
                    403 forbid-wins policy gate
                  </div>
                </div>

                <div className="glass-panel rounded-panel p-6">
                  <div className="flex items-center justify-between font-mono text-xs text-ok">
                    <span>STEP 03</span>
                    <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                  </div>
                  <h3 className="mt-3 font-condensed text-3xl font-bold uppercase text-ink">
                    Verify Offline
                  </h3>
                  <p className="mt-3 text-sm leading-relaxed text-ink-2">
                    Write hash-chained Ed25519 receipts while isolating keys and
                    HMAC rollback snapshots outside SQLite.
                  </p>
                  <div className="mt-5 border-t border-rule pt-3 font-mono text-xs text-ink-muted">
                    2,501 verified ledger receipts
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* ==================================================================
            STAGE 04 / 05 : VISOR ZOOM TOP + LIVE SCENARIO TABLE BOTTOM
           ================================================================== */}
        <section
          id="ch-04"
          className="reveal-section relative flex min-h-screen flex-col justify-end px-6 pb-24 pt-28 sm:px-10"
        >
          {/* Upper band stays clear so luminous eyes span top viewport (zero hard partition) */}
          <div
            className="pointer-events-auto relative z-20 px-4 py-6 sm:px-8"
            style={{ backgroundImage: "var(--visor-vignette)" }}
          >
            <div className="grid grid-cols-1 items-end gap-8 lg:grid-cols-12">
              <div className="lg:col-span-5">
                <h2 className="font-condensed text-5xl font-bold uppercase leading-[0.94] tracking-tight text-ink sm:text-6xl">
                  Four attacks. One glance.
                </h2>
                <p className="mt-3 max-w-md text-sm leading-relaxed text-ink-2 sm:text-base">
                  Every row below wires directly into the interactive console and
                  live FastAPI proxy. Click any scenario to inspect or run it.
                </p>
                <Link
                  to="/console"
                  className="mt-5 inline-flex items-center gap-2 whitespace-nowrap rounded-control border border-accent bg-accent px-5 py-2.5 text-sm font-medium text-accent-ink transition-colors duration-150 ease-console hover:bg-transparent hover:text-accent"
                >
                  <span>Open attack workbench</span>
                  <ArrowRight className="h-4 w-4" aria-hidden="true" />
                </Link>
              </div>

              <div className="glass-panel overflow-hidden rounded-panel lg:col-span-7">
                <div className="grid grid-cols-12 border-b border-rule px-5 py-3 font-mono text-xs text-ink-muted">
                  <span className="col-span-6">SCENARIO</span>
                  <span className="col-span-2 hidden sm:block">TOOL</span>
                  <span className="col-span-2 text-right">DENY</span>
                  <span className="col-span-2 text-right">BENIGN</span>
                </div>
                <div className="divide-y divide-rule">
                  {SCENARIOS.map((scenario) => (
                    <Link
                      key={scenario.id}
                      to={`/console?scenario=${scenario.id}`}
                      className="grid grid-cols-12 items-center px-5 py-3.5 text-sm transition-colors duration-150 ease-console hover:bg-paper-2"
                    >
                      <div className="col-span-8 pr-3 sm:col-span-6">
                        <div className="font-medium text-ink">
                          <span className="mr-2 font-mono text-accent">
                            {scenario.id}
                          </span>
                          {scenario.title}
                        </div>
                        <div className="mt-1 line-clamp-2 text-xs leading-relaxed text-ink-2">
                          {scenario.threatSummary}
                        </div>
                      </div>
                      <div className="col-span-2 hidden font-mono text-xs text-ink-2 sm:block">
                        {scenario.tool}
                      </div>
                      <div className="col-span-2 text-right font-mono font-medium text-bad">
                        {scenario.expectedProtectedStatus}
                      </div>
                      <div className="col-span-2 text-right font-mono font-medium text-ok">
                        {scenario.expectedBenignStatus}
                      </div>
                    </Link>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* ==================================================================
            STAGE 05 / 05 : GUARDIAN ORB + 2x2 PROOF STRIP & FINAL CTA
           ================================================================== */}
        <section
          id="ch-05"
          className="reveal-section relative flex min-h-screen flex-col justify-between px-6 pb-24 pt-20 sm:px-10"
        >
          <div className="grid grid-cols-1 items-start gap-8 lg:grid-cols-12">
            {/* Left 2x2 Oversized Benchmark Proof leaving center open for glowing Orb */}
            <div className="pointer-events-auto relative z-20 lg:col-span-4">
              <h2 className="font-condensed text-4xl font-bold uppercase leading-[0.94] tracking-tight text-ink sm:text-5xl">
                Measured locally. Proven offline.
              </h2>

              <div className="mt-6 grid grid-cols-2 gap-3.5">
                <div className="glass-panel rounded-panel p-4">
                  <div className="font-condensed text-3xl font-bold text-ink sm:text-4xl">
                    {REPO_BENCHMARKS.coreP50Ms.toFixed(2)} ms
                  </div>
                  <div className="mt-1 font-mono text-xs font-medium text-ok">
                    Core p50 latency
                  </div>
                  <div className="mt-1 font-mono text-xs text-ink-2">
                    p95 {REPO_BENCHMARKS.coreP95Ms} ms (n=1,000)
                  </div>
                </div>

                <div className="glass-panel rounded-panel p-4">
                  <div className="font-condensed text-3xl font-bold text-ok sm:text-4xl">
                    {REPO_BENCHMARKS.benignFalsePositivePct}
                  </div>
                  <div className="mt-1 font-mono text-xs font-medium text-ink">
                    Benign false positive
                  </div>
                  <div className="mt-1 font-mono text-xs text-ink-2">
                    0 / 65 across 25 flows
                  </div>
                </div>

                <div className="glass-panel rounded-panel p-4">
                  <div className="font-condensed text-3xl font-bold text-ink sm:text-4xl">
                    {REPO_BENCHMARKS.policyDenialsPassed} /{" "}
                    {REPO_BENCHMARKS.policyDenialsTotal}
                  </div>
                  <div className="mt-1 font-mono text-xs font-medium text-ink">
                    Policy denials
                  </div>
                  <div className="mt-1 font-mono text-xs text-ink-2">
                    + 10/10 fail-closed
                  </div>
                </div>

                <div className="glass-panel rounded-panel p-4">
                  <div className="font-condensed text-3xl font-bold text-ink sm:text-4xl">
                    {REPO_BENCHMARKS.verifiedReceipts.toLocaleString()}
                  </div>
                  <div className="mt-1 font-mono text-xs font-medium text-ink">
                    Signed receipts
                  </div>
                  <div className="mt-1 font-mono text-xs text-ink-2">
                    {REPO_BENCHMARKS.verifiedLedgers} ledgers verified
                  </div>
                </div>
              </div>
            </div>

            {/* Open center for figure cradling glowing Orb */}
            <div className="hidden lg:col-span-4 lg:block" aria-hidden="true" />

            {/* Right Scope & Offline CLI Verifier */}
            <div className="pointer-events-auto relative z-20 lg:col-span-4">
              <div className="glass-panel rounded-panel p-6">
                <div className="font-mono text-xs font-medium text-ink-muted">
                  HONEST THREAT-MODEL SCOPE
                </div>
                <p className="mt-2.5 text-sm leading-relaxed text-ink-2">
                  Single-host external integrity baseline across{" "}
                  <strong className="text-ink">
                    {REPO_BENCHMARKS.pytestPassing} pytest tests
                  </strong>{" "}
                  and{" "}
                  <strong className="text-ink">
                    {REPO_BENCHMARKS.measuredRamMb} MB
                  </strong>{" "}
                  measured RAM. Findings R1 to R4 remediated; R5 deferred.
                  Aggregate attack block rate is unmeasured separately.
                </p>

                <div className="glass-well mt-5 rounded-control p-4">
                  <div className="flex items-center justify-between font-mono text-xs text-ink-muted">
                    <span>OFFLINE LEDGER CLI</span>
                    <button
                      type="button"
                      onClick={copyCli}
                      className="inline-flex items-center gap-1.5 whitespace-nowrap text-ink hover:text-accent"
                    >
                      {copiedCli ? (
                        <>
                          <Check className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>Copy</span>
                        </>
                      )}
                    </button>
                  </div>
                  <pre className="mt-2 overflow-x-auto font-mono text-xs text-ink">
                    <code>{CLI_CMD}</code>
                  </pre>
                </div>
              </div>
            </div>
          </div>

          {/* Closing Loop + Centered Final CTA echoing video_2.mp4 00:25 */}
          <div className="pointer-events-auto relative z-20 mt-12 grid grid-cols-1 items-end gap-6 lg:grid-cols-12">
            <div className="hidden font-mono text-xs text-ink-2 lg:col-span-4 lg:block">
              <div className="text-ink">THE CAUSALTETHER LOOP</div>
              <div className="mt-2 space-y-1 text-ink-muted">
                <div>01 SIGN WIRE PROOF + NONCE</div>
                <div>02 TETHER IFC + MANIFEST PINS</div>
                <div>03 ENFORCE CEDAR + OOB RECEIPT</div>
                <div>04 EXPORT EVIDENCE.JSON</div>
              </div>
            </div>

            <div className="glass-panel rounded-panel p-6 text-center lg:col-span-4">
              <h3 className="font-condensed text-4xl font-bold uppercase tracking-tight text-ink sm:text-5xl">
                Run the boundary yourself.
              </h3>
              <div className="mt-5 flex flex-wrap justify-center gap-3">
                <Link
                  to="/console"
                  className="inline-flex items-center gap-2 whitespace-nowrap rounded-control border border-accent bg-accent px-5 py-2.5 text-sm font-medium text-accent-ink transition-colors duration-150 ease-console hover:bg-transparent hover:text-accent"
                >
                  <span>Open live console</span>
                  <ArrowRight className="h-4 w-4" aria-hidden="true" />
                </Link>
                <button
                  type="button"
                  onClick={() => scrollToChapter(1)}
                  className="glass-well whitespace-nowrap rounded-control px-4 py-2.5 text-sm font-medium text-ink hover:border-accent"
                >
                  Back to 01
                </button>
              </div>
            </div>

            <div className="text-center font-mono text-xs leading-relaxed text-ink-2 lg:col-span-4 lg:text-right">
              Render Free cold start: 45 to 60s wake. Download{" "}
              <code className="text-ink">evidence.json</code> to retain proofs
              offline.
            </div>
          </div>
        </section>
      </main>

      {/* Compact bottom-left contextual ticket-stub badge */}
      <div className="fixed bottom-4 left-4 z-30 hidden lg:block">
        <Link
          to="/console"
          className="glass-panel flex items-center gap-2 whitespace-nowrap rounded-control px-2.5 py-1.5 font-mono text-[11px] text-ink transition-colors hover:border-accent"
        >
          <span
            aria-hidden="true"
            className="flex h-3.5 items-center gap-0.5 border-r border-dashed border-rule-2 pr-2"
          >
            <span className="h-3 w-0.5 bg-ink" />
            <span className="h-3 w-px bg-ink-muted" />
            <span className="h-3 w-1 bg-accent" />
            <span className="h-3 w-0.5 bg-ok" />
          </span>
          <span>{ticketLabel}</span>
        </Link>
      </div>

      {/* Bottom-right < 01 / 05 > circular stepper matching video_2.mp4 */}
      <div className="fixed bottom-4 right-4 z-30 hidden items-center gap-2 font-mono text-xs text-ink md:flex">
        <button
          type="button"
          onClick={() => scrollToChapter(activeChapter - 1)}
          disabled={activeChapter <= 1}
          aria-label="Previous chapter"
          className="glass-panel flex h-8 w-8 items-center justify-center rounded-full text-ink-muted transition-colors hover:border-accent hover:text-ink disabled:opacity-35"
        >
          <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
        <span className="glass-panel min-w-[66px] rounded-full px-3 py-1.5 text-center">
          {`0${activeChapter} / 05`}
        </span>
        <button
          type="button"
          onClick={() => scrollToChapter(activeChapter + 1)}
          disabled={activeChapter >= 5}
          aria-label="Next chapter"
          className="glass-panel flex h-8 w-8 items-center justify-center rounded-full text-ink-muted transition-colors hover:border-accent hover:text-ink disabled:opacity-35"
        >
          <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
      </div>
    </div>
  );
}
