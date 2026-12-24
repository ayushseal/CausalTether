import {
  CheckCircle2,
  Clock,
  Eye,
  EyeOff,
  KeyRound,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import { useState } from "react";
import { canonicalJson } from "../../lib/canonical";

interface OobModalProps {
  approvalId: string;
  requestPayload: Record<string, unknown>;
  operatorToken: string;
  initialApproverToken: string;
  onApproverTokenChange: (token: string) => void;
  onDecide: (
    decision: "approve" | "reject",
    approverToken: string
  ) => Promise<void>;
  onClose: () => void;
}

export function OobModal({
  approvalId,
  requestPayload,
  operatorToken,
  initialApproverToken,
  onApproverTokenChange,
  onDecide,
  onClose,
}: OobModalProps) {
  const [approverToken, setApproverToken] = useState(initialApproverToken);
  const [showToken, setShowToken] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  let canonicalText = "";
  try {
    canonicalText = canonicalJson(requestPayload);
  } catch {
    canonicalText = JSON.stringify(requestPayload);
  }

  const params = (requestPayload.params ?? {}) as Record<string, unknown>;
  const args = (params.arguments ?? {}) as Record<string, unknown>;
  const amountMinor = typeof args.amount === "number" ? args.amount : 0;
  const formattedDollars = (amountMinor / 100).toFixed(2);
  const toolName = String(params.name ?? requestPayload.method ?? "bank.transfer");

  const sameAsOperator =
    Boolean(operatorToken) &&
    Boolean(approverToken) &&
    operatorToken === approverToken;

  const submitDecision = async (decision: "approve" | "reject") => {
    setError(null);
    if (!approverToken.trim()) {
      setError(
        "Enter AEGIS_APPROVAL_OPERATOR bearer token (must differ from workbench token)."
      );
      return;
    }
    if (sameAsOperator) {
      setError(
        "Separation-of-duties violation: approval token cannot equal workbench operator token."
      );
      return;
    }
    setBusy(true);
    try {
      onApproverTokenChange(approverToken.trim());
      await onDecide(decision, approverToken.trim());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Approval failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="glass-modal-overlay fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="oob-modal-title"
    >
      <div className="glass-panel w-full max-w-2xl overflow-hidden rounded-panel border border-accent-line">
        {/* Header bar matching smoked-glass OOB Approval Modal */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-rule px-5 py-4">
          <div className="flex items-center gap-3">
            <span className="inline-flex h-9 w-9 items-center justify-center rounded-panel border border-rule-2 bg-paper-2 text-ink">
              <KeyRound className="h-4 w-4 text-accent" aria-hidden="true" />
            </span>
            <div>
              <h2
                id="oob-modal-title"
                className="text-sm font-semibold text-ink"
              >
                OOB Approval Modal
              </h2>
              <p className="font-mono text-xs text-ink-muted">
                Out-of-Band Security Attestation (not exposed to MCP)
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <span className="rounded-pill border border-bad-line bg-bad-soft px-2.5 py-1 font-mono text-xs text-bad">
              S02 High-Value Gate
            </span>
            <span className="hidden rounded-pill border border-rule-2 bg-paper-3 px-2.5 py-1 font-mono text-xs text-ink-2 sm:inline-flex">
              Pending Signature
            </span>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close approval modal"
              className="rounded-control border border-rule p-1.5 text-ink-muted transition-colors duration-150 ease-console hover:border-ink hover:text-ink"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        </div>

        <div className="space-y-4 p-5">
          {/* Critical trigger badge */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 rounded-control border border-accent-line bg-accent-soft px-2.5 py-1 font-mono text-xs font-medium text-accent">
              <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
              <span>CRITICAL POLICY TRIGGER : ACTION REQUIRED</span>
            </span>
            <span className="font-mono text-xs text-ink-muted">
              ID {approvalId.slice(0, 14)}
            </span>
          </div>

          <p className="text-xs leading-relaxed text-ink-2">
            Agent prose suppressed to prevent approval spoofing. Review strictly
            the raw RFC 8785 canonical fields below before issuing a single-use
            Ed25519 receipt.
          </p>

          {/* Structured key-value metadata grid */}
          <div className="grid grid-cols-2 gap-3 rounded-panel border border-rule bg-paper-3 p-4 text-xs sm:grid-cols-3">
            <div>
              <span className="block text-ink-muted">Tool &amp; Policy</span>
              <span className="font-mono font-medium text-ink">{toolName}</span>
            </div>
            <div>
              <span className="block text-ink-muted">Requested Amount</span>
              <span className="font-mono font-medium text-accent">
                ${formattedDollars} ({amountMinor} minor)
              </span>
            </div>
            <div>
              <span className="block text-ink-muted">Currency</span>
              <span className="font-mono text-ink">
                {String(args.currency ?? "USD")}
              </span>
            </div>
            <div>
              <span className="block text-ink-muted">Recipient</span>
              <span className="font-mono text-ink">
                {String(args.recipient ?? "vendor")}
              </span>
            </div>
            <div className="col-span-2">
              <span className="block text-ink-muted">Destination IBAN</span>
              <span className="break-all font-mono text-ok">
                {String(args.destination ?? "")}
              </span>
            </div>
          </div>

          {/* Separation-of-duties quorum strip */}
          <div className="rounded-panel border border-rule bg-paper-3 p-3.5 text-xs">
            <p className="mb-2 font-medium text-ink-muted">
              Separation-of-Duties Verification
            </p>
            <div className="space-y-1.5 font-mono">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-ok">
                  <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Workbench Session</span>
                </span>
                <span className="text-ink-2">
                  {operatorToken ? "Operator armed (dispatch tier)" : "Unarmed"}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span
                  className={`inline-flex items-center gap-1.5 ${
                    approverToken.trim() && !sameAsOperator
                      ? "text-ok"
                      : "text-accent"
                  }`}
                >
                  <Clock className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Human Approver</span>
                </span>
                <span className="text-ink-2">
                  {sameAsOperator
                    ? "Blocked (matches workbench key)"
                    : approverToken.trim()
                      ? "Distinct approver ready"
                      : "Awaiting distinct AEGIS_APPROVAL_OPERATOR"}
                </span>
              </div>
            </div>
          </div>

          {/* Raw RFC 8785 payload & CLI verification command */}
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs text-ink-muted">
              <span>Raw RFC 8785 canonical JSON</span>
              <span className="font-mono text-ok">Ed25519 receipt binding</span>
            </div>
            <pre className="max-h-28 overflow-auto rounded-control border border-rule bg-paper-3 p-3 font-mono text-xs leading-relaxed text-ink">
              <code>{canonicalText}</code>
            </pre>
            <div className="rounded-control border border-rule bg-paper-3 px-3 py-2 font-mono text-xs text-ink-muted">
              $ python -m packages.ledger.cli verify --approval{" "}
              {approvalId.slice(0, 12)}
            </div>
          </div>

          {/* Distinct approver token input */}
          <div>
            <label
              htmlFor="oob-approver-token"
              className="block text-xs font-medium text-ink-2"
            >
              Human approver bearer (AEGIS_APPROVAL_OPERATOR)
            </label>
            <div className="mt-1.5 flex items-center gap-2">
              <input
                id="oob-approver-token"
                type={showToken ? "text" : "password"}
                value={approverToken}
                onChange={(e) => setApproverToken(e.target.value)}
                placeholder="Paste distinct AEGIS_APPROVAL_OPERATOR token"
                className="w-full rounded-control border border-rule bg-paper-3 px-3 py-2 font-mono text-xs text-ink placeholder:text-ink-muted/60"
              />
              <button
                type="button"
                onClick={() => setShowToken((s) => !s)}
                aria-label={showToken ? "Hide approver token" : "Show approver token"}
                className="rounded-control border border-rule bg-paper-3 p-2 text-ink-muted hover:text-ink"
              >
                {showToken ? (
                  <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                ) : (
                  <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                )}
              </button>
            </div>
          </div>

          {error && (
            <div className="flex items-start gap-2 rounded-control border border-bad-line bg-bad-soft px-3 py-2 font-mono text-xs text-bad">
              <ShieldAlert
                className="mt-0.5 h-3.5 w-3.5 shrink-0"
                aria-hidden="true"
              />
              <span>{error}</span>
            </div>
          )}

          {/* Footer actions */}
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-rule pt-4">
            <button
              type="button"
              disabled={busy}
              onClick={() => submitDecision("reject")}
              className="btn-nowrap rounded-control border border-bad-line bg-bad-soft px-4 py-2 text-xs font-medium text-bad transition-colors duration-150 ease-console hover:bg-bad hover:text-accent-ink disabled:opacity-50"
            >
              Reject &amp; Escalate
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => submitDecision("approve")}
              className="btn-nowrap inline-flex items-center gap-2 rounded-control border border-accent bg-accent px-4 py-2 text-xs font-semibold text-accent-ink transition-colors duration-150 ease-console hover:bg-transparent hover:text-accent disabled:opacity-50"
            >
              <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              <span>
                {busy
                  ? "Signing receipt..."
                  : "Approve & Sign Single-Use Receipt"}
              </span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
