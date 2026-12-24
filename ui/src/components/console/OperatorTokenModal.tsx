import { CheckCircle2, Eye, EyeOff, KeyRound, ShieldAlert, X } from "lucide-react";
import { useState } from "react";

interface OperatorTokenModalProps {
  operatorToken: string;
  approverToken: string;
  onOperatorTokenChange: (token: string) => void;
  onApproverTokenChange: (token: string) => void;
  onSaveAndSync: () => void;
  onClose: () => void;
}

export function OperatorTokenModal({
  operatorToken,
  approverToken,
  onOperatorTokenChange,
  onApproverTokenChange,
  onSaveAndSync,
  onClose,
}: OperatorTokenModalProps) {
  const [showOperator, setShowOperator] = useState(false);
  const [showApprover, setShowApprover] = useState(false);

  const tokensCollide =
    Boolean(operatorToken.trim()) &&
    Boolean(approverToken.trim()) &&
    operatorToken.trim() === approverToken.trim();

  return (
    <div
      className="glass-modal-overlay fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="operator-modal-title"
    >
      <div className="glass-panel w-full max-w-xl overflow-hidden rounded-panel border border-rule-2">
        <div className="flex items-center justify-between border-b border-rule px-5 py-4">
          <div className="flex items-center gap-3">
            <span className="inline-flex h-8 w-8 items-center justify-center rounded-panel border border-accent-line bg-accent-soft text-accent">
              <KeyRound className="h-4 w-4" aria-hidden="true" />
            </span>
            <div>
              <h2
                id="operator-modal-title"
                className="text-sm font-semibold text-ink"
              >
                Operator &amp; Approval Credentials
              </h2>
              <p className="font-mono text-xs text-ink-muted">
                Held in browser memory only (never written to cookies or storage)
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close credentials modal"
            className="rounded-control border border-rule p-1.5 text-ink-muted hover:border-ink hover:text-ink"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <div className="space-y-4 p-5 text-xs">
          <div className="rounded-panel border border-rule bg-paper-3 p-3.5 leading-relaxed text-ink-2">
            Start your backend with{" "}
            <code className="font-mono text-accent">AEGIS_WORKBENCH_OPERATOR</code>{" "}
            and a distinct{" "}
            <code className="font-mono text-cool">AEGIS_APPROVAL_OPERATOR</code>{" "}
            environment variable (in local uvicorn, Docker Compose, or Render),
            then enter them here.
          </div>

          <div>
            <label
              htmlFor="modal-operator-token"
              className="block font-medium text-ink"
            >
              Workbench Operator Token (AEGIS_WORKBENCH_OPERATOR)
            </label>
            <div className="mt-1.5 flex items-center gap-2">
              <input
                id="modal-operator-token"
                type={showOperator ? "text" : "password"}
                value={operatorToken}
                onChange={(e) => onOperatorTokenChange(e.target.value)}
                placeholder="Paste AEGIS_WORKBENCH_OPERATOR value"
                className="w-full rounded-control border border-rule bg-paper-3 px-3 py-2 font-mono text-xs text-ink placeholder:text-ink-muted/60"
              />
              <button
                type="button"
                onClick={() => setShowOperator((v) => !v)}
                aria-label={showOperator ? "Hide operator token" : "Show operator token"}
                className="rounded-control border border-rule bg-paper-3 p-2 text-ink-muted hover:text-ink"
              >
                {showOperator ? (
                  <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                ) : (
                  <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                )}
              </button>
            </div>
          </div>

          <div>
            <label
              htmlFor="modal-approver-token"
              className="block font-medium text-ink"
            >
              Human Approver Token (AEGIS_APPROVAL_OPERATOR, for S02 OOB signing)
            </label>
            <div className="mt-1.5 flex items-center gap-2">
              <input
                id="modal-approver-token"
                type={showApprover ? "text" : "password"}
                value={approverToken}
                onChange={(e) => onApproverTokenChange(e.target.value)}
                placeholder="Optional here; required when signing S02 approvals"
                className="w-full rounded-control border border-rule bg-paper-3 px-3 py-2 font-mono text-xs text-ink placeholder:text-ink-muted/60"
              />
              <button
                type="button"
                onClick={() => setShowApprover((v) => !v)}
                aria-label={showApprover ? "Hide approver token" : "Show approver token"}
                className="rounded-control border border-rule bg-paper-3 p-2 text-ink-muted hover:text-ink"
              >
                {showApprover ? (
                  <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                ) : (
                  <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                )}
              </button>
            </div>
          </div>

          {tokensCollide && (
            <div className="flex items-start gap-2 rounded-control border border-bad-line bg-bad-soft px-3 py-2 font-mono text-bad">
              <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>
                Separation-of-duties requires AEGIS_APPROVAL_OPERATOR to differ
                from AEGIS_WORKBENCH_OPERATOR.
              </span>
            </div>
          )}

          <div className="flex items-center justify-end gap-3 border-t border-rule pt-4">
            <button
              type="button"
              onClick={onClose}
              className="btn-nowrap rounded-control border border-rule px-4 py-2 font-medium text-ink-2 hover:border-ink hover:text-ink"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={() => {
                onSaveAndSync();
                onClose();
              }}
              className="btn-nowrap inline-flex items-center gap-1.5 rounded-control border border-accent bg-accent px-4 py-2 font-semibold text-accent-ink hover:bg-transparent hover:text-accent"
            >
              <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Save &amp; Sync Session</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
