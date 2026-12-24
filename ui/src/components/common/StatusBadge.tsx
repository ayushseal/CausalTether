import { AlertTriangle, CheckCircle2, MinusCircle, ShieldAlert } from "lucide-react";
import type { CheckState } from "../../lib/api";

interface CheckBadgeProps {
  state: CheckState;
  label?: string;
}

export function CheckBadge({ state, label }: CheckBadgeProps) {
  if (state === "PASS") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-control border border-ok-line bg-ok-soft px-2 py-0.5 font-mono text-xs text-ok">
        <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>{label ?? "PASS"}</span>
      </span>
    );
  }
  if (state === "FAIL") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-control border border-bad-line bg-bad-soft px-2 py-0.5 font-mono text-xs text-bad">
        <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>{label ?? "FAIL"}</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-control border border-rule bg-paper-3 px-2 py-0.5 font-mono text-xs text-ink-muted">
      <MinusCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span>{label ?? "SKIPPED"}</span>
    </span>
  );
}

interface SemanticPillProps {
  tone: "ok" | "accent" | "bad" | "cool" | "neutral";
  label: string;
}

export function SemanticPill({ tone, label }: SemanticPillProps) {
  const styles = {
    ok: "border-ok-line bg-ok-soft text-ok",
    accent: "border-accent-line bg-accent-soft text-accent",
    bad: "border-bad-line bg-bad-soft text-bad",
    cool: "border-cool-line bg-cool-soft text-cool",
    neutral: "border-rule bg-paper-3 text-ink-muted",
  }[tone];

  const Icon =
    tone === "ok"
      ? CheckCircle2
      : tone === "accent"
        ? AlertTriangle
        : tone === "bad"
          ? ShieldAlert
          : MinusCircle;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-control border px-2 py-0.5 font-mono text-xs ${styles}`}
    >
      <Icon className="h-3 w-3 shrink-0" aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
}
