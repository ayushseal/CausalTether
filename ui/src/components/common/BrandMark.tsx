export function BrandMark({ size = 28 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 28 28"
      fill="none"
      aria-hidden="true"
      className="shrink-0"
    >
      {/* Top intake plane */}
      <polygon points="14,3 25,8.5 14,14 3,8.5" fill="var(--color-ink)" />
      {/* Center execution-boundary plane (gold accent, zero outer outline) */}
      <path
        d="M3 11L14 16.5L25 11V14L14 19.5L3 14V11Z"
        fill="var(--color-accent)"
      />
      {/* Lower tamper-evident ledger plane */}
      <path
        d="M3 16.5L14 22L25 16.5V19.5L14 25L3 19.5V16.5Z"
        fill="var(--color-ink-2)"
        fillOpacity="0.48"
      />
    </svg>
  );
}
