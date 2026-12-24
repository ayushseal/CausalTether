import type { Config } from "tailwindcss";

export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        paper: {
          DEFAULT: "var(--color-paper)",
          2: "var(--color-paper-2)",
          3: "var(--color-paper-3)",
        },
        ink: {
          DEFAULT: "var(--color-ink)",
          2: "var(--color-ink-2)",
          muted: "var(--color-muted)",
        },
        rule: {
          DEFAULT: "var(--color-rule)",
          2: "var(--color-rule-2)",
        },
        watermark: "var(--color-watermark)",
        accent: {
          DEFAULT: "var(--color-accent)",
          ink: "var(--color-accent-ink)",
          soft: "var(--color-accent-soft)",
          line: "var(--color-accent-line)",
        },
        cool: {
          DEFAULT: "var(--color-cool)",
          soft: "var(--color-cool-soft)",
          line: "var(--color-cool-line)",
        },
        ok: {
          DEFAULT: "var(--color-ok)",
          soft: "var(--color-ok-soft)",
          line: "var(--color-ok-line)",
        },
        bad: {
          DEFAULT: "var(--color-bad)",
          soft: "var(--color-bad-soft)",
          line: "var(--color-bad-line)",
        },
      },
      fontFamily: {
        sans: ["var(--font-display)"],
        condensed: ["var(--font-condensed)"],
        mono: ["var(--font-outlier)"],
      },
      borderRadius: {
        panel: "var(--radius-card)",
        control: "var(--radius-pill)",
      },
      transitionTimingFunction: {
        console: "var(--ease-console)",
      },
    },
  },
  plugins: [],
} satisfies Config;
