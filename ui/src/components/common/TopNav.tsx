import { ArrowRight, ExternalLink } from "lucide-react";
import { Link, useLocation } from "react-router-dom";
import { BrandMark } from "./BrandMark";

export function TopNav() {
  const { pathname } = useLocation();

  const navLinkClass = (target: string) => {
    const active = pathname === target;
    return `rounded-control px-3 py-1.5 text-sm font-medium transition-colors duration-150 ease-console ${
      active
        ? "bg-paper-2 text-ink"
        : "text-ink-muted hover:text-ink"
    }`;
  };

  return (
    <header className="glass-nav sticky top-0 z-40">
      <div className="mx-auto flex max-w-[1440px] items-center justify-between gap-4 px-4 py-3 sm:px-8 md:grid md:grid-cols-[1fr_auto_1fr]">
        <div className="flex items-center justify-start">
          <Link to="/" className="flex items-center gap-3">
            <BrandMark size={28} />
            <span className="font-sans text-base font-medium tracking-[-0.02em] text-ink">
              CausalTether
            </span>
          </Link>
        </div>

        <nav aria-label="Primary navigation" className="flex items-center justify-center gap-1 sm:gap-2">
          <Link to="/" className={navLinkClass("/")}>
            Overview
          </Link>
          <Link to="/dashboard" className={navLinkClass("/dashboard")}>
            Dashboard
          </Link>
          <Link to="/console" className={navLinkClass("/console")}>
            Console
          </Link>
        </nav>

        <div className="flex items-center justify-end gap-3">
          <a
            href="https://github.com/ayushseal/CausalTether"
            target="_blank"
            rel="noreferrer"
            className="hidden items-center gap-1.5 rounded-control border border-rule bg-paper-2 px-3 py-1.5 text-sm font-medium text-ink-2 transition-colors duration-150 ease-console hover:border-rule-2 hover:text-ink sm:inline-flex"
          >
            <span>GitHub</span>
            <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
          </a>
          <Link
            to="/console"
            className="inline-flex items-center gap-1.5 rounded-control border border-accent bg-accent px-3.5 py-1.5 text-sm font-medium text-accent-ink transition-colors duration-150 ease-console hover:bg-transparent hover:text-accent"
          >
            <span>Launch console</span>
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>
        </div>
      </div>
    </header>
  );
}
