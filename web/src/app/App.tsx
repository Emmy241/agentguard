import { useState } from "react";
import { Overview } from "../features/overview/Overview";
import { NAV_ITEMS } from "./navigation";

export function App() {
  const [navOpen, setNavOpen] = useState(false);

  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[240px_1fr]">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-50 focus:rounded-sm focus:bg-surface focus:px-3 focus:py-2"
      >
        Skip to content
      </a>

      <aside
        id="primary-nav"
        className={`${navOpen ? "block" : "hidden"} bg-nav text-white lg:block`}
        aria-label="Primary"
      >
        <div className="px-5 py-5 text-lg font-semibold tracking-tight">AgentGuard</div>
        <nav>
          <ul className="space-y-0.5 px-2 pb-4">
            {NAV_ITEMS.map((item) => (
              <li key={item.id}>
                {item.milestone ? (
                  <span
                    aria-disabled="true"
                    className="flex items-center justify-between rounded-sm px-3 py-2 text-sm text-white/60"
                  >
                    {item.label}
                    <span className="text-xs">Planned · {item.milestone}</span>
                  </span>
                ) : (
                  <a
                    href={`#${item.id}`}
                    aria-current="page"
                    className="block rounded-sm bg-nav-hover px-3 py-2 text-sm font-medium text-white"
                  >
                    {item.label}
                  </a>
                )}
              </li>
            ))}
          </ul>
        </nav>
      </aside>

      <div className="flex min-w-0 flex-col">
        <header className="flex items-center justify-between gap-4 border-b border-border bg-surface px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              className="rounded-sm border border-border px-2 py-1 text-sm lg:hidden"
              aria-expanded={navOpen}
              aria-controls="primary-nav"
              onClick={() => setNavOpen((open) => !open)}
            >
              Menu
            </button>
            <nav aria-label="Breadcrumb" className="text-sm text-muted">
              AgentGuard / <span className="text-ink">Overview</span>
            </nav>
          </div>
          <span className="rounded-sm border border-accent/40 bg-accent-soft px-2 py-0.5 text-xs font-medium text-warning">
            Local environment
          </span>
        </header>

        <main id="main" className="mx-auto w-full max-w-5xl px-4 py-6 sm:px-6">
          <Overview />
        </main>
      </div>
    </div>
  );
}
