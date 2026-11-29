import { useId, useState } from "react";
import { NavLink, Route, Routes, useLocation } from "react-router";
import { Button } from "../components/Button";
import { DemoBadge, RoleBadge } from "../components/RoleBadge";
import { EmptyState } from "../components/States";
import { AuthProvider, useAuth } from "../features/auth/AuthProvider";
import { LoginPage } from "../features/auth/LoginPage";
import { AgentDetailPage } from "../features/agents/AgentDetailPage";
import { AgentsPage } from "../features/agents/AgentsPage";
import { ToolDetailPage } from "../features/tools/ToolDetailPage";
import { ToolsPage } from "../features/tools/ToolsPage";
import { PoliciesPage } from "../features/policies/PoliciesPage";
import { ApprovalsPage } from "../features/approvals/ApprovalsPage";
import { ActivityPage } from "../features/activity/ActivityPage";
import { LabPage } from "../features/lab/LabPage";
import { Overview } from "../features/overview/Overview";
import { SettingsPage } from "../features/settings/SettingsPage";
import { TenantProvider, useTenant } from "../features/tenants/TenantProvider";
import { NAV_ITEMS } from "./navigation";

export function App() {
  return (
    <AuthProvider>
      <AuthGate />
    </AuthProvider>
  );
}

function AuthGate() {
  const { state } = useAuth();
  if (state.status === "loading") {
    return (
      <div role="status" className="p-6 text-sm text-muted">
        Checking your session…
      </div>
    );
  }
  if (state.status === "anonymous") return <LoginPage reason={state.reason} />;
  return (
    <TenantProvider>
      <Shell />
    </TenantProvider>
  );
}

function crumbFor(pathname: string): string {
  if (pathname.startsWith("/settings")) return "Settings";
  if (pathname.startsWith("/agents/")) return "Agents / Agent";
  if (pathname.startsWith("/agents")) return "Agents";
  if (pathname.startsWith("/tools/")) return "Tools / Tool";
  if (pathname.startsWith("/tools")) return "Tools";
  if (pathname.startsWith("/policies")) return "Policies";
  if (pathname.startsWith("/approvals")) return "Approvals";
  if (pathname.startsWith("/activity")) return "Activity";
  if (pathname.startsWith("/lab")) return "Test Lab";
  if (pathname === "/") return "Overview";
  return "Not found";
}

function TenantSwitcher() {
  const id = useId();
  const { tenants, current, select } = useTenant();
  if (tenants.kind !== "ok" || !current) return null;
  return (
    <div className="flex items-center gap-2">
      <label htmlFor={id} className="sr-only">
        Tenant
      </label>
      {tenants.data.length > 1 ? (
        <select
          id={id}
          value={current.id}
          onChange={(e) => select(e.target.value)}
          className="rounded-sm border border-border bg-surface px-2 py-1 text-sm"
        >
          {tenants.data.map((t) => (
            <option key={t.id} value={t.id}>
              {t.name}
            </option>
          ))}
        </select>
      ) : (
        <span id={id} className="text-sm font-medium">
          {current.name}
        </span>
      )}
      <RoleBadge role={current.my_role} />
      {current.is_demo && <DemoBadge />}
    </div>
  );
}

function Shell() {
  const { state, logout } = useAuth();
  const location = useLocation();
  const [navOpen, setNavOpen] = useState(false);
  const user = state.status === "authenticated" ? state.user : null;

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
              <li key={item.label}>
                {item.to ? (
                  <NavLink
                    to={item.to}
                    end={item.to === "/"}
                    onClick={() => setNavOpen(false)}
                    className={({ isActive }) =>
                      `block rounded-sm px-3 py-2 text-sm ${isActive ? "bg-nav-hover font-medium text-white" : "text-white/80 hover:bg-nav-hover hover:text-white"}`
                    }
                  >
                    {item.label}
                  </NavLink>
                ) : (
                  <span
                    aria-disabled="true"
                    className="flex items-center justify-between rounded-sm px-3 py-2 text-sm text-white/60"
                  >
                    {item.label}
                    <span className="text-xs">Planned · {item.milestone}</span>
                  </span>
                )}
              </li>
            ))}
          </ul>
        </nav>
      </aside>

      <div className="flex min-w-0 flex-col">
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-border bg-surface px-4 py-3 sm:px-6">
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
              AgentGuard / <span className="text-ink">{crumbFor(location.pathname)}</span>
            </nav>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <TenantSwitcher />
            <span className="rounded-sm border border-accent/40 bg-accent-soft px-2 py-0.5 text-xs font-medium text-warning">
              Local environment
            </span>
            {user && (
              <span className="hidden text-sm sm:inline" title={user.email}>
                {user.display_name}
              </span>
            )}
            <Button variant="secondary" onClick={() => void logout()}>
              Sign out
            </Button>
          </div>
        </header>

        <main id="main" className="mx-auto w-full max-w-5xl px-4 py-6 sm:px-6">
          <Routes>
            <Route path="/" element={<Overview />} />
            <Route path="/settings" element={<SettingsPage />} />
            <Route path="/agents" element={<AgentsPage />} />
            <Route path="/agents/:agentId" element={<AgentDetailPage />} />
            <Route path="/tools" element={<ToolsPage />} />
            <Route path="/tools/:toolId" element={<ToolDetailPage />} />
            <Route path="/policies" element={<PoliciesPage />} />
            <Route path="/approvals" element={<ApprovalsPage />} />
            <Route path="/activity" element={<ActivityPage />} />
            <Route path="/lab" element={<LabPage />} />
            <Route path="*" element={<EmptyState title="Page not found" />} />
          </Routes>
        </main>
      </div>
    </div>
  );
}
