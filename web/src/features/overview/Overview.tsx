import { useEffect, useState } from "react";
import { Link } from "react-router";
import {
  ApiError,
  apiGet,
  formatTimestamp,
  type OverviewMetrics,
  type Readiness,
  type Tenant,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { DemoBadge } from "../../components/RoleBadge";
import { StatusBadge } from "../../components/StatusBadge";
import { ErrorState, LoadingRows } from "../../components/States";
import { useTenant } from "../tenants/TenantProvider";

const DECISIONS = "/activity?action=gateway.decision&hours=24&decision=";

/** Every tile is a count over stored records and links to exactly those records. */
const TILES: { metric: keyof OverviewMetrics; label: string; to: string; hint: string }[] = [
  {
    metric: "active_agents",
    label: "Active agents",
    to: "/agents",
    hint: "Agents that can call the gateway",
  },
  {
    metric: "denied_24h",
    label: "Denied calls (24 h)",
    to: `${DECISIONS}deny`,
    hint: "Gateway decisions: deny",
  },
  {
    metric: "pending_approvals",
    label: "Pending approvals",
    to: "/approvals",
    hint: "Waiting for a decision",
  },
  {
    metric: "policy_violations_24h",
    label: "Policy violations (24 h)",
    to: "/activity?action=gateway.decision&hours=24&decision=deny&reason=policy_denied",
    hint: "Calls an explicit deny rule stopped",
  },
  {
    metric: "allowed_24h",
    label: "Allowed calls (24 h)",
    to: `${DECISIONS}allow`,
    hint: "Gateway decisions: allow",
  },
  {
    metric: "approval_required_24h",
    label: "Held for approval (24 h)",
    to: `${DECISIONS}require_approval`,
    hint: "High-risk calls that did not run",
  },
  {
    metric: "executions_24h",
    label: "Tool executions (24 h)",
    to: "/activity?action=gateway.execution&reason=executed&hours=24",
    hint: "Calls that actually ran",
  },
];

function Metrics({ tenant }: { tenant: Tenant }) {
  const [metrics] = useResource<OverviewMetrics>(`/api/tenants/${tenant.id}/overview`);
  return (
    <section aria-labelledby="metrics-heading" className="mt-6">
      <div className="flex flex-wrap items-center gap-2">
        <h2 id="metrics-heading" className="text-base font-semibold">
          {tenant.name}
        </h2>
        {tenant.is_demo && <DemoBadge />}
      </div>
      {metrics.kind === "loading" && <LoadingRows label="Loading metrics" rows={2} />}
      {metrics.kind === "error" && <ErrorState error={metrics.error} />}
      {metrics.kind === "ok" && (
        <>
          <ul className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {TILES.map((t) => (
              <li key={t.metric}>
                <Link
                  to={t.to}
                  className="block rounded-md border border-border bg-surface p-4 hover:bg-surface-muted"
                >
                  <div className="text-sm text-muted">{t.label}</div>
                  <div className="mt-1 text-2xl font-semibold">
                    {String(metrics.data[t.metric])}
                  </div>
                  <div className="mt-1 text-xs text-muted">{t.hint}</div>
                </Link>
              </li>
            ))}
          </ul>
          <p className="mt-2 text-xs text-muted">
            Counted from the audit trail, agents and approvals since{" "}
            {formatTimestamp(metrics.data.window_start)}. Each number links to its records.
          </p>
        </>
      )}
    </section>
  );
}

type State =
  | { kind: "loading" }
  | { kind: "loaded"; data: Readiness; checkedAt: string }
  | { kind: "error"; message: string };

const CHECK_LABELS: Record<string, string> = {
  database: "Database",
  policy_engine: "Policy engine",
};

export function Overview() {
  const { current } = useTenant();
  const [state, setState] = useState<State>({ kind: "loading" });

  useEffect(() => {
    const controller = new AbortController();
    apiGet<Readiness>("/api/readyz", controller.signal)
      .then((data) => setState({ kind: "loaded", data, checkedAt: new Date().toISOString() }))
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        const ref = err instanceof ApiError && err.requestId ? ` (reference ${err.requestId})` : "";
        setState({ kind: "error", message: `The API could not be reached${ref}.` });
      });
    return () => controller.abort();
  }, []);

  const pdpDown = state.kind === "loaded" && state.data.checks.policy_engine === "fail";

  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Overview</h1>
      <p className="mt-1 text-sm text-muted">
        What the gateway decided, and whether the platform can decide at all.
      </p>
      {current && <Metrics key={current.id} tenant={current} />}

      <section
        aria-labelledby="status-heading"
        className="mt-6 rounded-md border border-border bg-surface p-5"
      >
        <h2 id="status-heading" className="text-base font-semibold">
          System status
        </h2>
        <div className="mt-3" aria-live="polite">
          {state.kind === "loading" && (
            <div
              className="h-5 w-48 animate-pulse rounded-sm bg-surface-muted"
              role="status"
              aria-label="Checking system status"
            />
          )}
          {state.kind === "error" && <StatusBadge tone="danger" label={state.message} />}
          {state.kind === "loaded" && (
            <dl className="space-y-2 text-sm">
              {Object.entries(state.data.checks).map(([name, result]) => (
                <div key={name} className="flex items-center gap-3">
                  <dt className="w-32 text-muted">{CHECK_LABELS[name] ?? name}</dt>
                  <dd>
                    <StatusBadge
                      tone={result === "ok" ? "success" : "danger"}
                      label={result === "ok" ? "Available" : "Unavailable"}
                    />
                  </dd>
                </div>
              ))}
              <div className="pt-1 text-xs text-muted">
                Checked {formatTimestamp(state.checkedAt)}
              </div>
            </dl>
          )}
          {pdpDown && (
            <p className="mt-3 text-sm text-danger">
              The policy engine is unreachable. Every gateway call is being denied until it recovers
              (fail closed).
            </p>
          )}
        </div>
      </section>
    </>
  );
}
