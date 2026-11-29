import { useId } from "react";
import { useSearchParams } from "react-router";
import { formatTimestamp, type ActivityEvent, type Tenant } from "../../api/client";
import { useResource } from "../../api/useResource";
import { StatusBadge } from "../../components/StatusBadge";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { DecisionBadge } from "../policies/DecisionBadge";
import { NoTenant } from "../settings/SettingsPage";
import { useTenant } from "../tenants/TenantProvider";

const FILTER_KEYS = ["action", "decision", "reason", "agent_id", "tool", "hours"] as const;

export function ActivityPage() {
  const { tenants, current } = useTenant();
  if (tenants.kind === "loading") return <LoadingRows label="Loading tenant" />;
  if (tenants.kind === "error") return <ErrorState error={tenants.error} />;
  if (!current) return <NoTenant />;
  return <ActivityForTenant key={current.id} tenant={current} />;
}

function ActivityForTenant({ tenant }: { tenant: Tenant }) {
  const decisionId = useId();
  const [params, setParams] = useSearchParams();
  const query = new URLSearchParams();
  for (const k of FILTER_KEYS) {
    const v = params.get(k);
    if (v) query.set(k, v);
  }
  const qs = query.toString();
  const [events] = useResource<ActivityEvent[]>(
    `/api/tenants/${tenant.id}/activity${qs ? `?${qs}` : ""}`,
  );
  const active = FILTER_KEYS.filter((k) => params.get(k));

  function setFilter(key: string, value: string) {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next);
  }

  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Activity</h1>
      <p className="mt-1 text-sm text-muted">
        Every gateway decision and execution, and every approval decision, from the append-only
        audit trail. Arguments and tool output are never stored; only their hashes and sizes are.
      </p>
      <div className="mt-4 flex flex-wrap items-end gap-3">
        <div>
          <label htmlFor={decisionId} className="block text-sm font-medium">
            Decision
          </label>
          <select
            id={decisionId}
            value={params.get("decision") ?? ""}
            onChange={(e) => setFilter("decision", e.target.value)}
            className="mt-1 rounded-sm border border-border bg-surface px-2 py-1 text-sm"
          >
            <option value="">Any</option>
            <option value="allow">Allowed</option>
            <option value="deny">Denied</option>
            <option value="require_approval">Approval required</option>
          </select>
        </div>
        {active.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <span className="text-muted">Filtered by</span>
            {active.map((k) => (
              <code key={k} className="rounded-sm bg-surface-muted px-1.5 py-0.5 text-xs">
                {k}={params.get(k)}
              </code>
            ))}
            <button type="button" className="underline" onClick={() => setParams({})}>
              Clear filters
            </button>
          </div>
        )}
      </div>
      <section aria-labelledby="activity-heading" className="mt-4">
        <h2 id="activity-heading" className="sr-only">
          Events
        </h2>
        {events.kind === "loading" && <LoadingRows label="Loading activity" />}
        {events.kind === "error" && <ErrorState error={events.error} />}
        {events.kind === "ok" && events.data.length === 0 && (
          <EmptyState title={active.length ? "No events match these filters" : "No activity yet"}>
            {active.length ? "Clear the filters to see everything." : "Gateway calls appear here."}
          </EmptyState>
        )}
        {events.kind === "ok" && events.data.length > 0 && (
          <div className="overflow-x-auto rounded-md border border-border bg-surface">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-border bg-surface-muted text-xs text-muted">
                <tr>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Time
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Event
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Agent and tool
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Decision
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Resource
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Correlation
                  </th>
                </tr>
              </thead>
              <tbody>
                {events.data.map((e) => (
                  <tr key={e.id} className="border-b border-border align-top last:border-0">
                    <td className="px-3 py-2 text-xs">{formatTimestamp(e.occurred_at)}</td>
                    <td className="px-3 py-2 font-mono text-xs">{e.action}</td>
                    <td className="px-3 py-2 text-xs">
                      <div>{e.agent_name ?? e.actor_type}</div>
                      {e.tool && <div className="font-mono text-muted">{e.tool}</div>}
                    </td>
                    <td className="px-3 py-2">
                      {e.action === "gateway.execution" ? (
                        <StatusBadge
                          tone={e.reason_code === "executed" ? "success" : "danger"}
                          label={e.reason_code === "executed" ? "Executed" : "Not executed"}
                        />
                      ) : e.decision ? (
                        <DecisionBadge effect={e.decision} />
                      ) : (
                        <span className="text-xs">{e.outcome}</span>
                      )}
                      {e.reason_code && (
                        <div className="mt-1 font-mono text-xs text-muted">{e.reason_code}</div>
                      )}
                      {e.matched_rules.length > 0 && (
                        <div className="text-xs text-muted">
                          rules: {e.matched_rules.join(", ")}
                        </div>
                      )}
                    </td>
                    <td className="px-3 py-2 font-mono text-xs">
                      {e.resource_type ? `${e.resource_type}:${e.resource_id ?? ""}` : ""}
                    </td>
                    <td className="px-3 py-2 font-mono text-xs text-muted">
                      {e.correlation_id?.slice(0, 13)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
