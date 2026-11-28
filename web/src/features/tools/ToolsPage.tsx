import { useId, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router";
import {
  api,
  ApiError,
  RISK_TIERS,
  toolProblems,
  type Adapter,
  type RiskTier,
  type Tenant,
  type Tool,
  type ToolDetail,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { Alert } from "../../components/Alert";
import { Button } from "../../components/Button";
import { StatusBadge } from "../../components/StatusBadge";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { TextField } from "../../components/TextField";
import { ScopeList } from "../agents/badges";
import { splitList } from "../agents/AgentsPage";
import { NoTenant } from "../settings/SettingsPage";
import { can, useTenant } from "../tenants/TenantProvider";
import { RiskBadge } from "./RiskBadge";

export function ToolsPage() {
  const { tenants, current } = useTenant();
  if (tenants.kind === "loading") return <LoadingRows label="Loading tenant" />;
  if (tenants.kind === "error") return <ErrorState error={tenants.error} />;
  if (!current) return <NoTenant />;
  return <ToolsForTenant key={current.id} tenant={current} />;
}

function ToolsForTenant({ tenant }: { tenant: Tenant }) {
  const [tools, reload] = useResource<Tool[]>(`/api/tenants/${tenant.id}/tools`);
  const canManage = can(tenant, "tools.manage");
  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Tools</h1>
      <p className="mt-1 text-sm text-muted">
        Tools registered in {tenant.name}. Each tool wraps one adapter from a fixed catalogue; there
        is no shell, URL-fetch or custom-code tool. Every change creates a new version.
      </p>
      {canManage && <RegisterToolForm tenantId={tenant.id} onCreated={reload} />}
      <section aria-labelledby="tools-heading" className="mt-6">
        <h2 id="tools-heading" className="sr-only">
          Tool list
        </h2>
        {tools.kind === "loading" && <LoadingRows label="Loading tools" />}
        {tools.kind === "error" && <ErrorState error={tools.error} />}
        {tools.kind === "ok" && tools.data.length === 0 && (
          <EmptyState title="No tools registered">
            {canManage
              ? "Register a tool above from the adapter catalogue."
              : "Operators and admins can register tools."}
          </EmptyState>
        )}
        {tools.kind === "ok" && tools.data.length > 0 && (
          <div className="overflow-x-auto rounded-md border border-border bg-surface">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-border bg-surface-muted text-xs text-muted">
                <tr>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Tool
                  </th>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Risk
                  </th>
                  <th scope="col" className="px-4 py-2 font-medium">
                    State
                  </th>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Required scopes
                  </th>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Version
                  </th>
                </tr>
              </thead>
              <tbody>
                {tools.data.map((t) => (
                  <tr key={t.id} className="border-b border-border last:border-0">
                    <td className="px-4 py-3">
                      <Link to={`/tools/${t.id}`} className="font-mono font-medium underline">
                        {t.name}
                      </Link>
                      <div className="text-xs text-muted">Adapter: {t.current.adapter}</div>
                    </td>
                    <td className="px-4 py-3">
                      <RiskBadge tier={t.current.risk_tier} />
                    </td>
                    <td className="px-4 py-3">
                      {t.enabled ? (
                        <StatusBadge tone="success" label="Enabled" />
                      ) : (
                        <StatusBadge tone="neutral" label="Disabled" />
                      )}
                    </td>
                    <td className="px-4 py-3">
                      <ScopeList scopes={t.current.required_scopes} />
                    </td>
                    <td className="px-4 py-3">v{t.current.version}</td>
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

function RegisterToolForm({ tenantId, onCreated }: { tenantId: string; onCreated: () => void }) {
  const adapterId = useId();
  const riskId = useId();
  const navigate = useNavigate();
  const [adapters] = useResource<Adapter[]>(`/api/tenants/${tenantId}/tool-adapters`);
  const [adapterKey, setAdapterKey] = useState("");
  const [name, setName] = useState("");
  const [risk, setRisk] = useState<RiskTier | "">("");
  const [scopes, setScopes] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [problems, setProblems] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);

  if (adapters.kind !== "ok") return null;
  const adapter = adapters.data.find((a) => a.key === adapterKey) ?? null;
  const floor = adapter ? RISK_TIERS.indexOf(adapter.min_risk) : 0;

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!adapter) return;
    setBusy(true);
    setError(null);
    setProblems([]);
    try {
      const extra = splitList(scopes);
      const tool = await api.post<ToolDetail>(`/api/tenants/${tenantId}/tools`, {
        name: name.trim(),
        adapter: adapter.key,
        ...(risk ? { risk_tier: risk } : {}),
        ...(extra.length ? { required_scopes: [adapter.base_scope, ...extra] } : {}),
      });
      onCreated();
      void navigate(`/tools/${tool.id}`);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.detail);
        setProblems(toolProblems(err.data));
      } else {
        setError("Could not register the tool.");
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <form
      onSubmit={submit}
      aria-label="Register tool"
      className="mt-4 grid gap-3 rounded-md border border-border bg-surface p-4 sm:grid-cols-2"
    >
      <div>
        <label htmlFor={adapterId} className="block text-sm font-medium">
          Adapter <span className="text-muted">(required)</span>
        </label>
        <select
          id={adapterId}
          value={adapterKey}
          onChange={(e) => {
            setAdapterKey(e.target.value);
            setRisk("");
          }}
          className="mt-1 block w-full rounded-sm border border-border bg-surface px-2 py-2 text-sm"
        >
          <option value="">Choose an adapter…</option>
          {adapters.data.map((a) => (
            <option key={a.key} value={a.key}>
              {a.label}
            </option>
          ))}
        </select>
      </div>
      <TextField
        label="Tool name"
        value={name}
        onChange={setName}
        required
        maxLength={64}
        hint="Dotted lowercase, e.g. customer.lookup"
      />
      {adapter && (
        <>
          <p className="text-xs text-muted sm:col-span-2">
            {adapter.description} Resource: <code>{adapter.resource_type}</code>
            {adapter.resource_arg ? (
              <>
                {" "}
                from argument <code>{adapter.resource_arg}</code>
              </>
            ) : (
              " (the tenant)"
            )}
            . Base scope <code>{adapter.base_scope}</code> is always required.
          </p>
          <div>
            <label htmlFor={riskId} className="block text-sm font-medium">
              Risk tier
            </label>
            <select
              id={riskId}
              value={risk}
              onChange={(e) => setRisk(e.target.value as RiskTier | "")}
              className="mt-1 block w-full rounded-sm border border-border bg-surface px-2 py-2 text-sm"
            >
              <option value="">Adapter minimum ({adapter.min_risk})</option>
              {RISK_TIERS.slice(floor).map((tier) => (
                <option key={tier} value={tier}>
                  {tier}
                </option>
              ))}
            </select>
          </div>
          <TextField
            label="Additional required scopes"
            value={scopes}
            onChange={setScopes}
            hint="Optional, space or comma separated"
          />
        </>
      )}
      <div className="sm:col-span-2">
        <Button type="submit" disabled={busy || !adapter || !name.trim()}>
          {busy ? "Registering…" : "Register tool"}
        </Button>
      </div>
      {error && (
        <Alert tone="danger" className="sm:col-span-2">
          {error}
          {problems.length > 0 && (
            <ul className="mt-1 list-disc pl-5">
              {problems.map((p) => (
                <li key={p}>{p}</li>
              ))}
            </ul>
          )}
        </Alert>
      )}
    </form>
  );
}
