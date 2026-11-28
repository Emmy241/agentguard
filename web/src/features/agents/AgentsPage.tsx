import { useId, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router";
import {
  api,
  ApiError,
  formatTimestamp,
  type Agent,
  type AgentDetail,
  type AgentEnvironment,
  type Tenant,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { Alert } from "../../components/Alert";
import { Button } from "../../components/Button";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { TextField } from "../../components/TextField";
import { NoTenant } from "../settings/SettingsPage";
import { can, useTenant } from "../tenants/TenantProvider";
import { AgentStatusBadge, ScopeList } from "./badges";

const ENVIRONMENTS: AgentEnvironment[] = ["development", "staging", "production"];

export function splitList(value: string): string[] {
  return value
    .split(/[\s,]+/)
    .map((v) => v.trim())
    .filter(Boolean);
}

export function AgentsPage() {
  const { tenants, current } = useTenant();
  if (tenants.kind === "loading") return <LoadingRows label="Loading tenant" />;
  if (tenants.kind === "error") return <ErrorState error={tenants.error} />;
  if (!current) return <NoTenant />;
  return <AgentsForTenant key={current.id} tenant={current} />;
}

function AgentsForTenant({ tenant }: { tenant: Tenant }) {
  const [agents, reload] = useResource<Agent[]>(`/api/tenants/${tenant.id}/agents`);
  const canManage = can(tenant, "agents.manage");
  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Agents</h1>
      <p className="mt-1 text-sm text-muted">
        Registered agent identities in {tenant.name}. An agent can only call the gateway with a
        credential issued here, and only within its own tenant.
      </p>
      {canManage && <CreateAgentForm tenantId={tenant.id} onCreated={reload} />}
      <section aria-labelledby="agents-heading" className="mt-6">
        <h2 id="agents-heading" className="sr-only">
          Agent list
        </h2>
        {agents.kind === "loading" && <LoadingRows label="Loading agents" />}
        {agents.kind === "error" && <ErrorState error={agents.error} />}
        {agents.kind === "ok" && agents.data.length === 0 && (
          <EmptyState title="No agents yet">
            {canManage
              ? "Register an agent above, then issue it a credential."
              : "Operators and admins can register agents."}
          </EmptyState>
        )}
        {agents.kind === "ok" && agents.data.length > 0 && (
          <div className="overflow-x-auto rounded-md border border-border bg-surface">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-border bg-surface-muted text-xs text-muted">
                <tr>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Agent
                  </th>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Status
                  </th>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Environment
                  </th>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Scopes
                  </th>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Active credentials
                  </th>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Registered
                  </th>
                </tr>
              </thead>
              <tbody>
                {agents.data.map((a) => (
                  <tr key={a.id} className="border-b border-border last:border-0">
                    <td className="px-4 py-3">
                      <Link to={`/agents/${a.id}`} className="font-medium underline">
                        {a.name}
                      </Link>
                      <div className="text-xs text-muted">
                        Owner: {a.owner_display_name ?? "none"}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <AgentStatusBadge status={a.status} />
                    </td>
                    <td className="px-4 py-3 capitalize">{a.environment}</td>
                    <td className="px-4 py-3">
                      <ScopeList scopes={a.granted_scopes} />
                    </td>
                    <td className="px-4 py-3">{a.active_credentials}</td>
                    <td className="px-4 py-3 text-xs text-muted">
                      {formatTimestamp(a.created_at)}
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

function CreateAgentForm({ tenantId, onCreated }: { tenantId: string; onCreated: () => void }) {
  const envId = useId();
  const navigate = useNavigate();
  const [name, setName] = useState("");
  const [environment, setEnvironment] = useState<AgentEnvironment>("development");
  const [scopes, setScopes] = useState("");
  const [labels, setLabels] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const agent = await api.post<AgentDetail>(`/api/tenants/${tenantId}/agents`, {
        name: name.trim(),
        environment,
        granted_scopes: splitList(scopes),
        labels: splitList(labels),
      });
      onCreated();
      void navigate(`/agents/${agent.id}`);
    } catch (err) {
      setError(
        err instanceof ApiError && err.status === 422
          ? "Check the fields: names are lowercase with hyphens; scopes look like customers:read."
          : err instanceof ApiError
            ? err.detail
            : "Could not register the agent.",
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <form
      onSubmit={submit}
      aria-label="Register agent"
      className="mt-4 grid gap-3 rounded-md border border-border bg-surface p-4 sm:grid-cols-2"
    >
      <TextField
        label="Name"
        value={name}
        onChange={setName}
        required
        maxLength={64}
        hint="Lowercase letters, digits and hyphens, e.g. support-bot"
      />
      <div>
        <label htmlFor={envId} className="block text-sm font-medium">
          Environment
        </label>
        <select
          id={envId}
          value={environment}
          onChange={(e) => setEnvironment(e.target.value as AgentEnvironment)}
          className="mt-1 block w-full rounded-sm border border-border bg-surface px-2 py-2 text-sm capitalize"
        >
          {ENVIRONMENTS.map((env) => (
            <option key={env} value={env}>
              {env}
            </option>
          ))}
        </select>
      </div>
      <TextField
        label="Granted scopes"
        value={scopes}
        onChange={setScopes}
        hint="Space or comma separated, e.g. customers:read email:send"
      />
      <TextField label="Labels" value={labels} onChange={setLabels} hint="Optional, e.g. support" />
      <div className="sm:col-span-2">
        <Button type="submit" disabled={busy || !name.trim()}>
          {busy ? "Registering…" : "Register agent"}
        </Button>
      </div>
      {error && (
        <Alert tone="danger" className="sm:col-span-2">
          {error}
        </Alert>
      )}
    </form>
  );
}
