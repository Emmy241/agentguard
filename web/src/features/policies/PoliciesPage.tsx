import { useId, useState, type FormEvent } from "react";
import {
  api,
  ApiError,
  formatTimestamp,
  type Agent,
  type PolicyVersion,
  type SimulationRow,
  type Tenant,
  type Tool,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { Alert } from "../../components/Alert";
import { Button } from "../../components/Button";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { StatusBadge } from "../../components/StatusBadge";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { TextField } from "../../components/TextField";
import { NoTenant } from "../settings/SettingsPage";
import { can, useTenant } from "../tenants/TenantProvider";
import { DecisionBadge } from "./DecisionBadge";

const EMPTY_DOCUMENT = { rules: [] };

export function PoliciesPage() {
  const { tenants, current } = useTenant();
  if (tenants.kind === "loading") return <LoadingRows label="Loading tenant" />;
  if (tenants.kind === "error") return <ErrorState error={tenants.error} />;
  if (!current) return <NoTenant />;
  return <PoliciesForTenant key={current.id} tenant={current} />;
}

function PoliciesForTenant({ tenant }: { tenant: Tenant }) {
  const base = `/api/tenants/${tenant.id}/policies` as const;
  const [versions, reload] = useResource<PolicyVersion[]>(base);
  const [selected, setSelected] = useState<string | null>(null);
  const canEdit = can(tenant, "policies.edit");

  if (versions.kind === "loading") return <LoadingRows label="Loading policies" />;
  if (versions.kind === "error") return <ErrorState error={versions.error} />;
  const active = versions.data.find((v) => v.status === "active") ?? null;
  const shown = versions.data.find((v) => v.id === selected) ?? versions.data[0] ?? null;

  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Policies</h1>
      <p className="mt-1 text-sm text-muted">
        Rules for {tenant.name}, evaluated by the policy engine on every gateway call. Fixed
        invariants always apply first: an active agent, an enabled tool and resource in this tenant,
        and the required scopes. High-risk tools always need approval. Anything no rule allows is
        denied.
      </p>
      {!active && (
        <Alert tone="warning" className="mt-4">
          No active policy: every gateway call in this tenant is denied.
        </Alert>
      )}

      <section aria-labelledby="versions-heading" className="mt-6">
        <h2 id="versions-heading" className="text-lg font-semibold">
          Versions
        </h2>
        {versions.data.length === 0 ? (
          <EmptyState title="No policy versions yet" />
        ) : (
          <ul className="mt-2 flex flex-wrap gap-2">
            {versions.data.map((v) => (
              <li key={v.id}>
                <button
                  type="button"
                  onClick={() => setSelected(v.id)}
                  aria-pressed={shown?.id === v.id}
                  className={`flex items-center gap-2 rounded-sm border px-3 py-1.5 text-sm ${shown?.id === v.id ? "border-ink bg-surface" : "border-border bg-surface-muted"}`}
                >
                  v{v.version}
                  <PolicyStatusBadge status={v.status} />
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      {shown && (
        <VersionView
          // Sibling keys must differ: the shown version is often the active one, whose id
          // also keys the draft form. Duplicate keys left stale panels in the DOM.
          key={`version-${shown.id}`}
          tenant={tenant}
          version={shown}
          onChanged={() => {
            setSelected(null);
            reload();
          }}
        />
      )}

      {canEdit && (
        <DraftForm
          key={`draft-from-${active?.id ?? "none"}`}
          endpoint={base}
          initial={active?.document ?? EMPTY_DOCUMENT}
          onCreated={(v) => {
            setSelected(v.id);
            reload();
          }}
        />
      )}
    </>
  );
}

function PolicyStatusBadge({ status }: { status: PolicyVersion["status"] }) {
  if (status === "active") return <StatusBadge tone="success" label="Active" />;
  if (status === "draft") return <StatusBadge tone="warning" label="Draft" />;
  return <StatusBadge tone="neutral" label="Retired" />;
}

function VersionView({
  tenant,
  version,
  onChanged,
}: {
  tenant: Tenant;
  version: PolicyVersion;
  onChanged: () => void;
}) {
  const [confirming, setConfirming] = useState(false);
  const [typed, setTyped] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const canActivate = can(tenant, "policies.activate") && version.status === "draft";
  const expected = `v${version.version}`;

  async function activate() {
    setBusy(true);
    setError(null);
    try {
      await api.post(`/api/tenants/${tenant.id}/policies/${version.id}/activate`, {
        confirm: typed,
      });
      setConfirming(false);
      onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Could not activate the policy.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section
      aria-labelledby="version-heading"
      className="mt-4 rounded-md border border-border bg-surface p-5"
    >
      <div className="flex flex-wrap items-center gap-3">
        <h2 id="version-heading" className="text-base font-semibold">
          Version {version.version}
        </h2>
        <PolicyStatusBadge status={version.status} />
        <code className="font-mono text-xs text-muted">{version.sha256.slice(0, 16)}</code>
      </div>
      <p className="mt-1 text-xs text-muted">
        Created {formatTimestamp(version.created_at)}
        {version.activated_at && ` · activated ${formatTimestamp(version.activated_at)}`}
        {version.note && ` · ${version.note}`}
      </p>
      <pre className="mt-3 max-h-96 overflow-auto rounded-sm border border-border bg-surface-muted p-3 font-mono text-xs">
        {JSON.stringify(version.document, null, 2)}
      </pre>
      {error && (
        <Alert tone="danger" className="mt-3">
          {error}
        </Alert>
      )}
      {version.status === "draft" && can(tenant, "policies.edit") && (
        <Simulator tenant={tenant} version={version} />
      )}
      {canActivate && (
        <Button className="mt-4" onClick={() => setConfirming(true)}>
          Activate v{version.version}…
        </Button>
      )}
      <ConfirmDialog
        open={confirming}
        title={`Activate policy v${version.version}?`}
        confirmLabel="Activate"
        busy={busy}
        confirmDisabled={typed.trim() !== expected}
        onCancel={() => setConfirming(false)}
        onConfirm={() => void activate()}
      >
        <p>
          From the next gateway call, every decision in {tenant.name} uses this version. The current
          active version is retired. Run a simulation first to see what changes. This is recorded in
          the audit trail.
        </p>
        <div className="mt-3">
          <TextField label={`Type ${expected} to confirm`} value={typed} onChange={setTyped} />
        </div>
      </ConfirmDialog>
    </section>
  );
}

function Simulator({ tenant, version }: { tenant: Tenant; version: PolicyVersion }) {
  const agentId = useId();
  const toolId = useId();
  const [agents] = useResource<Agent[]>(`/api/tenants/${tenant.id}/agents`);
  const [tools] = useResource<Tool[]>(`/api/tenants/${tenant.id}/tools`);
  const [agent, setAgent] = useState("");
  const [tool, setTool] = useState("");
  const [args, setArgs] = useState("{}");
  const [rows, setRows] = useState<SimulationRow[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (agents.kind !== "ok" || tools.kind !== "ok") return null;

  async function run(event: FormEvent) {
    event.preventDefault();
    setError(null);
    let parsed: unknown;
    try {
      parsed = JSON.parse(args);
    } catch {
      setError("Arguments must be a JSON object.");
      return;
    }
    setBusy(true);
    try {
      const requests =
        agent && tool
          ? [{ agent, tool, arguments: parsed }]
          : // No selection: every agent against every tool, with these arguments.
            (agents.kind === "ok" ? agents.data : []).flatMap((a) =>
              (tools.kind === "ok" ? tools.data : []).map((t) => ({
                agent: a.name,
                tool: t.name,
                arguments: parsed,
              })),
            );
      setRows(
        await api.post<SimulationRow[]>(
          `/api/tenants/${tenant.id}/policies/${version.id}/simulate`,
          { requests: requests.slice(0, 50) },
        ),
      );
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Simulation failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={run} aria-label="Simulate" className="mt-4 border-t border-border pt-4">
      <h3 className="text-sm font-semibold">Simulate (dry run)</h3>
      <p className="mt-1 text-xs text-muted">
        Compares this draft with the active version using the real decision engine. Nothing is
        executed.
      </p>
      <div className="mt-3 grid gap-3 sm:grid-cols-3">
        <div>
          <label htmlFor={agentId} className="block text-sm font-medium">
            Agent
          </label>
          <select
            id={agentId}
            value={agent}
            onChange={(e) => setAgent(e.target.value)}
            className="mt-1 block w-full rounded-sm border border-border bg-surface px-2 py-2 text-sm"
          >
            <option value="">All agents</option>
            {agents.data.map((a) => (
              <option key={a.id} value={a.name}>
                {a.name}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor={toolId} className="block text-sm font-medium">
            Tool
          </label>
          <select
            id={toolId}
            value={tool}
            onChange={(e) => setTool(e.target.value)}
            className="mt-1 block w-full rounded-sm border border-border bg-surface px-2 py-2 text-sm"
          >
            <option value="">All tools</option>
            {tools.data.map((t) => (
              <option key={t.id} value={t.name}>
                {t.name}
              </option>
            ))}
          </select>
        </div>
        <TextField label="Arguments (JSON)" value={args} onChange={setArgs} />
      </div>
      <Button type="submit" variant="secondary" className="mt-3" disabled={busy}>
        {busy ? "Simulating…" : "Run simulation"}
      </Button>
      {error && (
        <Alert tone="danger" className="mt-3">
          {error}
        </Alert>
      )}
      {rows && (
        <div className="mt-3 overflow-x-auto rounded-md border border-border">
          <table className="w-full text-left text-sm">
            <caption className="sr-only">Simulation results</caption>
            <thead className="border-b border-border bg-surface-muted text-xs text-muted">
              <tr>
                <th scope="col" className="px-3 py-2 font-medium">
                  Agent
                </th>
                <th scope="col" className="px-3 py-2 font-medium">
                  Tool
                </th>
                <th scope="col" className="px-3 py-2 font-medium">
                  Active
                </th>
                <th scope="col" className="px-3 py-2 font-medium">
                  This draft
                </th>
                <th scope="col" className="px-3 py-2 font-medium">
                  Change
                </th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r, i) => (
                <tr key={i} className="border-b border-border last:border-0">
                  <td className="px-3 py-2 font-mono text-xs">{r.agent}</td>
                  <td className="px-3 py-2 font-mono text-xs">{r.tool}</td>
                  <td className="px-3 py-2">
                    {r.active ? <DecisionBadge effect={r.active.effect} /> : "No active policy"}
                  </td>
                  <td className="px-3 py-2">
                    <DecisionBadge effect={r.draft.effect} />
                    <div className="text-xs text-muted">{r.draft.reasons.join(", ")}</div>
                  </td>
                  <td className="px-3 py-2 text-xs font-medium">
                    {r.changed ? "Changes" : "Same"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </form>
  );
}

function DraftForm({
  endpoint,
  initial,
  onCreated,
}: {
  endpoint: `/api/${string}`;
  initial: PolicyVersion["document"];
  onCreated: (v: PolicyVersion) => void;
}) {
  const docId = useId();
  const [text, setText] = useState(JSON.stringify(initial, null, 2));
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    let document: unknown;
    try {
      document = JSON.parse(text);
    } catch {
      setError("The policy is not valid JSON.");
      return;
    }
    setBusy(true);
    try {
      onCreated(await api.post<PolicyVersion>(endpoint, { document, note }));
    } catch (err) {
      setError(
        err instanceof ApiError && err.status === 422
          ? "The policy was rejected: check rule IDs, effects, tool names and condition attributes."
          : err instanceof ApiError
            ? err.detail
            : "Could not save the draft.",
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <form
      onSubmit={submit}
      aria-label="New draft"
      className="mt-8 space-y-3 rounded-md border border-border bg-surface p-4"
    >
      <h2 className="text-base font-semibold">Create a draft</h2>
      <div>
        <label htmlFor={docId} className="block text-sm font-medium">
          Policy document (JSON)
        </label>
        <textarea
          id={docId}
          value={text}
          onChange={(e) => setText(e.target.value)}
          rows={14}
          spellCheck={false}
          className="mt-1 block w-full rounded-sm border border-border bg-surface p-2 font-mono text-xs"
        />
        <p className="mt-1 text-xs text-muted">
          Effects: allow, require_approval, deny. Conditions use agent.environment, agent.labels,
          tool.risk_tier, tool.action, derived.recipient_domain, resource.attributes.*, args.* with
          eq, neq, in, not_in, lte, gte or contains.
        </p>
      </div>
      <TextField label="Note" value={note} onChange={setNote} maxLength={200} />
      <Button type="submit" disabled={busy}>
        {busy ? "Saving…" : "Save draft"}
      </Button>
      {error && <Alert tone="danger">{error}</Alert>}
    </form>
  );
}
