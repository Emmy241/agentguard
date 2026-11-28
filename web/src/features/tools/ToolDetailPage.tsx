import { useId, useState, type FormEvent } from "react";
import { Link, useParams } from "react-router";
import {
  api,
  ApiError,
  formatTimestamp,
  RISK_TIERS,
  toolProblems,
  type RiskTier,
  type Tenant,
  type ToolDetail,
  type ToolVersion,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { Alert } from "../../components/Alert";
import { Button } from "../../components/Button";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { StatusBadge } from "../../components/StatusBadge";
import { ErrorState, LoadingRows } from "../../components/States";
import { TextField } from "../../components/TextField";
import { ScopeList } from "../agents/badges";
import { NoTenant } from "../settings/SettingsPage";
import { can, useTenant } from "../tenants/TenantProvider";
import { RiskBadge } from "./RiskBadge";

export function ToolDetailPage() {
  const { tenants, current } = useTenant();
  const { toolId = "" } = useParams();
  if (tenants.kind === "loading") return <LoadingRows label="Loading tenant" />;
  if (tenants.kind === "error") return <ErrorState error={tenants.error} />;
  if (!current) return <NoTenant />;
  return <ToolDetailView key={`${current.id}-${toolId}`} tenant={current} toolId={toolId} />;
}

function ToolDetailView({ tenant, toolId }: { tenant: Tenant; toolId: string }) {
  const base = `/api/tenants/${tenant.id}/tools/${encodeURIComponent(toolId)}` as const;
  const [tool, reload] = useResource<ToolDetail>(base);
  const [confirmDisable, setConfirmDisable] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const canManage = can(tenant, "tools.manage");

  if (tool.kind === "loading") return <LoadingRows label="Loading tool" />;
  if (tool.kind === "error") return <ErrorState error={tool.error} />;
  const t = tool.data;
  const v = t.current;

  async function toggle(enable: boolean) {
    setBusy(true);
    setError(null);
    try {
      await api.post(`${base}/${enable ? "enable" : "disable"}`);
      setConfirmDisable(false);
      reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Could not change the tool state.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <p className="text-sm">
        <Link to="/tools" className="underline">
          Tools
        </Link>
      </p>
      <div className="mt-1 flex flex-wrap items-center gap-3">
        <h1 className="font-mono text-2xl font-semibold tracking-tight sm:text-3xl">{t.name}</h1>
        <RiskBadge tier={v.risk_tier} />
        {t.enabled ? (
          <StatusBadge tone="success" label="Enabled" />
        ) : (
          <StatusBadge tone="neutral" label="Disabled" />
        )}
      </div>
      {error && (
        <Alert tone="danger" className="mt-3">
          {error}
        </Alert>
      )}
      {canManage && (
        <div className="mt-4">
          {t.enabled ? (
            <Button variant="secondary" onClick={() => setConfirmDisable(true)}>
              Disable…
            </Button>
          ) : (
            <Button variant="secondary" onClick={() => void toggle(true)} disabled={busy}>
              Enable
            </Button>
          )}
        </div>
      )}

      <section
        aria-labelledby="definition-heading"
        className="mt-6 rounded-md border border-border bg-surface p-5"
      >
        <h2 id="definition-heading" className="text-base font-semibold">
          Current definition (v{v.version})
        </h2>
        <dl className="mt-3 grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[11rem_1fr]">
          <dt className="text-muted">Adapter</dt>
          <dd>
            <code className="font-mono text-xs">{v.adapter}</code> ({v.action})
          </dd>
          <dt className="text-muted">Resource</dt>
          <dd>
            <code className="font-mono text-xs">{v.resource_type}</code>
            {v.resource_arg ? (
              <>
                {" "}
                from argument <code className="font-mono text-xs">{v.resource_arg}</code>
              </>
            ) : (
              " (the tenant itself)"
            )}{" "}
            <span className="text-xs text-muted">· fixed by the adapter</span>
          </dd>
          <dt className="text-muted">Required scopes</dt>
          <dd>
            <ScopeList scopes={v.required_scopes} />
          </dd>
          <dt className="text-muted">Timeout</dt>
          <dd>{v.timeout_ms} ms</dd>
          <dt className="text-muted">Rate limit</dt>
          <dd>{v.rate_limit_per_min} calls per minute per agent</dd>
          <dt className="text-muted">Description</dt>
          <dd>{v.description || "None"}</dd>
          <dt className="text-muted">Schema hash</dt>
          <dd>
            <code className="break-all font-mono text-xs">{v.schema_sha256}</code>
          </dd>
        </dl>
        <h3 className="mt-4 text-sm font-semibold">Input schema</h3>
        <pre className="mt-2 max-h-80 overflow-auto rounded-sm border border-border bg-surface-muted p-3 font-mono text-xs">
          {JSON.stringify(v.input_schema, null, 2)}
        </pre>
      </section>

      {canManage && <NewVersionForm key={v.id} endpoint={base} current={v} onSaved={reload} />}

      <section aria-labelledby="history-heading" className="mt-8">
        <h2 id="history-heading" className="text-lg font-semibold">
          Version history
        </h2>
        <p className="mt-1 text-xs text-muted">
          Versions are immutable. Approvals (from M5) are bound to an exact version.
        </p>
        <ol className="mt-3 space-y-2">
          {t.versions.map((ver) => (
            <li
              key={ver.id}
              className="rounded-sm border border-border bg-surface px-3 py-2 text-sm"
            >
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                <span className="font-medium">v{ver.version}</span>
                <RiskBadge tier={ver.risk_tier} />
                <code className="font-mono text-xs text-muted">
                  {ver.schema_sha256.slice(0, 12)}
                </code>
                <time dateTime={ver.created_at} className="text-xs text-muted">
                  {formatTimestamp(ver.created_at)}
                </time>
                {ver.id === v.id && <span className="text-xs font-medium">Current</span>}
              </div>
              {ver.change_note && <p className="mt-1 text-xs text-muted">{ver.change_note}</p>}
            </li>
          ))}
        </ol>
      </section>

      <ConfirmDialog
        open={confirmDisable}
        title={`Disable ${t.name}?`}
        confirmLabel="Disable tool"
        busy={busy}
        onCancel={() => setConfirmDisable(false)}
        onConfirm={() => void toggle(false)}
      >
        Agents in {tenant.name} will be denied this tool (from M4) until it is enabled again. This
        is recorded in the audit trail.
      </ConfirmDialog>
    </>
  );
}

function NewVersionForm({
  endpoint,
  current,
  onSaved,
}: {
  endpoint: `/api/${string}`;
  current: ToolVersion;
  onSaved: () => void;
}) {
  const riskId = useId();
  const schemaId = useId();
  const [risk, setRisk] = useState<RiskTier>(current.risk_tier);
  const [schema, setSchema] = useState(JSON.stringify(current.input_schema, null, 2));
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [problems, setProblems] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    setProblems([]);
    let parsed: unknown;
    try {
      parsed = JSON.parse(schema);
    } catch {
      setError("The input schema is not valid JSON.");
      return;
    }
    setBusy(true);
    try {
      await api.patch(endpoint, { risk_tier: risk, input_schema: parsed, change_note: note });
      onSaved();
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.detail);
        setProblems(toolProblems(err.data));
      } else {
        setError("Could not save a new version.");
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <form
      onSubmit={submit}
      aria-label="New version"
      className="mt-6 space-y-3 rounded-md border border-border bg-surface p-4"
    >
      <h2 className="text-base font-semibold">Create a new version</h2>
      <div>
        <label htmlFor={riskId} className="block text-sm font-medium">
          Risk tier
        </label>
        <select
          id={riskId}
          value={risk}
          onChange={(e) => setRisk(e.target.value as RiskTier)}
          className="mt-1 rounded-sm border border-border bg-surface px-2 py-2 text-sm"
        >
          {RISK_TIERS.map((tier) => (
            <option key={tier} value={tier}>
              {tier}
            </option>
          ))}
        </select>
      </div>
      <div>
        <label htmlFor={schemaId} className="block text-sm font-medium">
          Input schema (JSON)
        </label>
        <textarea
          id={schemaId}
          value={schema}
          onChange={(e) => setSchema(e.target.value)}
          rows={10}
          spellCheck={false}
          className="mt-1 block w-full rounded-sm border border-border bg-surface p-2 font-mono text-xs"
        />
        <p className="mt-1 text-xs text-muted">
          Checked server-side as untrusted metadata: flat fields the adapter forwards,
          additionalProperties false, bounded strings, no $ref, no risky regex.
        </p>
      </div>
      <TextField label="Change note" value={note} onChange={setNote} maxLength={200} />
      <Button type="submit" disabled={busy}>
        {busy ? "Saving…" : "Save as new version"}
      </Button>
      {error && (
        <Alert tone="danger">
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
