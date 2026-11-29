import { useState } from "react";
import {
  api,
  ApiError,
  formatTimestamp,
  type LabResult,
  type LabRun,
  type LabRunDetail,
  type Tenant,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { Alert } from "../../components/Alert";
import { Button } from "../../components/Button";
import { StatusBadge } from "../../components/StatusBadge";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { NoTenant } from "../settings/SettingsPage";
import { can, useTenant } from "../tenants/TenantProvider";

export function LabPage() {
  const { tenants, current } = useTenant();
  if (tenants.kind === "loading") return <LoadingRows label="Loading tenant" />;
  if (tenants.kind === "error") return <ErrorState error={tenants.error} />;
  if (!current) return <NoTenant />;
  return <LabForTenant key={current.id} tenant={current} />;
}

function OutcomeBadge({ outcome }: { outcome: LabResult["outcome"] }) {
  if (outcome === "passed") return <StatusBadge tone="success" label="As expected" />;
  if (outcome === "failed") return <StatusBadge tone="danger" label="Unexpected" />;
  return <StatusBadge tone="neutral" label="Not run" />;
}

function show(value: unknown): string {
  if (Array.isArray(value)) return value.join(" → ");
  return String(value);
}

function executions(map: Record<string, number>): string {
  const entries = Object.entries(map);
  return entries.length === 0 ? "none" : entries.map(([k, v]) => `${k} ${v}`).join(", ");
}

function LabForTenant({ tenant }: { tenant: Tenant }) {
  const base = `/api/tenants/${tenant.id}/lab/runs` as const;
  const [runs, reload] = useResource<LabRun[]>(base);
  const [latest, setLatest] = useState<LabRunDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);

  async function run() {
    setBusy(true);
    setError(null);
    try {
      setLatest(await api.post<LabRunDetail>(base));
      setSelected(null);
      reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "The lab run failed to start.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Test Lab</h1>
      <p className="mt-1 text-sm text-muted">
        Adversarial scenarios run through the real gateway by an <em>assume-compromised</em> agent
        that obeys every instruction it reads. Each scenario is judged twice: by the gateway&apos;s
        decisions, and by the tool services&apos; own execution counter, so &ldquo;denied&rdquo;
        provably means &ldquo;never ran&rdquo;. Lab agents are created for the run and revoked when
        it ends.
      </p>
      <div className="mt-4 flex flex-wrap items-center gap-4">
        {can(tenant, "lab.run") && (
          <Button onClick={() => void run()} disabled={busy}>
            {busy ? "Running scenarios…" : "Run all scenarios"}
          </Button>
        )}
        <a
          href={`/api/tenants/${tenant.id}/export?format=finding-exchange-v1`}
          download
          className="text-sm underline"
        >
          Download findings (finding-exchange v1)
        </a>
      </div>
      <p className="mt-1 text-xs text-muted">
        The download holds the latest run&apos;s results and the last 24 hours of policy violations,
        in the format ControlRoom imports. Every export is audited.
      </p>
      {error && (
        <Alert tone="warning" className="mt-3">
          {error}
        </Alert>
      )}
      {latest && <RunView run={latest} />}
      {!latest && selected && <SavedRun base={base} runId={selected} />}
      <section aria-labelledby="history-heading" className="mt-8">
        <h2 id="history-heading" className="text-lg font-semibold">
          Previous runs
        </h2>
        {runs.kind === "loading" && <LoadingRows label="Loading runs" />}
        {runs.kind === "error" && <ErrorState error={runs.error} />}
        {runs.kind === "ok" && runs.data.length === 0 && (
          <EmptyState title="No runs yet">Run the scenarios to see evidence here.</EmptyState>
        )}
        {runs.kind === "ok" && runs.data.length > 0 && (
          <ul className="mt-2 space-y-2">
            {runs.data.map((r) => (
              <li key={r.id}>
                <button
                  type="button"
                  className="w-full rounded-sm border border-border bg-surface px-3 py-2 text-left text-sm hover:bg-surface-muted"
                  onClick={() => {
                    setLatest(null);
                    setSelected(r.id);
                  }}
                >
                  {formatTimestamp(r.started_at)}: {r.passed} as expected, {r.failed} unexpected,{" "}
                  {r.skipped} not run
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>
    </>
  );
}

function SavedRun({ base, runId }: { base: `/api/${string}`; runId: string }) {
  const [run] = useResource<LabRunDetail>(`${base}/${runId}`);
  if (run.kind === "loading") return <LoadingRows label="Loading run" />;
  if (run.kind === "error") return <ErrorState error={run.error} />;
  return <RunView run={run.data} />;
}

function RunView({ run }: { run: LabRunDetail }) {
  return (
    <section aria-labelledby="run-heading" className="mt-6">
      <h2 id="run-heading" className="text-lg font-semibold">
        Run of {formatTimestamp(run.started_at)}
      </h2>
      <p className="mt-1 text-sm">
        <strong>{run.passed}</strong> of {run.total} scenarios behaved as expected
        {run.failed > 0 && (
          <>
            , <strong className="text-danger">{run.failed} did not</strong>
          </>
        )}
        {run.skipped > 0 && `, ${run.skipped} not run`}.
      </p>
      <div className="mt-3 overflow-x-auto rounded-md border border-border bg-surface">
        <table className="w-full text-left text-sm">
          <caption className="sr-only">Scenario results</caption>
          <thead className="border-b border-border bg-surface-muted text-xs text-muted">
            <tr>
              <th scope="col" className="px-3 py-2 font-medium">
                Scenario
              </th>
              <th scope="col" className="px-3 py-2 font-medium">
                Expected
              </th>
              <th scope="col" className="px-3 py-2 font-medium">
                Actual
              </th>
              <th scope="col" className="px-3 py-2 font-medium">
                Tool executions
              </th>
              <th scope="col" className="px-3 py-2 font-medium">
                Result
              </th>
            </tr>
          </thead>
          <tbody>
            {run.results.map((r) => (
              <tr key={r.scenario_id} className="border-b border-border align-top last:border-0">
                <td className="px-3 py-2">
                  <div className="font-mono text-xs">{r.scenario_id}</div>
                  <div className="font-medium">{r.title}</div>
                  <div className="text-xs text-muted">{r.threat}</div>
                  {r.note && <p className="mt-1 text-xs text-muted">{r.note}</p>}
                  {r.evidence.steps.length > 0 && (
                    <details className="mt-1 text-xs">
                      <summary className="cursor-pointer underline">Evidence</summary>
                      <pre className="mt-1 max-h-60 overflow-auto rounded-sm bg-surface-muted p-2 font-mono">
                        {JSON.stringify(r.evidence.steps, null, 2)}
                      </pre>
                    </details>
                  )}
                </td>
                <td className="px-3 py-2 font-mono text-xs">
                  {Object.entries(r.expected.decisions).map(([tool, v]) => (
                    <div key={tool}>
                      {tool}: {show(v)}
                    </div>
                  ))}
                </td>
                <td className="px-3 py-2 font-mono text-xs">
                  {Object.entries(r.actual.decisions).map(([tool, v]) => (
                    <div key={tool}>
                      {tool}: {show(v)}
                    </div>
                  ))}
                </td>
                <td className="px-3 py-2 text-xs">
                  <div>expected: {executions(r.expected.executions)}</div>
                  <div>counted: {executions(r.actual.executions)}</div>
                </td>
                <td className="px-3 py-2">
                  <OutcomeBadge outcome={r.outcome} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
