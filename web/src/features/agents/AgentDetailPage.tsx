import { useState, type FormEvent } from "react";
import { Link, useParams } from "react-router";
import {
  api,
  ApiError,
  formatTimestamp,
  type AgentDetail,
  type Credential,
  type CredentialMinted,
  type Tenant,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { Alert } from "../../components/Alert";
import { Button } from "../../components/Button";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { TextField } from "../../components/TextField";
import { NoTenant } from "../settings/SettingsPage";
import { can, useTenant } from "../tenants/TenantProvider";
import { AgentStatusBadge, CredentialStateBadge, ScopeList } from "./badges";
import { DestructiveDialog } from "./DestructiveDialog";

type Pending =
  { kind: "suspend" } | { kind: "revoke" } | { kind: "credential"; credential: Credential } | null;

export function AgentDetailPage() {
  const { tenants, current } = useTenant();
  const { agentId = "" } = useParams();
  if (tenants.kind === "loading") return <LoadingRows label="Loading tenant" />;
  if (tenants.kind === "error") return <ErrorState error={tenants.error} />;
  if (!current) return <NoTenant />;
  return <AgentDetailView key={`${current.id}-${agentId}`} tenant={current} agentId={agentId} />;
}

function AgentDetailView({ tenant, agentId }: { tenant: Tenant; agentId: string }) {
  const base = `/api/tenants/${tenant.id}/agents/${encodeURIComponent(agentId)}` as const;
  const [agent, reload] = useResource<AgentDetail>(base);
  const [pending, setPending] = useState<Pending>(null);
  const [minted, setMinted] = useState<CredentialMinted | null>(null);
  const [error, setError] = useState<string | null>(null);
  const canManage = can(tenant, "agents.manage");

  if (agent.kind === "loading") return <LoadingRows label="Loading agent" />;
  if (agent.kind === "error") return <ErrorState error={agent.error} />;
  const a = agent.data;
  const live = a.status !== "revoked";

  async function resume() {
    setError(null);
    try {
      await api.post(`${base}/resume`);
      reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Could not resume the agent.");
    }
  }

  function finish() {
    setPending(null);
    reload();
  }

  return (
    <>
      <p className="text-sm">
        <Link to="/agents" className="underline">
          Agents
        </Link>
      </p>
      <div className="mt-1 flex flex-wrap items-center gap-3">
        <h1 className="font-mono text-2xl font-semibold tracking-tight sm:text-3xl">{a.name}</h1>
        <AgentStatusBadge status={a.status} />
      </div>
      {a.status_reason && (
        <p className="mt-1 text-sm text-muted">
          Reason: {a.status_reason}
          {a.status_changed_at && ` · ${formatTimestamp(a.status_changed_at)}`}
        </p>
      )}
      {error && (
        <Alert tone="danger" className="mt-3">
          {error}
        </Alert>
      )}
      {canManage && live && (
        <div className="mt-4 flex flex-wrap gap-2">
          {a.status === "active" && (
            <Button variant="secondary" onClick={() => setPending({ kind: "suspend" })}>
              Suspend…
            </Button>
          )}
          {a.status === "suspended" && (
            <Button variant="secondary" onClick={() => void resume()}>
              Resume
            </Button>
          )}
          <Button variant="danger" onClick={() => setPending({ kind: "revoke" })}>
            Revoke agent…
          </Button>
        </div>
      )}

      <section
        aria-labelledby="identity-heading"
        className="mt-6 rounded-md border border-border bg-surface p-5"
      >
        <h2 id="identity-heading" className="text-base font-semibold">
          Identity
        </h2>
        <dl className="mt-3 grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[10rem_1fr]">
          <dt className="text-muted">Agent ID</dt>
          <dd>
            <code className="font-mono text-xs">{a.id}</code>
          </dd>
          <dt className="text-muted">Tenant</dt>
          <dd>{tenant.name}</dd>
          <dt className="text-muted">Environment</dt>
          <dd className="capitalize">{a.environment}</dd>
          <dt className="text-muted">Owner</dt>
          <dd>{a.owner_display_name ?? "None"}</dd>
          <dt className="text-muted">Granted scopes</dt>
          <dd>
            <ScopeList scopes={a.granted_scopes} />
          </dd>
          <dt className="text-muted">Labels</dt>
          <dd>{a.labels.length ? a.labels.join(", ") : "None"}</dd>
          <dt className="text-muted">Registered</dt>
          <dd>{formatTimestamp(a.created_at)}</dd>
        </dl>
        <p className="mt-3 text-xs text-muted">
          Scopes are what this agent may ever be granted. Each tool call is still decided by policy
          (from M4); scopes alone never allow anything.
        </p>
      </section>

      <section aria-labelledby="credentials-heading" className="mt-8">
        <h2 id="credentials-heading" className="text-lg font-semibold">
          Credentials
        </h2>
        {minted && <MintedKey minted={minted} onDismiss={() => setMinted(null)} />}
        {canManage && live && !minted && (
          <MintForm
            endpoint={`${base}/credentials`}
            onMinted={(m) => {
              setMinted(m);
              reload();
            }}
          />
        )}
        <div className="mt-3">
          {a.credentials.length === 0 ? (
            <EmptyState title="No credentials">
              The agent cannot call the gateway until a credential is issued.
            </EmptyState>
          ) : (
            <div className="overflow-x-auto rounded-md border border-border bg-surface">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-border bg-surface-muted text-xs text-muted">
                  <tr>
                    <th scope="col" className="px-4 py-2 font-medium">
                      Key ID
                    </th>
                    <th scope="col" className="px-4 py-2 font-medium">
                      State
                    </th>
                    <th scope="col" className="px-4 py-2 font-medium">
                      Expires
                    </th>
                    <th scope="col" className="px-4 py-2 font-medium">
                      Last used
                    </th>
                    {canManage && (
                      <th scope="col" className="px-4 py-2 font-medium">
                        <span className="sr-only">Actions</span>
                      </th>
                    )}
                  </tr>
                </thead>
                <tbody>
                  {a.credentials.map((c) => (
                    <tr key={c.id} className="border-b border-border last:border-0">
                      <td className="px-4 py-3">
                        <code className="font-mono text-xs">agk_{c.key_id}</code>
                        {c.label && <div className="text-xs text-muted">{c.label}</div>}
                      </td>
                      <td className="px-4 py-3">
                        <CredentialStateBadge state={c.state} />
                      </td>
                      <td className="px-4 py-3 text-xs">{formatTimestamp(c.expires_at)}</td>
                      <td className="px-4 py-3 text-xs text-muted">
                        {c.last_used_at ? formatTimestamp(c.last_used_at) : "Never"}
                      </td>
                      {canManage && (
                        <td className="px-4 py-3 text-right">
                          {c.state !== "revoked" && (
                            <Button
                              variant="secondary"
                              aria-label={`Revoke credential ${c.key_id}`}
                              onClick={() => setPending({ kind: "credential", credential: c })}
                            >
                              Revoke…
                            </Button>
                          )}
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>

      <DestructiveDialog
        open={pending?.kind === "suspend"}
        title={`Suspend ${a.name}?`}
        confirmLabel="Suspend agent"
        endpoint={`${base}/suspend`}
        onCancel={() => setPending(null)}
        onDone={finish}
      />
      <DestructiveDialog
        open={pending?.kind === "revoke"}
        title={`Revoke ${a.name}?`}
        confirmLabel="Revoke agent"
        endpoint={`${base}/revoke`}
        onCancel={() => setPending(null)}
        onDone={finish}
      />
      {pending?.kind === "credential" && (
        <DestructiveDialog
          open
          title={`Revoke credential ${pending.credential.key_id}?`}
          confirmLabel="Revoke credential"
          endpoint={`${base}/credentials/${pending.credential.id}/revoke`}
          onCancel={() => setPending(null)}
          onDone={finish}
        />
      )}
    </>
  );
}

function MintForm({
  endpoint,
  onMinted,
}: {
  endpoint: `/api/${string}`;
  onMinted: (m: CredentialMinted) => void;
}) {
  const [label, setLabel] = useState("");
  const [days, setDays] = useState("90");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const minted = await api.post<CredentialMinted>(endpoint, {
        label: label.trim(),
        expires_in_days: Number(days),
      });
      setLabel("");
      onMinted(minted);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Could not issue a credential.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form
      onSubmit={submit}
      aria-label="Issue credential"
      className="mt-3 flex flex-wrap items-end gap-3 rounded-md border border-border bg-surface p-4"
    >
      <div className="min-w-48 flex-1">
        <TextField label="Label" value={label} onChange={setLabel} maxLength={100} />
      </div>
      <div className="w-32">
        <TextField label="Expires in (days)" value={days} onChange={setDays} />
      </div>
      <Button type="submit" disabled={busy || !/^\d+$/.test(days)}>
        {busy ? "Issuing…" : "Issue credential"}
      </Button>
      {error && (
        <Alert tone="danger" className="w-full">
          {error}
        </Alert>
      )}
    </form>
  );
}

function MintedKey({ minted, onDismiss }: { minted: CredentialMinted; onDismiss: () => void }) {
  return (
    <div role="alert" className="mt-3 rounded-md border border-warning/40 bg-accent-soft p-4">
      <p className="text-sm font-semibold">Copy this key now. It will not be shown again.</p>
      <p className="mt-1 text-xs text-muted">
        AgentGuard stores only a hash. Give the key to the agent through your secret manager; do not
        paste it into chat or tickets. Expires {formatTimestamp(minted.credential.expires_at)}.
      </p>
      <code className="mt-2 block break-all rounded-sm border border-border bg-surface p-2 font-mono text-xs">
        {minted.key}
      </code>
      <Button variant="secondary" className="mt-3" onClick={onDismiss}>
        I have stored the key
      </Button>
    </div>
  );
}
