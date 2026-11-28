import { useId, useState, type FormEvent } from "react";
import {
  api,
  ApiError,
  formatTimestamp,
  type AuditEvent,
  type Member,
  type Tenant,
  type TenantRole,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { Alert } from "../../components/Alert";
import { Button } from "../../components/Button";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { DemoBadge, ROLE_HELP, RoleBadge, roleLabel } from "../../components/RoleBadge";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { TextField } from "../../components/TextField";
import { can, useTenant } from "../tenants/TenantProvider";

const ROLES: TenantRole[] = ["viewer", "operator", "approver", "admin"];

export function SettingsPage() {
  const { tenants, current } = useTenant();
  if (tenants.kind === "loading") return <LoadingRows label="Loading tenant" />;
  if (tenants.kind === "error") return <ErrorState error={tenants.error} />;
  if (!current) return <NoTenant />;

  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Settings</h1>
        {current.is_demo && <DemoBadge />}
      </div>
      <p className="mt-1 text-sm text-muted">Tenant details, members and the audit trail.</p>
      <TenantDetails tenant={current} />
      <MembersSection key={`m-${current.id}`} tenant={current} />
      {can(current, "audit.read") && <AuditSection key={`a-${current.id}`} tenant={current} />}
    </>
  );
}

export function NoTenant() {
  return (
    <EmptyState title="You are not a member of any tenant">
      Tenants are created by an operator. Ask a tenant admin to add you.
    </EmptyState>
  );
}

function TenantDetails({ tenant }: { tenant: Tenant }) {
  return (
    <section
      aria-labelledby="tenant-heading"
      className="mt-6 rounded-md border border-border bg-surface p-5"
    >
      <h2 id="tenant-heading" className="text-base font-semibold">
        {tenant.name}
      </h2>
      <dl className="mt-3 grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[10rem_1fr]">
        <dt className="text-muted">Slug</dt>
        <dd>
          <code className="font-mono text-xs">{tenant.slug}</code>
        </dd>
        <dt className="text-muted">Your role</dt>
        <dd>
          <RoleBadge role={tenant.my_role} />{" "}
          <span className="text-muted">{ROLE_HELP[tenant.my_role]}</span>
        </dd>
        <dt className="text-muted">Your permissions</dt>
        <dd className="flex flex-wrap gap-1">
          {tenant.my_permissions.map((p) => (
            <code key={p} className="rounded-sm bg-surface-muted px-1.5 py-0.5 font-mono text-xs">
              {p}
            </code>
          ))}
        </dd>
        <dt className="text-muted">Created</dt>
        <dd>{formatTimestamp(tenant.created_at)}</dd>
      </dl>
    </section>
  );
}

function MembersSection({ tenant }: { tenant: Tenant }) {
  const canManage = can(tenant, "members.manage");
  const [members, reload] = useResource<Member[]>(`/api/tenants/${tenant.id}/members`);
  const [pendingRemoval, setPendingRemoval] = useState<Member | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function changeRole(member: Member, role: TenantRole) {
    setError(null);
    try {
      await api.patch(`/api/tenants/${tenant.id}/members/${member.user_id}`, { role });
      reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Could not change the role.");
      reload();
    }
  }

  async function confirmRemoval() {
    if (!pendingRemoval) return;
    setBusy(true);
    setError(null);
    try {
      await api.delete(`/api/tenants/${tenant.id}/members/${pendingRemoval.user_id}`);
      setPendingRemoval(null);
      reload();
    } catch (err) {
      setPendingRemoval(null);
      setError(err instanceof ApiError ? err.detail : "Could not remove the member.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="members-heading" className="mt-8">
      <h2 id="members-heading" className="text-lg font-semibold">
        Members
      </h2>
      {error && (
        <Alert tone="danger" className="mt-3">
          {error}
        </Alert>
      )}
      {canManage && <AddMemberForm tenantId={tenant.id} onAdded={reload} />}
      <div className="mt-3">
        {members.kind === "loading" && <LoadingRows label="Loading members" />}
        {members.kind === "error" && <ErrorState error={members.error} />}
        {members.kind === "ok" && (
          <div className="overflow-x-auto rounded-md border border-border bg-surface">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-border bg-surface-muted text-xs text-muted">
                <tr>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Member
                  </th>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Role
                  </th>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Added
                  </th>
                  {canManage && (
                    <th scope="col" className="px-4 py-2 font-medium">
                      <span className="sr-only">Actions</span>
                    </th>
                  )}
                </tr>
              </thead>
              <tbody>
                {members.data.map((m) => (
                  <tr key={m.user_id} className="border-b border-border last:border-0">
                    <td className="px-4 py-3">
                      <div className="font-medium">{m.display_name}</div>
                      <div className="text-xs text-muted">{m.email}</div>
                    </td>
                    <td className="px-4 py-3">
                      {canManage ? (
                        <select
                          aria-label={`Role for ${m.display_name}`}
                          value={m.role}
                          onChange={(e) => void changeRole(m, e.target.value as TenantRole)}
                          className="rounded-sm border border-border bg-surface px-2 py-1 text-sm"
                        >
                          {ROLES.map((r) => (
                            <option key={r} value={r}>
                              {roleLabel(r)}
                            </option>
                          ))}
                        </select>
                      ) : (
                        <RoleBadge role={m.role} />
                      )}
                    </td>
                    <td className="px-4 py-3 text-xs text-muted">{formatTimestamp(m.added_at)}</td>
                    {canManage && (
                      <td className="px-4 py-3 text-right">
                        <Button
                          variant="secondary"
                          aria-label={`Remove ${m.display_name}`}
                          onClick={() => setPendingRemoval(m)}
                        >
                          Remove
                        </Button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      <ConfirmDialog
        open={pendingRemoval !== null}
        title="Remove member?"
        confirmLabel="Remove member"
        busy={busy}
        onCancel={() => setPendingRemoval(null)}
        onConfirm={() => void confirmRemoval()}
      >
        {pendingRemoval &&
          `${pendingRemoval.display_name} (${pendingRemoval.email}) will immediately lose access to "${tenant.name}". This is recorded in the audit trail.`}
      </ConfirmDialog>
    </section>
  );
}

function AddMemberForm({ tenantId, onAdded }: { tenantId: string; onAdded: () => void }) {
  const roleId = useId();
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<TenantRole>("viewer");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.post(`/api/tenants/${tenantId}/members`, { email: email.trim(), role });
      setEmail("");
      onAdded();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Could not add the member.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form
      onSubmit={submit}
      aria-label="Add member"
      className="mt-3 flex flex-wrap items-end gap-3 rounded-md border border-border bg-surface p-4"
    >
      <div className="min-w-56 flex-1">
        <TextField label="Member email" type="email" required value={email} onChange={setEmail} />
      </div>
      <div>
        <label htmlFor={roleId} className="block text-sm font-medium">
          Role
        </label>
        <select
          id={roleId}
          value={role}
          onChange={(e) => setRole(e.target.value as TenantRole)}
          className="mt-1 rounded-sm border border-border bg-surface px-2 py-2 text-sm"
        >
          {ROLES.map((r) => (
            <option key={r} value={r}>
              {roleLabel(r)}
            </option>
          ))}
        </select>
      </div>
      <Button type="submit" disabled={busy || !email.trim()}>
        {busy ? "Adding…" : "Add member"}
      </Button>
      <p className="w-full text-xs text-muted">{ROLE_HELP[role]}</p>
      {error && (
        <Alert tone="danger" className="w-full">
          {error}
        </Alert>
      )}
    </form>
  );
}

function AuditSection({ tenant }: { tenant: Tenant }) {
  const [events] = useResource<AuditEvent[]>(`/api/tenants/${tenant.id}/audit`);
  return (
    <section aria-labelledby="audit-heading" className="mt-8">
      <h2 id="audit-heading" className="text-lg font-semibold">
        Audit trail
      </h2>
      <p className="mt-1 text-xs text-muted">
        Append-only record of changes in this tenant. Visible to admins.
      </p>
      <div className="mt-3">
        {events.kind === "loading" && <LoadingRows label="Loading audit trail" />}
        {events.kind === "error" && <ErrorState error={events.error} />}
        {events.kind === "ok" && events.data.length === 0 && <EmptyState title="No events yet" />}
        {events.kind === "ok" && events.data.length > 0 && (
          <ol className="space-y-2">
            {events.data.map((e) => (
              <li
                key={e.id}
                className="rounded-sm border border-border bg-surface px-3 py-2 text-sm"
              >
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <code className="font-mono text-xs">{e.action}</code>
                  <span className="text-xs font-medium">{e.outcome}</span>
                  <span className="text-xs text-muted">by {e.actor_type}</span>
                  <time dateTime={e.occurred_at} className="text-xs text-muted">
                    {formatTimestamp(e.occurred_at)}
                  </time>
                </div>
                {Object.keys(e.details).length > 0 && (
                  <pre className="mt-1 overflow-x-auto whitespace-pre-wrap text-xs text-muted">
                    {JSON.stringify(e.details)}
                  </pre>
                )}
              </li>
            ))}
          </ol>
        )}
      </div>
    </section>
  );
}
