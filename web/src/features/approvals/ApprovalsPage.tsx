import { useId, useState } from "react";
import {
  api,
  ApiError,
  formatTimestamp,
  type Approval,
  type ApprovalState,
  type Tenant,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { Alert } from "../../components/Alert";
import { Button } from "../../components/Button";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { StatusBadge } from "../../components/StatusBadge";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { TextField } from "../../components/TextField";
import { useAuth } from "../auth/AuthProvider";
import { NoTenant } from "../settings/SettingsPage";
import { can, useTenant } from "../tenants/TenantProvider";
import { RiskBadge } from "../tools/RiskBadge";

const FILTERS: { value: ApprovalState | "all"; label: string }[] = [
  { value: "pending", label: "Pending" },
  { value: "approved", label: "Approved, not yet used" },
  { value: "consumed", label: "Used" },
  { value: "denied", label: "Denied" },
  { value: "expired", label: "Expired" },
  { value: "cancelled", label: "Cancelled" },
  { value: "all", label: "All" },
];

const HASH_PREFIX = 8;

export function ApprovalsPage() {
  const { tenants, current } = useTenant();
  if (tenants.kind === "loading") return <LoadingRows label="Loading tenant" />;
  if (tenants.kind === "error") return <ErrorState error={tenants.error} />;
  if (!current) return <NoTenant />;
  return <ApprovalsForTenant key={current.id} tenant={current} />;
}

export function ApprovalStatusBadge({ status }: { status: ApprovalState }) {
  const map: Record<ApprovalState, [Parameters<typeof StatusBadge>[0]["tone"], string]> = {
    pending: ["warning", "Pending"],
    approved: ["success", "Approved"],
    consumed: ["neutral", "Used"],
    denied: ["danger", "Denied"],
    expired: ["neutral", "Expired"],
    cancelled: ["neutral", "Cancelled"],
  };
  const [tone, label] = map[status];
  return <StatusBadge tone={tone} label={label} />;
}

function expiresIn(iso: string): string {
  const minutes = Math.round((new Date(iso).getTime() - Date.now()) / 60_000);
  if (minutes <= 0) return "expired";
  return minutes === 1 ? "in 1 minute" : `in ${minutes} minutes`;
}

function ApprovalsForTenant({ tenant }: { tenant: Tenant }) {
  const filterId = useId();
  const [filter, setFilter] = useState<ApprovalState | "all">("pending");
  const query = filter === "all" ? "" : `?status=${filter}`;
  const [approvals, reload] = useResource<Approval[]>(
    `/api/tenants/${tenant.id}/approvals${query}`,
  );
  const [selected, setSelected] = useState<string | null>(null);

  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Approvals</h1>
      <p className="mt-1 text-sm text-muted">
        High-risk calls wait here. An approval covers one exact call: this agent, this tool version,
        these arguments, before the expiry. It can be used once.
      </p>
      <div className="mt-4">
        <label htmlFor={filterId} className="mr-2 text-sm font-medium">
          Show
        </label>
        <select
          id={filterId}
          value={filter}
          onChange={(e) => {
            setFilter(e.target.value as ApprovalState | "all");
            setSelected(null);
          }}
          className="rounded-sm border border-border bg-surface px-2 py-1 text-sm"
        >
          {FILTERS.map((f) => (
            <option key={f.value} value={f.value}>
              {f.label}
            </option>
          ))}
        </select>
      </div>
      <section aria-labelledby="queue-heading" className="mt-4">
        <h2 id="queue-heading" className="sr-only">
          Approval requests
        </h2>
        {approvals.kind === "loading" && <LoadingRows label="Loading approvals" />}
        {approvals.kind === "error" && <ErrorState error={approvals.error} />}
        {approvals.kind === "ok" && approvals.data.length === 0 && (
          <EmptyState title="Nothing here">No requests match this filter.</EmptyState>
        )}
        {approvals.kind === "ok" && approvals.data.length > 0 && (
          <div className="overflow-x-auto rounded-md border border-border bg-surface">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-border bg-surface-muted text-xs text-muted">
                <tr>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Request
                  </th>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Status
                  </th>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Risk
                  </th>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Expires
                  </th>
                  <th scope="col" className="px-4 py-2 font-medium">
                    <span className="sr-only">Open</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {approvals.data.map((a) => (
                  <tr key={a.id} className="border-b border-border last:border-0">
                    <td className="px-4 py-3">
                      <div className="font-mono text-xs font-medium">{a.tool_name}</div>
                      <div className="text-xs text-muted">
                        by {a.agent_name} · {a.resource_ref}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <ApprovalStatusBadge status={a.status} />
                    </td>
                    <td className="px-4 py-3">
                      <RiskBadge tier={a.risk_tier} />
                    </td>
                    <td className="px-4 py-3 text-xs">
                      {formatTimestamp(a.expires_at)}
                      {(a.status === "pending" || a.status === "approved") && (
                        <div className="text-muted">{expiresIn(a.expires_at)}</div>
                      )}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <Button
                        variant="secondary"
                        aria-label={`Review ${a.tool_name} request from ${a.agent_name}`}
                        onClick={() => setSelected(a.id)}
                      >
                        Review
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      {selected && approvals.kind === "ok" && (
        <ApprovalDetail
          key={selected}
          tenant={tenant}
          approval={approvals.data.find((a) => a.id === selected) ?? null}
          onDecided={() => {
            setSelected(null);
            reload();
          }}
        />
      )}
    </>
  );
}

function ApprovalDetail({
  tenant,
  approval,
  onDecided,
}: {
  tenant: Tenant;
  approval: Approval | null;
  onDecided: () => void;
}) {
  const { state } = useAuth();
  const [dialog, setDialog] = useState<"approve" | "deny" | null>(null);
  const [typed, setTyped] = useState("");
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  if (!approval) return null;

  const userId = state.status === "authenticated" ? state.user.id : null;
  const isOwner = userId !== null && approval.agent_owner_user_id === userId;
  const mayDecide = can(tenant, "approvals.decide") && approval.status === "pending" && !isOwner;
  const prefix = approval.params_sha256.slice(0, HASH_PREFIX);

  async function decide(kind: "approve" | "deny") {
    setBusy(true);
    setError(null);
    try {
      await api.post(
        `/api/tenants/${tenant.id}/approvals/${approval?.id}/${kind}`,
        kind === "approve" ? { confirm: typed, note } : { note },
      );
      setDialog(null);
      onDecided();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "The decision could not be saved.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section
      aria-labelledby="detail-heading"
      className="mt-6 rounded-md border border-border bg-surface p-5"
    >
      <div className="flex flex-wrap items-center gap-3">
        <h2 id="detail-heading" className="text-base font-semibold">
          <span className="font-mono">{approval.tool_name}</span> v{approval.tool_version}
        </h2>
        <ApprovalStatusBadge status={approval.status} />
        <RiskBadge tier={approval.risk_tier} />
      </div>
      <dl className="mt-3 grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[11rem_1fr]">
        <dt className="text-muted">Requested by</dt>
        <dd>{approval.agent_name}</dd>
        <dt className="text-muted">Resource</dt>
        <dd className="font-mono text-xs">{approval.resource_ref}</dd>
        <dt className="text-muted">Why approval</dt>
        <dd>
          {approval.reason_code === "risk_tier_floor"
            ? "High-risk tool: always needs approval"
            : "A policy rule requires approval"}
        </dd>
        <dt className="text-muted">Requested</dt>
        <dd>{formatTimestamp(approval.requested_at)}</dd>
        <dt className="text-muted">Expires</dt>
        <dd>
          {formatTimestamp(approval.expires_at)} ({expiresIn(approval.expires_at)})
        </dd>
        <dt className="text-muted">Parameter hash</dt>
        <dd>
          <code className="break-all font-mono text-xs">
            <mark className="bg-accent-soft font-semibold">{prefix}</mark>
            {approval.params_sha256.slice(HASH_PREFIX)}
          </code>
        </dd>
        {approval.correlation_id && (
          <>
            <dt className="text-muted">Correlation ID</dt>
            <dd className="font-mono text-xs">{approval.correlation_id}</dd>
          </>
        )}
        {approval.decision_note && (
          <>
            <dt className="text-muted">Note</dt>
            <dd>{approval.decision_note}</dd>
          </>
        )}
      </dl>
      <h3 className="mt-4 text-sm font-semibold">Exact arguments</h3>
      {approval.params ? (
        <pre className="mt-2 max-h-80 overflow-auto rounded-sm border border-border bg-surface-muted p-3 font-mono text-xs">
          {JSON.stringify(approval.params, null, 2)}
        </pre>
      ) : (
        <p className="mt-1 text-xs text-muted">
          Only members who can decide approvals see the arguments.
        </p>
      )}
      {isOwner && approval.status === "pending" && (
        <Alert tone="info" className="mt-3">
          You own this agent, so another approver must decide this request.
        </Alert>
      )}
      {error && (
        <Alert tone="danger" className="mt-3">
          {error}
        </Alert>
      )}
      {mayDecide && (
        <div className="mt-4 flex gap-2">
          <Button onClick={() => setDialog("approve")}>Approve…</Button>
          <Button variant="secondary" onClick={() => setDialog("deny")}>
            Deny…
          </Button>
        </div>
      )}
      <ConfirmDialog
        open={dialog === "approve"}
        title="Approve this exact call?"
        confirmLabel="Approve"
        busy={busy}
        confirmDisabled={typed.trim().toLowerCase() !== prefix}
        onCancel={() => setDialog(null)}
        onConfirm={() => void decide("approve")}
      >
        <p>
          The agent may run <code>{approval.tool_name}</code> once, with exactly the arguments
          shown, before {formatTimestamp(approval.expires_at)}. Any change to the arguments makes
          the approval invalid. This is recorded in the audit trail.
        </p>
        <div className="mt-3 space-y-3">
          <TextField
            label={`Type ${prefix} (start of the parameter hash) to confirm`}
            value={typed}
            onChange={setTyped}
          />
          <TextField label="Note (optional)" value={note} onChange={setNote} maxLength={500} />
        </div>
      </ConfirmDialog>
      <ConfirmDialog
        open={dialog === "deny"}
        title="Deny this request?"
        confirmLabel="Deny"
        busy={busy}
        onCancel={() => setDialog(null)}
        onConfirm={() => void decide("deny")}
      >
        <p>The agent will not be able to run this call. This is final and audited.</p>
        <div className="mt-3">
          <TextField label="Reason (optional)" value={note} onChange={setNote} maxLength={500} />
        </div>
      </ConfirmDialog>
    </section>
  );
}
