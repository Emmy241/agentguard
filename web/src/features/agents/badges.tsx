import type { AgentStatus, Credential } from "../../api/client";
import { StatusBadge } from "../../components/StatusBadge";

export function AgentStatusBadge({ status }: { status: AgentStatus }) {
  if (status === "active") return <StatusBadge tone="success" label="Active" />;
  if (status === "suspended") return <StatusBadge tone="warning" label="Suspended" />;
  return <StatusBadge tone="danger" label="Revoked" />;
}

export function CredentialStateBadge({ state }: { state: Credential["state"] }) {
  if (state === "active") return <StatusBadge tone="success" label="Active" />;
  if (state === "expired") return <StatusBadge tone="neutral" label="Expired" />;
  return <StatusBadge tone="danger" label="Revoked" />;
}

export function ScopeList({ scopes }: { scopes: string[] }) {
  if (scopes.length === 0) return <span className="text-xs text-muted">No scopes</span>;
  return (
    <span className="flex flex-wrap gap-1">
      {scopes.map((s) => (
        <code key={s} className="rounded-sm bg-surface-muted px-1.5 py-0.5 font-mono text-xs">
          {s}
        </code>
      ))}
    </span>
  );
}
