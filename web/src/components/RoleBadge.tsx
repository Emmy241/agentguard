import type { TenantRole } from "../api/client";

const describe: Record<TenantRole, string> = {
  admin: "Admin",
  approver: "Approver",
  operator: "Operator",
  viewer: "Viewer",
};

export const ROLE_HELP: Record<TenantRole, string> = {
  viewer: "Read-only access to the tenant.",
  operator: "Manages agents, tools, policy drafts and the test lab.",
  approver: "Decides approval requests for high-risk actions.",
  admin: "Everything, including members, policy activation and the audit trail.",
};

export function RoleBadge({ role }: { role: TenantRole }) {
  return (
    <span className="inline-flex rounded-sm border border-border bg-surface-muted px-2 py-0.5 text-xs font-medium">
      {describe[role]}
    </span>
  );
}

export function roleLabel(role: TenantRole): string {
  return describe[role];
}

export function DemoBadge() {
  return (
    <span className="inline-flex rounded-sm border border-accent/40 bg-accent-soft px-2 py-0.5 text-xs font-medium text-warning">
      Demo data
    </span>
  );
}
