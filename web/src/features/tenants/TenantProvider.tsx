import { createContext, use, useCallback, useMemo, useState, type ReactNode } from "react";
import type { Tenant } from "../../api/client";
import { useResource, type Load } from "../../api/useResource";

const STORAGE_KEY = "agentguard.selectedTenant";

interface TenantContextValue {
  tenants: Load<Tenant[]>;
  current: Tenant | null;
  select: (tenantId: string) => void;
  reload: () => void;
}

const TenantContext = createContext<TenantContextValue | null>(null);

/** Remembering the last-selected tenant is a per-browser convenience only. The server
 * authorises every request independently, so a stale or tampered value grants nothing. */
function readRemembered(): string | null {
  try {
    return window.localStorage.getItem(STORAGE_KEY);
  } catch {
    return null;
  }
}

function remember(tenantId: string): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, tenantId);
  } catch {
    // Storage unavailable (private mode, blocked): selection simply is not remembered.
  }
}

export function TenantProvider({ children }: { children: ReactNode }) {
  const [tenants, reload] = useResource<Tenant[]>("/api/tenants");
  const [selected, setSelected] = useState<string | null>(readRemembered);

  const select = useCallback((tenantId: string) => {
    setSelected(tenantId);
    remember(tenantId);
  }, []);

  const current = useMemo(() => {
    if (tenants.kind !== "ok") return null;
    return tenants.data.find((t) => t.id === selected) ?? tenants.data[0] ?? null;
  }, [tenants, selected]);

  const value = useMemo(
    () => ({ tenants, current, select, reload }),
    [tenants, current, select, reload],
  );
  return <TenantContext value={value}>{children}</TenantContext>;
}

export function useTenant(): TenantContextValue {
  const ctx = use(TenantContext);
  if (!ctx) throw new Error("useTenant must be used inside <TenantProvider>");
  return ctx;
}

export function can(tenant: Tenant | null, permission: string): boolean {
  return tenant?.my_permissions.includes(permission) ?? false;
}
