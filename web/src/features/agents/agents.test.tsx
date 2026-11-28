import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../../app/App";

type Handler = (init: RequestInit) => { status: number; body?: unknown };

const SESSION = {
  user: { id: "u-dan", email: "dan@demo.agentguard.local", display_name: "Dan" },
  csrf_token: "csrf-test-token",
  expires_at: "2026-11-28T08:00:00Z",
};
const OPERATOR = {
  id: "t-acme",
  name: "Demo: Acme Support",
  slug: "acme",
  is_demo: true,
  created_at: "2026-11-28T10:00:00Z",
  my_role: "operator",
  my_permissions: ["agents.manage", "lab.run", "policies.edit", "tenant.read", "tools.manage"],
};
const VIEWER = { ...OPERATOR, my_role: "viewer", my_permissions: ["tenant.read"] };
// Synthetic, obviously fake identifiers built at runtime (keeps secret scanners quiet).
const FAKE_KEY_ID = "0a".repeat(8);
const MINTED_KEY_ID = "f1".repeat(8);
const CRED = {
  id: "c1",
  key_id: FAKE_KEY_ID,
  label: "primary",
  created_at: "2026-11-28T10:00:00Z",
  expires_at: "2027-02-26T10:00:00Z",
  revoked_at: null,
  last_used_at: null,
  state: "active",
};
const AGENT = {
  id: "a1",
  tenant_id: "t-acme",
  name: "support-bot",
  description: "",
  environment: "production",
  labels: ["support"],
  granted_scopes: ["customers:read", "email:send"],
  status: "active",
  status_reason: null,
  status_changed_at: null,
  owner_user_id: "u-dan",
  owner_display_name: "Dan",
  created_at: "2026-11-28T10:00:00Z",
  active_credentials: 1,
};
const DETAIL = { ...AGENT, credentials: [CRED] };
const BASE = "/api/tenants/t-acme/agents";

let routes: Record<string, Handler>;
const calls: { key: string; init: RequestInit }[] = [];

beforeEach(() => {
  calls.length = 0;
  routes = {
    "GET /api/auth/session": () => ({ status: 200, body: SESSION }),
    "GET /api/tenants": () => ({ status: 200, body: [OPERATOR] }),
    [`GET ${BASE}`]: () => ({ status: 200, body: [AGENT] }),
    [`GET ${BASE}/a1`]: () => ({ status: 200, body: DETAIL }),
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit = {}) => {
      const key = `${init.method ?? "GET"} ${url}`;
      calls.push({ key, init });
      const handler = routes[key];
      const r = handler ? handler(init) : { status: 404, body: { detail: "Not found" } };
      return new Response(r.status === 204 ? null : JSON.stringify(r.body ?? null), {
        status: r.status,
        headers: { "content-type": "application/json", "x-request-id": "req-1" },
      });
    }),
  );
});

afterEach(() => vi.unstubAllGlobals());

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
}

function bodyOf(key: string): unknown {
  const call = calls.find((c) => c.key === key);
  return call ? JSON.parse(call.init.body as string) : undefined;
}

describe("agents list", () => {
  it("shows status as text and scopes", async () => {
    renderAt("/agents");
    const row = (await screen.findByRole("link", { name: "support-bot" })).closest("tr");
    expect(row).not.toBeNull();
    const cells = within(row as HTMLElement);
    expect(cells.getByText("Active")).toBeInTheDocument();
    expect(cells.getByText("email:send")).toBeInTheDocument();
  });

  it("registers an agent with parsed scopes and labels", async () => {
    routes[`POST ${BASE}`] = () => ({ status: 201, body: DETAIL });
    renderAt("/agents");
    const user = userEvent.setup();
    const form = within(await screen.findByRole("form", { name: "Register agent" }));
    await user.type(form.getByLabelText(/^Name/), "triage-bot");
    await user.selectOptions(form.getByLabelText("Environment"), "staging");
    await user.type(form.getByLabelText("Granted scopes"), "customers:read, tickets:create");
    await user.click(form.getByRole("button", { name: "Register agent" }));
    await waitFor(() =>
      expect(bodyOf(`POST ${BASE}`)).toEqual({
        name: "triage-bot",
        environment: "staging",
        granted_scopes: ["customers:read", "tickets:create"],
        labels: [],
      }),
    );
  });

  it("hides registration from viewers", async () => {
    routes["GET /api/tenants"] = () => ({ status: 200, body: [VIEWER] });
    renderAt("/agents");
    await screen.findByRole("link", { name: "support-bot" });
    expect(screen.queryByRole("form", { name: "Register agent" })).toBeNull();
  });
});

describe("agent detail", () => {
  it("shows a minted key once, then only its key ID", async () => {
    const KEY = ["agk", "_", MINTED_KEY_ID, ".", "s".repeat(43)].join("");
    routes[`POST ${BASE}/a1/credentials`] = () => ({
      status: 201,
      body: { credential: { ...CRED, id: "c2", key_id: MINTED_KEY_ID }, key: KEY },
    });
    renderAt("/agents/a1");
    const user = userEvent.setup();
    const form = within(await screen.findByRole("form", { name: "Issue credential" }));
    await user.click(form.getByRole("button", { name: "Issue credential" }));
    expect(await screen.findByText(KEY)).toBeInTheDocument();
    expect(screen.getByText(/will not be shown again/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "I have stored the key" }));
    expect(screen.queryByText(KEY)).toBeNull();
  });

  it("suspends only after a dry run and the typed agent name", async () => {
    routes[`POST ${BASE}/a1/suspend`] = (init) => {
      const body = JSON.parse(init.body as string) as { dry_run: boolean };
      return {
        status: 200,
        body: {
          action: "agent.suspend",
          agent_id: "a1",
          agent_name: "support-bot",
          credentials_affected: [FAKE_KEY_ID],
          pending_approvals_cancelled: 0,
          reversible: true,
          confirm_with: "support-bot",
          applied: !body.dry_run,
        },
      };
    };
    renderAt("/agents/a1");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Suspend…" }));
    const dialog = within(await screen.findByRole("dialog"));
    expect(await dialog.findByText(/1 credential\(s\) affected/)).toBeInTheDocument();
    expect(bodyOf(`POST ${BASE}/a1/suspend`)).toEqual({ dry_run: true });
    const confirm = dialog.getByRole("button", { name: "Suspend agent" });
    expect(confirm).toBeDisabled();
    await user.type(dialog.getByLabelText(/Type support-bot to confirm/), "support-bo");
    expect(confirm).toBeDisabled();
    await user.type(dialog.getByLabelText(/Type support-bot to confirm/), "t");
    expect(confirm).toBeEnabled();
    await user.click(confirm);
    await waitFor(() => {
      const applied = calls.filter((c) => c.key === `POST ${BASE}/a1/suspend`);
      expect(applied).toHaveLength(2);
      expect(JSON.parse(applied[1]?.init.body as string)).toEqual({
        dry_run: false,
        confirm: "support-bot",
        reason: "",
      });
    });
  });

  it("offers resume for a suspended agent and nothing for a revoked one", async () => {
    routes[`GET ${BASE}/a1`] = () => ({
      status: 200,
      body: { ...DETAIL, status: "suspended", status_reason: "investigating" },
    });
    const { unmount } = renderAt("/agents/a1");
    expect(await screen.findByRole("button", { name: "Resume" })).toBeInTheDocument();
    expect(screen.getByText(/Reason: investigating/)).toBeInTheDocument();
    unmount();
    routes[`GET ${BASE}/a1`] = () => ({
      status: 200,
      body: { ...DETAIL, status: "revoked", credentials: [{ ...CRED, state: "revoked" }] },
    });
    renderAt("/agents/a1");
    await screen.findByRole("heading", { name: "support-bot" });
    expect(screen.queryByRole("button", { name: /Suspend|Resume|Revoke agent/ })).toBeNull();
    expect(screen.queryByRole("form", { name: "Issue credential" })).toBeNull();
  });

  it("shows a not-found state for an agent outside the tenant", async () => {
    renderAt("/agents/other-tenant-agent");
    expect(await screen.findByText(/Not found, or you do not have access/)).toBeInTheDocument();
  });
});
