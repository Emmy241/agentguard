import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";

type Handler = (init: RequestInit) => {
  status: number;
  body?: unknown;
  headers?: Record<string, string>;
};

const CSRF = "csrf-test-token";
const ALICE = { id: "u-alice", email: "alice@demo.agentguard.local", display_name: "Alice" };
const SESSION = { user: ALICE, csrf_token: CSRF, expires_at: "2026-11-28T08:00:00Z" };
const ADMIN_PERMS = [
  "agents.manage",
  "approvals.decide",
  "audit.read",
  "lab.run",
  "members.manage",
  "policies.activate",
  "policies.edit",
  "tenant.read",
  "tools.manage",
];
const ACME = {
  id: "t-acme",
  name: "Demo: Acme Support",
  slug: "acme",
  is_demo: true,
  created_at: "2026-11-28T10:00:00Z",
  my_role: "admin",
  my_permissions: ADMIN_PERMS,
};
const GLOBEX = {
  ...ACME,
  id: "t-globex",
  name: "Demo: Globex",
  slug: "globex",
  my_role: "viewer",
  my_permissions: ["tenant.read"],
};
const MEMBERS = [
  {
    user_id: "u-alice",
    email: ALICE.email,
    display_name: "Alice",
    role: "admin",
    added_at: "2026-11-28T10:00:00Z",
  },
  {
    user_id: "u-erin",
    email: "erin@demo.agentguard.local",
    display_name: "Erin",
    role: "viewer",
    added_at: "2026-11-28T10:00:00Z",
  },
];
const READY = { status: "ready", checks: { database: "ok", policy_engine: "ok" } };

let routes: Record<string, Handler>;
const calls: { key: string; init: RequestInit }[] = [];

function key(method: string, url: string) {
  return `${method} ${url}`;
}

beforeEach(() => {
  calls.length = 0;
  try {
    window.localStorage.clear();
  } catch {
    // ignore
  }
  routes = {
    [key("GET", "/api/auth/session")]: () => ({ status: 200, body: SESSION }),
    [key("GET", "/api/readyz")]: () => ({ status: 200, body: READY }),
    [key("GET", "/api/tenants")]: () => ({ status: 200, body: [ACME, GLOBEX] }),
    [key("GET", "/api/tenants/t-acme/members")]: () => ({ status: 200, body: MEMBERS }),
    [key("GET", "/api/tenants/t-acme/audit")]: () => ({
      status: 200,
      body: [
        {
          id: "e1",
          occurred_at: "2026-11-28T10:00:00Z",
          actor_type: "system",
          actor_id: null,
          action: "tenant.create",
          outcome: "success",
          resource_type: "tenant",
          resource_id: "t-acme",
          correlation_id: null,
          details: {},
        },
      ],
    }),
    [key("GET", "/api/tenants/t-globex/members")]: () => ({ status: 200, body: [MEMBERS[0]] }),
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit = {}) => {
      const k = key(init.method ?? "GET", url);
      calls.push({ key: k, init });
      const handler = routes[k];
      const result = handler ? handler(init) : { status: 404, body: { detail: "Not found" } };
      return new Response(result.status === 204 ? null : JSON.stringify(result.body ?? null), {
        status: result.status,
        headers: {
          "content-type": "application/json",
          "x-request-id": "req-test-0001",
          ...result.headers,
        },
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

describe("sign-in", () => {
  it("shows the sign-in page when there is no session", async () => {
    routes[key("GET", "/api/auth/session")] = () => ({ status: 401, body: { detail: "x" } });
    renderAt("/");
    expect(
      await screen.findByRole("heading", { name: "Sign in to AgentGuard" }),
    ).toBeInTheDocument();
  });

  it("uses one generic message for failed sign-in", async () => {
    routes[key("GET", "/api/auth/session")] = () => ({ status: 401, body: { detail: "x" } });
    routes[key("POST", "/api/auth/login")] = () => ({ status: 401, body: { detail: "x" } });
    renderAt("/");
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText(/Email/), "alice@demo.agentguard.local");
    await user.type(screen.getByLabelText(/Password/), "wrong-password");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Email or password is incorrect.");
  });

  it("explains the rate limit with the retry time", async () => {
    routes[key("GET", "/api/auth/session")] = () => ({ status: 401, body: { detail: "x" } });
    routes[key("POST", "/api/auth/login")] = () => ({
      status: 429,
      body: { detail: "x" },
      headers: { "retry-after": "42" },
    });
    renderAt("/");
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText(/Email/), "alice@demo.agentguard.local");
    await user.type(screen.getByLabelText(/Password/), "pw");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("42 seconds");
  });
});

describe("shell", () => {
  it("renders the full SPEC navigation", async () => {
    renderAt("/");
    const nav = within(await screen.findByRole("complementary", { name: "Primary" }));
    expect(nav.getByRole("link", { name: "Overview" })).toHaveAttribute("aria-current", "page");
    for (const label of [
      "Agents",
      "Tools",
      "Policies",
      "Approvals",
      "Activity",
      "Test Lab",
      "Settings",
    ]) {
      expect(nav.getByRole("link", { name: label })).toBeInTheDocument();
    }
    expect(nav.queryByText(/Planned/)).toBeNull();
    expect(await screen.findAllByText("Available")).toHaveLength(2);
  });

  it("shows metrics computed by the server, each linking to its records", async () => {
    routes[key("GET", "/api/tenants/t-acme/overview")] = () => ({
      status: 200,
      body: {
        window_start: "2026-11-28T10:00:00Z",
        generated_at: "2026-11-29T10:00:00Z",
        active_agents: 3,
        suspended_agents: 0,
        allowed_24h: 12,
        denied_24h: 7,
        approval_required_24h: 2,
        policy_violations_24h: 1,
        pending_approvals: 2,
        executions_24h: 11,
      },
    });
    renderAt("/");
    const denied = (await screen.findByText("Denied calls (24 h)")).closest("a");
    expect(denied).toHaveAttribute(
      "href",
      "/activity?action=gateway.decision&hours=24&decision=deny",
    );
    expect(within(denied as HTMLElement).getByText("7")).toBeInTheDocument();
    const pending = screen.getByText("Pending approvals").closest("a");
    expect(pending).toHaveAttribute("href", "/approvals");
  });

  it("shows the tenant switcher with role and demo label", async () => {
    renderAt("/");
    const switcher = await screen.findByLabelText("Tenant");
    expect(switcher).toHaveValue("t-acme");
    const header = within(screen.getByRole("banner"));
    expect(header.getByText("Admin")).toBeInTheDocument();
    expect(header.getByText("Demo data")).toBeInTheDocument();
  });

  it("explains fail-closed when the policy engine is down", async () => {
    routes[key("GET", "/api/readyz")] = () => ({
      status: 503,
      body: { status: "unavailable", checks: { database: "ok", policy_engine: "fail" } },
    });
    renderAt("/");
    expect(await screen.findByText(/Every gateway call is being denied/)).toBeInTheDocument();
  });

  it("signs out and sends the CSRF token", async () => {
    routes[key("POST", "/api/auth/logout")] = () => ({ status: 204 });
    renderAt("/");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Sign out" }));
    expect(await screen.findByText("You have signed out.")).toBeInTheDocument();
    const logout = calls.find((c) => c.key === "POST /api/auth/logout");
    expect((logout?.init.headers as Record<string, string>)["X-CSRF-Token"]).toBe(CSRF);
  });
});

describe("settings", () => {
  it("lets admins manage members and see the audit trail", async () => {
    renderAt("/settings");
    expect(await screen.findByRole("form", { name: "Add member" })).toBeInTheDocument();
    expect(await screen.findByLabelText("Role for Erin")).toHaveValue("viewer");
    expect(await screen.findByText("tenant.create")).toBeInTheDocument();
  });

  it("hides management and audit from a viewer after switching tenant", async () => {
    renderAt("/settings");
    const user = userEvent.setup();
    await user.selectOptions(await screen.findByLabelText("Tenant"), "t-globex");
    await screen.findByRole("heading", { name: "Demo: Globex" });
    expect(screen.queryByRole("form", { name: "Add member" })).toBeNull();
    expect(screen.queryByRole("heading", { name: "Audit trail" })).toBeNull();
    expect(calls.some((c) => c.key === "GET /api/tenants/t-globex/audit")).toBe(false);
  });

  it("adds a member with CSRF and shows server errors", async () => {
    routes[key("POST", "/api/tenants/t-acme/members")] = () => ({
      status: 404,
      body: { detail: "No active user with that email" },
    });
    renderAt("/settings");
    const user = userEvent.setup();
    const form = within(await screen.findByRole("form", { name: "Add member" }));
    await user.type(form.getByLabelText(/Member email/), "nobody@demo.agentguard.local");
    await user.click(form.getByRole("button", { name: "Add member" }));
    expect(await form.findByText("No active user with that email")).toBeInTheDocument();
    const post = calls.find((c) => c.key === "POST /api/tenants/t-acme/members");
    expect((post?.init.headers as Record<string, string>)["X-CSRF-Token"]).toBe(CSRF);
    expect(JSON.parse(post?.init.body as string)).toEqual({
      email: "nobody@demo.agentguard.local",
      role: "viewer",
    });
  });

  it("confirms before removing a member", async () => {
    routes[key("DELETE", "/api/tenants/t-acme/members/u-erin")] = () => ({ status: 204 });
    renderAt("/settings");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Remove Erin" }));
    expect(calls.some((c) => c.key.startsWith("DELETE"))).toBe(false);
    const dialog = within(await screen.findByRole("dialog"));
    expect(dialog.getByText(/will immediately lose access/)).toBeInTheDocument();
    await user.click(dialog.getByRole("button", { name: "Remove member" }));
    await waitFor(() =>
      expect(calls.some((c) => c.key === "DELETE /api/tenants/t-acme/members/u-erin")).toBe(true),
    );
  });

  it("shows an empty state when the user belongs to no tenant", async () => {
    routes[key("GET", "/api/tenants")] = () => ({ status: 200, body: [] });
    renderAt("/settings");
    expect(await screen.findByText("You are not a member of any tenant")).toBeInTheDocument();
  });
});
