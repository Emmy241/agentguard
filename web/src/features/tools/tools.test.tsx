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
const SCHEMA = {
  additionalProperties: false,
  properties: { to: { maxLength: 254, type: "string" } },
  required: ["to"],
  type: "object",
};
const V1 = {
  id: "v1",
  version: 1,
  adapter: "email_send",
  action: "send",
  resource_type: "mailbox",
  resource_arg: "to",
  description: "Email a customer",
  input_schema: SCHEMA,
  schema_sha256: "a".repeat(64),
  risk_tier: "high",
  required_scopes: ["email:send"],
  timeout_ms: 2000,
  rate_limit_per_min: 30,
  change_note: "Registered",
  created_at: "2026-11-28T10:00:00Z",
};
const TOOL = {
  id: "tool1",
  tenant_id: "t-acme",
  name: "email.send",
  enabled: true,
  created_at: "2026-11-28T10:00:00Z",
  current: V1,
};
const ADAPTERS = [
  {
    key: "email_send",
    label: "Send email (mock outbox)",
    description: "Sends an email.",
    action: "send",
    resource_type: "mailbox",
    resource_arg: "to",
    min_risk: "high",
    base_scope: "email:send",
    max_timeout_ms: 10000,
    default_schema: SCHEMA,
  },
];
const BASE = "/api/tenants/t-acme/tools";

let routes: Record<string, Handler>;
const calls: { key: string; init: RequestInit }[] = [];

beforeEach(() => {
  calls.length = 0;
  routes = {
    "GET /api/auth/session": () => ({ status: 200, body: SESSION }),
    "GET /api/tenants": () => ({ status: 200, body: [OPERATOR] }),
    [`GET ${BASE}`]: () => ({ status: 200, body: [TOOL] }),
    "GET /api/tenants/t-acme/tool-adapters": () => ({ status: 200, body: ADAPTERS }),
    [`GET ${BASE}/tool1`]: () => ({ status: 200, body: { ...TOOL, versions: [V1] } }),
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit = {}) => {
      const key = `${init.method ?? "GET"} ${url}`;
      calls.push({ key, init });
      const handler = routes[key];
      const r = handler ? handler(init) : { status: 404, body: { detail: "Not found" } };
      return new Response(JSON.stringify(r.body ?? null), {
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

describe("tools", () => {
  it("lists tools with risk spelled out", async () => {
    renderAt("/tools");
    const row = (await screen.findByRole("link", { name: "email.send" })).closest("tr");
    expect(within(row as HTMLElement).getByText("High risk")).toBeInTheDocument();
    expect(within(row as HTMLElement).getByText("Enabled")).toBeInTheDocument();
  });

  it("only offers risk tiers at or above the adapter floor", async () => {
    renderAt("/tools");
    const user = userEvent.setup();
    const form = within(await screen.findByRole("form", { name: "Register tool" }));
    await user.selectOptions(form.getByLabelText(/Adapter/), "email_send");
    const options = within(form.getByLabelText("Risk tier"))
      .getAllByRole("option")
      .map((o) => o.getAttribute("value"));
    expect(options).toEqual(["", "high", "critical"]);
  });

  it("shows every problem the server lists for a rejected tool", async () => {
    routes[`POST ${BASE}`] = () => ({
      status: 422,
      body: {
        detail: {
          message: "Tool definition rejected",
          problems: ["input_schema: $ref is not allowed", "risk_tier may not be below 'high'"],
        },
      },
    });
    renderAt("/tools");
    const user = userEvent.setup();
    const form = within(await screen.findByRole("form", { name: "Register tool" }));
    await user.selectOptions(form.getByLabelText(/Adapter/), "email_send");
    await user.type(form.getByLabelText(/Tool name/), "email.blast");
    await user.click(form.getByRole("button", { name: "Register tool" }));
    expect(await form.findByText("Tool definition rejected")).toBeInTheDocument();
    expect(form.getByText("input_schema: $ref is not allowed")).toBeInTheDocument();
  });

  it("shows the schema as code, fixed resource binding and history", async () => {
    renderAt("/tools/tool1");
    const definition = within(await screen.findByRole("region", { name: /Current definition/ }));
    expect(definition.getByText(/"additionalProperties": false/)).toBeInTheDocument();
    expect(definition.getByText(/fixed by the adapter/)).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Version history" })).toBeInTheDocument();
  });

  it("refuses to send an unparseable schema", async () => {
    renderAt("/tools/tool1");
    const user = userEvent.setup();
    const form = within(await screen.findByRole("form", { name: "New version" }));
    const textarea = form.getByLabelText(/Input schema/);
    await user.clear(textarea);
    await user.type(textarea, "not json");
    await user.click(form.getByRole("button", { name: "Save as new version" }));
    expect(await form.findByText("The input schema is not valid JSON.")).toBeInTheDocument();
    expect(calls.some((c) => c.key.startsWith("PATCH"))).toBe(false);
  });

  it("confirms before disabling", async () => {
    routes[`POST ${BASE}/tool1/disable`] = () => ({
      status: 200,
      body: { ...TOOL, enabled: false, versions: [V1] },
    });
    renderAt("/tools/tool1");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Disable…" }));
    expect(calls.some((c) => c.key === `POST ${BASE}/tool1/disable`)).toBe(false);
    const dialog = within(await screen.findByRole("dialog"));
    await user.click(dialog.getByRole("button", { name: "Disable tool" }));
    await waitFor(() =>
      expect(calls.some((c) => c.key === `POST ${BASE}/tool1/disable`)).toBe(true),
    );
  });
});
