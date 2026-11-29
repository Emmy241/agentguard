import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../../app/App";

type Handler = (init: RequestInit) => { status: number; body?: unknown };

const SESSION = {
  user: { id: "u-alice", email: "alice@demo.agentguard.local", display_name: "Alice" },
  csrf_token: "csrf-test-token",
  expires_at: "2026-11-28T08:00:00Z",
};
const ADMIN = {
  id: "t-acme",
  name: "Demo: Acme Support",
  slug: "acme",
  is_demo: true,
  created_at: "2026-11-28T10:00:00Z",
  my_role: "admin",
  my_permissions: ["policies.activate", "policies.edit", "tenant.read"],
};
const OPERATOR = {
  ...ADMIN,
  my_role: "operator",
  my_permissions: ["policies.edit", "tenant.read"],
};
const DOC = { rules: [{ id: "reads", effect: "allow", tools: ["customer.lookup"] }] };
const ACTIVE = {
  id: "p1",
  version: 1,
  status: "active",
  document: DOC,
  sha256: "a".repeat(64),
  note: "",
  created_at: "2026-11-28T10:00:00Z",
  activated_at: "2026-11-28T10:00:00Z",
};
const DRAFT = { ...ACTIVE, id: "p2", version: 2, status: "draft", activated_at: null };
const BASE = "/api/tenants/t-acme/policies";

let routes: Record<string, Handler>;
const calls: { key: string; init: RequestInit }[] = [];

beforeEach(() => {
  calls.length = 0;
  routes = {
    "GET /api/auth/session": () => ({ status: 200, body: SESSION }),
    "GET /api/tenants": () => ({ status: 200, body: [ADMIN] }),
    [`GET ${BASE}`]: () => ({ status: 200, body: [DRAFT, ACTIVE] }),
    "GET /api/tenants/t-acme/agents": () => ({
      status: 200,
      body: [{ id: "a1", name: "support-bot" }],
    }),
    "GET /api/tenants/t-acme/tools": () => ({
      status: 200,
      body: [{ id: "tool1", name: "customer.lookup" }],
    }),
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

describe("policies", () => {
  it("warns when there is no active policy", async () => {
    routes[`GET ${BASE}`] = () => ({ status: 200, body: [DRAFT] });
    renderAt("/policies");
    expect(
      await screen.findByText(/every gateway call in this tenant is denied/),
    ).toBeInTheDocument();
  });

  it("simulates a draft and labels each decision in words", async () => {
    routes[`POST ${BASE}/p2/simulate`] = () => ({
      status: 200,
      body: [
        {
          agent: "support-bot",
          tool: "customer.lookup",
          active: { effect: "deny", reasons: ["no_matching_rule"], matched_rules: [] },
          draft: { effect: "allow", reasons: ["rule_allows"], matched_rules: ["reads"] },
          changed: true,
        },
      ],
    });
    renderAt("/policies");
    const user = userEvent.setup();
    const form = within(await screen.findByRole("form", { name: "Simulate" }));
    await user.click(form.getByRole("button", { name: "Run simulation" }));
    const table = within(await form.findByRole("table", { name: "Simulation results" }));
    expect(table.getByText("Denied")).toBeInTheDocument();
    expect(table.getByText("Allowed")).toBeInTheDocument();
    expect(table.getByText("Changes")).toBeInTheDocument();
    const sent = JSON.parse(calls.find((c) => c.key.endsWith("/simulate"))?.init.body as string);
    expect(sent.requests).toEqual([
      { agent: "support-bot", tool: "customer.lookup", arguments: {} },
    ]);
  });

  it("activates only after typing the version", async () => {
    routes[`POST ${BASE}/p2/activate`] = () => ({
      status: 200,
      body: { ...DRAFT, status: "active" },
    });
    renderAt("/policies");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Activate v2…" }));
    const dialog = within(await screen.findByRole("dialog"));
    const confirm = dialog.getByRole("button", { name: "Activate" });
    expect(confirm).toBeDisabled();
    await user.type(dialog.getByLabelText("Type v2 to confirm"), "v2");
    expect(confirm).toBeEnabled();
    await user.click(confirm);
    await waitFor(() =>
      expect(
        JSON.parse(calls.find((c) => c.key.endsWith("/activate"))?.init.body as string),
      ).toEqual({ confirm: "v2" }),
    );
  });

  it("lets operators draft and simulate but not activate", async () => {
    routes["GET /api/tenants"] = () => ({ status: 200, body: [OPERATOR] });
    renderAt("/policies");
    expect(await screen.findByRole("form", { name: "Simulate" })).toBeInTheDocument();
    expect(screen.getByRole("form", { name: "New draft" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Activate/ })).toBeNull();
  });

  it("refuses to send an unparseable draft", async () => {
    renderAt("/policies");
    const user = userEvent.setup();
    const form = within(await screen.findByRole("form", { name: "New draft" }));
    const box = form.getByLabelText(/Policy document/);
    await user.clear(box);
    await user.type(box, "nope");
    await user.click(form.getByRole("button", { name: "Save draft" }));
    expect(await form.findByText("The policy is not valid JSON.")).toBeInTheDocument();
    expect(calls.some((c) => c.key === `POST ${BASE}`)).toBe(false);
  });
});

describe("version panel", () => {
  it("shows exactly one version panel after a draft is saved and another is selected", async () => {
    let list: unknown[] = [ACTIVE];
    routes[`GET ${BASE}`] = () => ({ status: 200, body: list });
    routes[`POST ${BASE}`] = () => {
      list = [DRAFT, ACTIVE];
      return { status: 201, body: DRAFT };
    };
    const { container } = renderAt("/policies");
    await screen.findByRole("heading", { name: "Version 1" });
    const user = userEvent.setup();
    const form = screen.getByRole("form", { name: "New draft" });
    await user.click(within(form).getByRole("button", { name: "Save draft" }));
    await screen.findByRole("heading", { name: "Version 2" });
    const panels = () =>
      [...container.querySelectorAll("main section h2")]
        .map((h) => h.textContent)
        .filter((t) => t?.startsWith("Version "));
    expect(panels()).toEqual(["Version 2"]);
    await user.click(screen.getByRole("button", { name: /^v1/ }));
    await screen.findByRole("heading", { name: "Version 1" });
    expect(panels()).toEqual(["Version 1"]);
  });
});
