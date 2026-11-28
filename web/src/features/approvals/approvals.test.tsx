import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../../app/App";

type Handler = (init: RequestInit) => { status: number; body?: unknown };

const BOB = { id: "u-bob", email: "bob@demo.agentguard.local", display_name: "Bob" };
const APPROVER = {
  id: "t-acme",
  name: "Demo: Acme Support",
  slug: "acme",
  is_demo: true,
  created_at: "2026-11-28T10:00:00Z",
  my_role: "approver",
  my_permissions: ["approvals.decide", "tenant.read"],
};
const HASH = "ab12cd34" + "e".repeat(56);
const IN_TEN_MINUTES = new Date(Date.now() + 10 * 60_000).toISOString();
const PENDING = {
  id: "ap1",
  agent_id: "a1",
  agent_name: "support-bot",
  agent_owner_user_id: "u-alice",
  tool_name: "email.send",
  tool_version: 1,
  risk_tier: "high",
  resource_type: "mailbox",
  resource_ref: "mailbox:acme-customers.example",
  reason_code: "risk_tier_floor",
  params_sha256: HASH,
  params: { to: "dana@acme-customers.example", subject: "Refund", body: "Approved" },
  status: "pending",
  requested_at: "2026-11-28T10:00:00Z",
  expires_at: IN_TEN_MINUTES,
  decided_by: null,
  decided_at: null,
  decision_note: "",
  consumed_at: null,
  policy_version_id: "p1",
  correlation_id: "corr-0001",
};
const BASE = "/api/tenants/t-acme/approvals";

let user = BOB;
let routes: Record<string, Handler>;
const calls: { key: string; init: RequestInit }[] = [];

beforeEach(() => {
  calls.length = 0;
  user = BOB;
  routes = {
    "GET /api/auth/session": () => ({
      status: 200,
      body: { user, csrf_token: "csrf", expires_at: "2026-11-28T18:00:00Z" },
    }),
    "GET /api/tenants": () => ({ status: 200, body: [APPROVER] }),
    [`GET ${BASE}?status=pending`]: () => ({ status: 200, body: [PENDING] }),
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

async function openRequest() {
  const user = userEvent.setup();
  renderAt("/approvals");
  await user.click(
    await screen.findByRole("button", { name: "Review email.send request from support-bot" }),
  );
  return { user, detail: within(await screen.findByRole("region", { name: /email\.send/ })) };
}

describe("approvals", () => {
  it("lists pending requests with risk and expiry in words", async () => {
    renderAt("/approvals");
    const row = (await screen.findByText("email.send")).closest("tr") as HTMLElement;
    expect(within(row).getByText("Pending")).toBeInTheDocument();
    expect(within(row).getByText("High risk")).toBeInTheDocument();
    expect(within(row).getByText(/in (9|10) minutes/)).toBeInTheDocument();
  });

  it("shows the exact arguments and the hash to type", async () => {
    const { detail } = await openRequest();
    expect(detail.getByText(/"dana@acme-customers.example"/)).toBeInTheDocument();
    expect(detail.getByText("ab12cd34")).toBeInTheDocument();
    expect(detail.getByText(/High-risk tool: always needs approval/)).toBeInTheDocument();
  });

  it("approves only after the hash prefix is typed", async () => {
    routes[`POST ${BASE}/ap1/approve`] = () => ({
      status: 200,
      body: { ...PENDING, status: "approved" },
    });
    const { user, detail } = await openRequest();
    await user.click(detail.getByRole("button", { name: "Approve…" }));
    const dialog = within(await screen.findByRole("dialog"));
    const confirm = dialog.getByRole("button", { name: "Approve" });
    expect(confirm).toBeDisabled();
    await user.type(dialog.getByLabelText(/Type ab12cd34/), "AB12CD34");
    expect(confirm).toBeEnabled();
    await user.click(confirm);
    await waitFor(() =>
      expect(
        JSON.parse(calls.find((c) => c.key === `POST ${BASE}/ap1/approve`)?.init.body as string),
      ).toEqual({ confirm: "AB12CD34", note: "" }),
    );
  });

  it("tells the agent's owner that someone else must decide", async () => {
    user = { ...BOB, id: "u-alice" };
    const { detail } = await openRequest();
    expect(detail.getByText(/another approver must decide/)).toBeInTheDocument();
    expect(detail.queryByRole("button", { name: "Approve…" })).toBeNull();
  });

  it("denies with a confirmation", async () => {
    routes[`POST ${BASE}/ap1/deny`] = () => ({
      status: 200,
      body: { ...PENDING, status: "denied" },
    });
    const { user, detail } = await openRequest();
    await user.click(detail.getByRole("button", { name: "Deny…" }));
    const dialog = within(await screen.findByRole("dialog"));
    await user.type(dialog.getByLabelText(/Reason/), "not expected");
    await user.click(dialog.getByRole("button", { name: "Deny" }));
    await waitFor(() => expect(calls.some((c) => c.key === `POST ${BASE}/ap1/deny`)).toBe(true));
  });

  it("hides arguments from members who cannot decide", async () => {
    routes["GET /api/tenants"] = () => ({
      status: 200,
      body: [{ ...APPROVER, my_role: "viewer", my_permissions: ["tenant.read"] }],
    });
    routes[`GET ${BASE}?status=pending`] = () => ({
      status: 200,
      body: [{ ...PENDING, params: null }],
    });
    const { detail } = await openRequest();
    expect(
      detail.getByText(/Only members who can decide approvals see the arguments/),
    ).toBeInTheDocument();
    expect(detail.queryByRole("button", { name: "Approve…" })).toBeNull();
  });
});
