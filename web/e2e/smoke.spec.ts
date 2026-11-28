import { expect, test } from "@playwright/test";

// The real stack through nginx. The journey grows with each milestone.
// Required env: E2E_EMAIL / E2E_PASSWORD (admin of a tenant), E2E_MEMBER_EMAIL (another user).
const EMAIL = requireEnv("E2E_EMAIL");
const PASSWORD = requireEnv("E2E_PASSWORD");
const MEMBER_EMAIL = requireEnv("E2E_MEMBER_EMAIL");

function requireEnv(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} must be set for the e2e smoke test`);
  return value;
}

test("sign in, check status, manage a member, read the audit trail, sign out", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Sign in to AgentGuard" })).toBeVisible();
  await page.getByLabel(/Email/).fill(EMAIL);
  await page.getByLabel(/Password/).fill("definitely-not-the-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toHaveText(/Email or password is incorrect/);
  await page.getByLabel(/Password/).fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();

  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  const status = page.getByRole("region", { name: "System status" });
  await expect(status.getByText("Available")).toHaveCount(2);

  await page.getByRole("link", { name: "Settings" }).click();
  await expect(page.getByRole("heading", { name: "Settings" })).toBeVisible();
  const form = page.getByRole("form", { name: "Add member" });
  await form.getByLabel(/Member email/).fill(MEMBER_EMAIL);
  await form.getByLabel("Role").selectOption("approver");
  await form.getByRole("button", { name: "Add member" }).click();
  const memberRow = page.getByRole("row").filter({ hasText: MEMBER_EMAIL });
  await expect(memberRow).toBeVisible();

  await memberRow.getByRole("button", { name: /^Remove / }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("will immediately lose access");
  await dialog.getByRole("button", { name: "Remove member" }).click();
  await expect(memberRow).toHaveCount(0);

  const audit = page.getByRole("region", { name: "Audit trail" });
  await page.reload();
  await expect(audit.getByText("member.add").first()).toBeVisible();
  await expect(audit.getByText("member.remove").first()).toBeVisible();

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByText("You have signed out.")).toBeVisible();
});

test("security headers are present on the app and the API", async ({ request }) => {
  const page = await request.get("/");
  expect(page.headers()["content-security-policy"]).toContain("default-src 'self'");
  expect(page.headers()["x-frame-options"]).toBe("DENY");
  const api = await request.get("/api/healthz");
  expect(api.headers()["x-content-type-options"]).toBe("nosniff");
  expect(api.headers()["x-request-id"]).toBeTruthy();
});

test("anonymous API calls are refused", async ({ request }) => {
  expect((await request.get("/api/tenants")).status()).toBe(401);
  const login = await request.post("/api/auth/login", {
    data: { email: EMAIL, password: PASSWORD },
    headers: { Origin: "https://evil.example" },
  });
  expect(login.status()).toBe(403);
});

test("register an agent, issue a key, use it, suspend, resume and revoke", async ({
  page,
  request,
}) => {
  await page.goto("/");
  await page.getByLabel(/Email/).fill(EMAIL);
  await page.getByLabel(/Password/).fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("link", { name: "Agents" }).click();

  const name = `e2e-bot-${Date.now().toString(36)}`;
  const form = page.getByRole("form", { name: "Register agent" });
  await form.getByLabel(/^Name/).fill(name);
  await form.getByLabel("Granted scopes").fill("customers:read");
  await form.getByRole("button", { name: "Register agent" }).click();
  await expect(page.getByRole("heading", { name })).toBeVisible();

  await page.getByRole("form", { name: "Issue credential" }).getByRole("button").click();
  const key = (await page.locator("code", { hasText: /^agk_/ }).first().textContent()) ?? "";
  expect(key).toMatch(/^agk_[0-9a-f]{16}\.[A-Za-z0-9_-]{43}$/);
  await page.getByRole("button", { name: "I have stored the key" }).click();
  await expect(page.getByText(key)).toHaveCount(0);

  const whoami = () =>
    request.get("/gateway/v1/whoami", { headers: { Authorization: `Bearer ${key}` } });
  const ok = await whoami();
  expect(ok.status()).toBe(200);
  expect((await ok.json()).agent_name).toBe(name);

  await page.getByRole("button", { name: "Suspend…" }).click();
  let dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("credential(s) affected");
  await dialog.getByLabel(`Type ${name} to confirm`).fill(name);
  await dialog.getByRole("button", { name: "Suspend agent" }).click();
  await expect(page.getByRole("button", { name: "Resume" })).toBeVisible();
  expect((await whoami()).status()).toBe(403);

  await page.getByRole("button", { name: "Resume" }).click();
  await expect(page.getByRole("button", { name: "Suspend…" })).toBeVisible();
  expect((await whoami()).status()).toBe(200);

  await page.getByRole("button", { name: "Revoke agent…" }).click();
  dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("cannot be undone");
  await dialog.getByLabel(`Type ${name} to confirm`).fill(name);
  await dialog.getByRole("button", { name: "Revoke agent" }).click();
  await expect(page.getByRole("button", { name: "Revoke agent…" })).toHaveCount(0);
  await expect(page.getByRole("form", { name: "Issue credential" })).toHaveCount(0);
  expect((await whoami()).status()).toBe(401);
});

test("register a tool, version it, reject unsafe metadata, disable it", async ({ page }) => {
  await page.goto("/");
  await page.getByLabel(/Email/).fill(EMAIL);
  await page.getByLabel(/Password/).fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("link", { name: "Tools" }).click();

  const name = `lookup.e2e${Date.now().toString(36)}`;
  const form = page.getByRole("form", { name: "Register tool" });
  await form.getByLabel(/Adapter/).selectOption("customer_lookup");
  await form.getByLabel(/Tool name/).fill(name);
  await form.getByRole("button", { name: "Register tool" }).click();
  await expect(page.getByRole("heading", { name })).toBeVisible();
  const definition = page.getByRole("region", { name: /Current definition \(v1\)/ });
  await expect(definition).toContainText("fixed by the adapter");
  await expect(definition).toContainText('"additionalProperties": false');

  const version = page.getByRole("form", { name: "New version" });
  await version.getByLabel("Risk tier").selectOption("medium");
  await version.getByLabel("Change note").fill("raise risk");
  await version.getByRole("button", { name: "Save as new version" }).click();
  await expect(page.getByRole("region", { name: /Current definition \(v2\)/ })).toBeVisible();

  // Unsafe metadata: a field the adapter never forwards, and a catastrophic regex.
  const unsafe = {
    type: "object",
    properties: {
      customer_id: { type: "string", maxLength: 64, pattern: "^(a+)+$" },
      tenant_id: { type: "string", maxLength: 64 },
    },
    required: ["customer_id"],
    additionalProperties: false,
  };
  await version.getByLabel(/Input schema/).fill(JSON.stringify(unsafe));
  await version.getByRole("button", { name: "Save as new version" }).click();
  await expect(version.getByText("Tool definition rejected")).toBeVisible();
  await expect(version.getByText(/not forwarded by adapter/)).toBeVisible();
  await expect(version.getByText(/catastrophic backtracking/)).toBeVisible();
  await expect(page.getByRole("region", { name: /Current definition \(v2\)/ })).toBeVisible();

  await page.getByRole("button", { name: "Disable…" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Disable tool" }).click();
  await expect(page.getByRole("button", { name: "Enable" })).toBeVisible();
});

test("draft a policy, simulate it, then activate it with the typed version", async ({ page }) => {
  await page.goto("/");
  await page.getByLabel(/Email/).fill(EMAIL);
  await page.getByLabel(/Password/).fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByLabel("Tenant").selectOption({ label: "CI tenant" });
  await page.getByRole("link", { name: "Policies" }).click();
  await expect(page.getByRole("heading", { name: "Policies" })).toBeVisible();

  const draft = page.getByRole("form", { name: "New draft" });
  await draft.getByLabel(/Policy document/).fill(
    JSON.stringify({
      rules: [{ id: "e2e-reads", effect: "allow", tools: ["*"], agents: { labels: ["e2e"] } }],
    }),
  );
  await draft.getByLabel("Note").fill("e2e draft");
  await draft.getByRole("button", { name: "Save draft" }).click();

  const version = page.getByRole("region", { name: /^Version \d+$/ });
  await expect(version).toContainText("e2e draft");
  const heading = (await version.getByRole("heading").first().textContent()) ?? "";
  const number = heading.replace(/\D/g, "");

  const simulate = version.getByRole("form", { name: "Simulate" });
  await simulate.getByRole("button", { name: "Run simulation" }).click();
  await expect(simulate.getByRole("table", { name: "Simulation results" })).toBeVisible();

  await version.getByRole("button", { name: `Activate v${number}…` }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("button", { name: "Activate" })).toBeDisabled();
  await dialog.getByLabel(`Type v${number} to confirm`).fill(`v${number}`);
  await dialog.getByRole("button", { name: "Activate" }).click();
  await expect(page.getByRole("region", { name: `Version ${number}` })).toContainText("Active");
});
