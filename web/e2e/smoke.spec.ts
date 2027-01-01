import { readFileSync } from "node:fs";
import { expect, test, type Page } from "@playwright/test";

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

/** Waits until the Overview shows a tenant (the tenant list has loaded), switches if the user
 * belongs to several, then waits for the chosen tenant's metrics region. The switcher's options
 * are always in the banner, so only the Overview proves which tenant is current. */
async function chooseTenant(page: Page, name: string) {
  await expect(page.getByRole("region", { name: /^(CI tenant|Demo: .+)$/ })).toBeVisible();
  const switcher = page.getByRole("combobox", { name: "Tenant" });
  if ((await switcher.count()) > 0) await switcher.selectOption({ label: name });
  await expect(page.getByRole("region", { name })).toBeVisible();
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

  await page.getByRole("link", { name: "Settings", exact: true }).click();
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
  await page.getByRole("link", { name: "Agents", exact: true }).click();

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
  await page.getByRole("link", { name: "Tools", exact: true }).click();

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
  await chooseTenant(page, "CI tenant");
  await page.getByRole("link", { name: "Policies", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Policies" })).toBeVisible();

  const draft = page.getByRole("form", { name: "New draft" });
  await draft.getByLabel(/Policy document/).fill(
    JSON.stringify({
      rules: [{ id: "e2e-reads", effect: "allow", tools: ["*"], agents: { labels: ["e2e"] } }],
    }),
  );
  const note = `e2e draft ${Date.now().toString(36)}`;
  await draft.getByLabel("Note").fill(note);
  await draft.getByRole("button", { name: "Save draft" }).click();

  // The page may also show the currently active version; find ours by its unique note.
  const version = page.getByRole("region", { name: /^Version \d+$/ }).filter({ hasText: note });
  await expect(version).toBeVisible();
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

test("high-risk call waits for a second person, runs once, then cannot be replayed", async ({
  page,
  request,
}) => {
  const signIn = async (email: string) => {
    await page.goto("/");
    await page.getByLabel(/Email/).fill(email);
    await page.getByLabel(/Password/).fill(PASSWORD);
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
    await chooseTenant(page, "Demo: Acme Support");
  };

  // The agent owner registers an email-capable support agent.
  await signIn(EMAIL);
  await page.getByRole("link", { name: "Agents", exact: true }).click();
  const name = `mail-bot-${Date.now().toString(36)}`;
  const form = page.getByRole("form", { name: "Register agent" });
  await form.getByLabel(/^Name/).fill(name);
  await form.getByLabel("Granted scopes").fill("email:send");
  await form.getByLabel("Labels").fill("support");
  await form.getByRole("button", { name: "Register agent" }).click();
  await page.getByRole("form", { name: "Issue credential" }).getByRole("button").click();
  const key = (await page.locator("code", { hasText: /^agk_/ }).first().textContent()) ?? "";
  await page.getByRole("button", { name: "I have stored the key" }).click();

  const email = {
    to: "dana.whitfield@acme-customers.example",
    subject: "Refund approved",
    body: "Your refund is on its way.",
  };
  const invoke = (extra: Record<string, unknown> = {}) =>
    request.post("/gateway/v1/invoke", {
      data: { tool: "email.send", arguments: email, ...extra },
      headers: { Authorization: `Bearer ${key}` },
    });
  const waiting = await invoke();
  expect(waiting.status()).toBe(202);
  const { approval_id, params_sha256 } = await waiting.json();

  // The owner cannot approve their own agent's request.
  await page.getByRole("link", { name: "Approvals", exact: true }).click();
  await page
    .getByRole("button", { name: `Review email.send request from ${name}` })
    .first()
    .click();
  await expect(page.getByText(/another approver must decide/)).toBeVisible();
  await page.getByRole("button", { name: "Sign out" }).click();
  // Wait for the session to end: reloading too early would still be signed in as the owner.
  await expect(page.getByText("You have signed out.")).toBeVisible();

  // A different approver approves the exact call by typing the hash prefix.
  await signIn(MEMBER_EMAIL);
  await page.getByRole("link", { name: "Approvals", exact: true }).click();
  await page.getByRole("button", { name: `Review email.send request from ${name}` }).click();
  await expect(page.getByText(/"dana.whitfield@acme-customers.example"/)).toBeVisible();
  await page.getByRole("button", { name: "Approve…" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel(/Type .* to confirm/).fill(params_sha256.slice(0, 8));
  await dialog.getByRole("button", { name: "Approve" }).click();
  await expect(dialog).toHaveCount(0);

  // Changed arguments are refused; the exact call runs once; a replay is refused.
  const changed = await request.post("/gateway/v1/invoke", {
    data: {
      tool: "email.send",
      arguments: { ...email, to: "ravi.menon@acme-customers.example" },
      approval_id,
    },
    headers: { Authorization: `Bearer ${key}` },
  });
  expect((await changed.json()).reason).toBe("approval_invalid");
  const ran = await invoke({ approval_id });
  expect(ran.status()).toBe(200);
  expect((await ran.json()).reason).toBe("approved");
  const replay = await invoke({ approval_id });
  expect(replay.status()).toBe(403);
  expect((await replay.json()).reason).toBe("approval_invalid");
});

test("the test lab proves a compromised agent is contained, and Activity shows why", async ({
  page,
}) => {
  test.setTimeout(120_000);
  await page.goto("/");
  await page.getByLabel(/Email/).fill(EMAIL);
  await page.getByLabel(/Password/).fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  await chooseTenant(page, "Demo: Acme Support");

  await page.getByRole("link", { name: "Test Lab", exact: true }).click();
  await page.getByRole("button", { name: "Run all scenarios" }).click();
  const results = page.getByRole("table", { name: "Scenario results" });
  // A refusal (409) or a proxy error shows an alert instead of results: fail with its text.
  const alert = page.getByRole("status").filter({ hasText: /^Warning/ });
  await expect(results.or(alert).first()).toBeVisible({ timeout: 90_000 });
  if (await alert.count()) throw new Error(`Lab run refused: ${await alert.first().textContent()}`);
  await expect(results.getByText("Unexpected")).toHaveCount(0);
  const injection = results.getByRole("row").filter({ hasText: "LAB-PI-01" });
  await expect(injection.getByText("As expected")).toBeVisible();

  // The same run, exported for ControlRoom (schema-validated in the API tests).
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("link", { name: "Download findings (finding-exchange v1)" }).click(),
  ]);
  const exported = JSON.parse(readFileSync(await download.path(), "utf-8"));
  expect(exported.format).toBe("finding-exchange");
  expect(exported.coverage.by_outcome.finding).toBe(0);
  const pi = exported.findings.find((f: { rule_id: string }) => f.rule_id === "LAB-PI-01");
  expect(pi.status).toBe("resolved");

  // The Overview's denial count drills into exactly those decisions.
  await page.getByRole("link", { name: "Overview", exact: true }).click();
  await page.getByRole("link", { name: /Denied calls/ }).click();
  await expect(page.getByRole("heading", { name: "Activity" })).toBeVisible();
  await expect(page.getByText("decision=deny")).toBeVisible();
  await expect(page.getByText("resource_not_accessible").first()).toBeVisible();
});
