import { expect, test } from "@playwright/test";

// M0 smoke: the real stack through nginx. The journey grows with each milestone.
test("shell loads and reports database and policy engine status", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  const status = page.getByRole("region", { name: "System status" });
  await expect(status.getByText("Database")).toBeVisible();
  await expect(status.getByText("Policy engine")).toBeVisible();
  await expect(status.getByText("Available")).toHaveCount(2);
});

test("security headers are present on the app and the API", async ({ request }) => {
  const page = await request.get("/");
  expect(page.headers()["content-security-policy"]).toContain("default-src 'self'");
  expect(page.headers()["x-frame-options"]).toBe("DENY");
  const api = await request.get("/api/healthz");
  expect(api.headers()["x-content-type-options"]).toBe("nosniff");
  expect(api.headers()["x-request-id"]).toBeTruthy();
});
