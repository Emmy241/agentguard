import { render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";

function mockFetch(status: number, body: unknown) {
  vi.stubGlobal(
    "fetch",
    vi.fn().mockResolvedValue(
      new Response(JSON.stringify(body), {
        status,
        headers: { "content-type": "application/json", "x-request-id": "req-test-0001" },
      }),
    ),
  );
}

const READY = { status: "ready", checks: { database: "ok", policy_engine: "ok" } };

afterEach(() => vi.unstubAllGlobals());

describe("App shell", () => {
  it("renders the SPEC navigation with unbuilt sections disabled", async () => {
    mockFetch(200, READY);
    render(<App />);
    expect(screen.getByRole("link", { name: "Overview" })).toHaveAttribute("aria-current", "page");
    const nav = within(screen.getByRole("complementary", { name: "Primary" }));
    for (const label of [
      "Agents",
      "Tools",
      "Policies",
      "Approvals",
      "Activity",
      "Test Lab",
      "Settings",
    ]) {
      expect(nav.getByText(label).closest("[aria-disabled]")).not.toBeNull();
    }
    expect(await screen.findAllByText("Available")).toHaveLength(2);
  });

  it("labels each dependency by name", async () => {
    mockFetch(200, READY);
    render(<App />);
    expect(await screen.findByText("Database")).toBeInTheDocument();
    expect(screen.getByText("Policy engine")).toBeInTheDocument();
  });

  it("explains fail-closed when the policy engine is down, with text not colour alone", async () => {
    mockFetch(503, { status: "unavailable", checks: { database: "ok", policy_engine: "fail" } });
    render(<App />);
    expect(await screen.findByText("Unavailable")).toBeInTheDocument();
    expect(screen.getByText(/Every gateway call will be denied/)).toBeInTheDocument();
  });

  it("shows an error with request reference when the API fails", async () => {
    mockFetch(500, { detail: "Internal server error" });
    render(<App />);
    expect(
      await screen.findByText(/could not be reached \(reference req-test-0001\)/),
    ).toBeInTheDocument();
  });

  it("sends same-origin credentials only", async () => {
    mockFetch(200, READY);
    render(<App />);
    await screen.findAllByText("Available");
    const init = vi.mocked(fetch).mock.calls[0]?.[1];
    expect(init?.credentials).toBe("same-origin");
  });
});
