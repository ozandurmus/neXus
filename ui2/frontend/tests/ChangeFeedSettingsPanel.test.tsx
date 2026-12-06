import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { ChangeFeedSettingsPanel } from "../src/components/settings/ChangeFeedSettingsPanel";

// Synthetic data only. The panel renders a Timestamp, so the clock is pinned (Date only, timers stay real).
const view = (hours: number, source: "DEFAULT" | "SETTING", canWrite = true) => ({
  stale_after_hours: hours, source, default_hours: 48, min_hours: 6, max_hours: 720,
  updated_at: source === "SETTING" ? "2026-12-05T09:00:00Z" : null, can_write: canWrite,
});

interface Call { readonly url: string; readonly method: string; readonly body: any }
type Reply = { status?: number; body: unknown };

function mockApi(replies: { get?: Reply; put?: (body: any) => Reply }): Call[] {
  const calls: Call[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    const reply = (r: Reply) => new Response(JSON.stringify(r.body), { status: r.status ?? 200, headers: { "Content-Type": "application/json" } });
    calls.push({ url, method, body });
    if (url.includes("/session/status")) return reply({ body: { csrf_token: "csrf-test-token" } });
    if (url.endsWith("/api/v2/changes/settings") && method === "PUT") {
      return reply(replies.put ? replies.put(body) : { body: view(body.stale_after_hours, "SETTING") });
    }
    if (url.endsWith("/api/v2/changes/settings")) return reply(replies.get ?? { body: view(48, "DEFAULT") });
    return reply({ status: 404, body: {} });
  });
  return calls;
}

describe("ChangeFeedSettingsPanel", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  it("shows the current hours and where the value comes from, with the one explaining sentence", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-05T12:00:00Z"));
    mockApi({});
    render(<ChangeFeedSettingsPanel />);
    expect(await screen.findByTestId("change-feed-current")).toHaveTextContent("Now: 48 hours (the default, not changed by anyone).");
    expect(screen.getByText(/older than this is named on the Changes screen as possibly hiding changes\. The daily configuration read runs at 00:00\./)).toBeInTheDocument();
    expect(screen.getByLabelText("Stale after (hours)")).toHaveValue(48);
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Use the default 48 h" })).toBeDisabled();
  });

  it("saves a new number with the CSRF-protected PUT and then says the value is set by an administrator", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-05T12:00:00Z"));
    const calls = mockApi({});
    render(<ChangeFeedSettingsPanel />);
    const input = await screen.findByLabelText("Stale after (hours)");
    fireEvent.change(input, { target: { value: "72" } });
    const save = screen.getByRole("button", { name: "Save" });
    await waitFor(() => expect(save).toBeEnabled());
    fireEvent.click(save);
    expect(await screen.findByTestId("change-feed-saved")).toBeInTheDocument();
    expect(calls.find((c) => c.method === "PUT")?.body).toEqual({ stale_after_hours: 72 });
    expect(screen.getByTestId("change-feed-current")).toHaveTextContent("Now: 72 hours (set by an administrator).");
  });

  it("refuses an out-of-range or fractional number before any request", async () => {
    const calls = mockApi({});
    render(<ChangeFeedSettingsPanel />);
    const input = await screen.findByLabelText("Stale after (hours)");
    for (const bad of ["5", "721", "12.5", ""]) {
      fireEvent.change(input, { target: { value: bad } });
      expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    }
    expect(screen.getByText(/Whole hours, 6 to 720\. The value is not valid yet\./)).toBeInTheDocument();
    fireEvent.change(input, { target: { value: "6" } });
    expect(screen.getByRole("button", { name: "Save" })).toBeEnabled();
    expect(calls.some((c) => c.method === "PUT")).toBe(false);
  });

  it("returns to the default 48 h with one button", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-05T12:00:00Z"));
    const calls = mockApi({ get: { body: view(168, "SETTING") } });
    render(<ChangeFeedSettingsPanel />);
    expect(await screen.findByTestId("change-feed-current")).toHaveTextContent("Now: 168 hours (set by an administrator).");
    fireEvent.click(screen.getByRole("button", { name: "Use the default 48 h" }));
    await waitFor(() => expect(calls.find((c) => c.method === "PUT")?.body).toEqual({ stale_after_hours: 48 }));
    expect(await screen.findByLabelText("Stale after (hours)")).toHaveValue(48);
  });

  it("shows the server's refusal and keeps the stored value", async () => {
    mockApi({ put: () => ({ status: 400, body: { code: "CHANGE_FEED_SETTINGS_INVALID", message: "stale_after_hours must be a whole number of hours, 6 to 720." } }) });
    render(<ChangeFeedSettingsPanel />);
    fireEvent.change(await screen.findByLabelText("Stale after (hours)"), { target: { value: "100" } });
    const save = screen.getByRole("button", { name: "Save" });
    await waitFor(() => expect(save).toBeEnabled());
    fireEvent.click(save);
    expect(await screen.findByTestId("change-feed-problem")).toHaveTextContent("must be a whole number of hours, 6 to 720.");
    expect(screen.getByTestId("change-feed-current")).toHaveTextContent("Now: 48 hours");
  });

  it("is plain text without an input or buttons for a role that cannot write", async () => {
    mockApi({ get: { body: view(48, "DEFAULT", false) } });
    render(<ChangeFeedSettingsPanel />);
    expect(await screen.findByTestId("change-feed-read-only")).toHaveTextContent("Only a Security Admin can change this value.");
    expect(screen.queryByLabelText("Stale after (hours)")).toBeNull();
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Use the default/ })).toBeNull();
  });
});
