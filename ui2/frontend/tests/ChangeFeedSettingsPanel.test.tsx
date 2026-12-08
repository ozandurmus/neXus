import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { ChangeFeedSettingsPanel } from "../src/app-shell/admin/settings/ChangeFeedSettingsPanel";

// Synthetic data only. The panel renders a Timestamp, so the clock is pinned (Date only, timers stay real).
interface Values { stale_after_hours: number; default_range_hours: number; max_range_days: number; failure_lookback_days: number }
const DEFAULTS: Values = { stale_after_hours: 48, default_range_hours: 24, max_range_days: 31, failure_lookback_days: 7 };
const view = (values: Partial<Values>, source: "DEFAULT" | "SETTING", canWrite = true) => ({
  ...DEFAULTS, ...values, source, default_hours: 48, min_hours: 6, max_hours: 720,
  range_source: source,
  range_defaults: { default_range_hours: 24, max_range_days: 31, failure_lookback_days: 7 },
  range_min: { default_range_hours: 1, max_range_days: 1, failure_lookback_days: 1 },
  range_max: { default_range_hours: 168, max_range_days: 31, failure_lookback_days: 31 },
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
      return reply(replies.put ? replies.put(body) : { body: view(body, "SETTING") });
    }
    if (url.endsWith("/api/v2/changes/settings")) return reply(replies.get ?? { body: view({}, "DEFAULT") });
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

  it("shows all four values with their default and bounds, and a sentence each", async () => {
    mockApi({ get: { body: view({ default_range_hours: 6, max_range_days: 14, failure_lookback_days: 3 }, "SETTING") } });
    render(<ChangeFeedSettingsPanel />);
    expect(await screen.findByTestId("change-feed-range-current")).toHaveTextContent(
      "Now: default range 6 hours, longest range 14 days, failed-read look-back 3 days (set by an administrator).");
    expect(screen.getByLabelText("Stale after (hours)")).toHaveValue(48);
    expect(screen.getByLabelText("Default range (hours)")).toHaveValue(6);
    expect(screen.getByLabelText("Longest range (days)")).toHaveValue(14);
    expect(screen.getByLabelText("Failed-read look-back (days)")).toHaveValue(3);
    expect(screen.getByText("Whole hours, 1 to 168.")).toBeInTheDocument();
    expect(screen.getAllByText("Whole days, 1 to 31.")).toHaveLength(2);
    expect(screen.getByText(/opens on the last this-many hours/)).toBeInTheDocument();
    expect(screen.getByText(/A request for a longer range is refused\. The feed was built and measured for 31 days/)).toBeInTheDocument();
    expect(screen.getByText(/older failure is not shown on the Changes screen/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Use the default 24 h" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Use the default 31 d" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Use the default 7 d" })).toBeEnabled();
  });

  it("saves only the keys that changed", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-05T12:00:00Z"));
    const calls = mockApi({});
    render(<ChangeFeedSettingsPanel />);
    fireEvent.change(await screen.findByLabelText("Default range (hours)"), { target: { value: "6" } });
    fireEvent.change(screen.getByLabelText("Longest range (days)"), { target: { value: "7" } });
    const save = screen.getByRole("button", { name: "Save" });
    await waitFor(() => expect(save).toBeEnabled());
    fireEvent.click(save);
    expect(await screen.findByTestId("change-feed-saved")).toBeInTheDocument();
    expect(calls.find((c) => c.method === "PUT")?.body).toEqual({ default_range_hours: 6, max_range_days: 7 });
    expect(screen.getByTestId("change-feed-range-current")).toHaveTextContent("default range 6 hours, longest range 7 days, failed-read look-back 7 days (set by an administrator)");
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled(); // nothing differs from what is stored now
  });

  it("refuses a bound violation of the new fields before any request and returns one field to its default with its own button", async () => {
    const calls = mockApi({ get: { body: view({ max_range_days: 7, failure_lookback_days: 2 }, "SETTING") } });
    render(<ChangeFeedSettingsPanel />);
    const days = await screen.findByLabelText("Longest range (days)");
    for (const bad of ["0", "32", "1.5", ""]) {
      fireEvent.change(days, { target: { value: bad } });
      expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    }
    for (const bad of ["0", "169"]) {
      fireEvent.change(screen.getByLabelText("Default range (hours)"), { target: { value: bad } });
      expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    }
    expect(calls.some((c) => c.method === "PUT")).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "Use the default 7 d" }));
    await waitFor(() => expect(calls.find((c) => c.method === "PUT")?.body).toEqual({ failure_lookback_days: 7 }));
  });

  it("shows the server's cross-field refusal words and keeps the stored values", async () => {
    mockApi({ put: () => ({ status: 400, body: { code: "CHANGE_FEED_SETTINGS_INVALID", message: "default_range_hours (100 hours) must not exceed max_range_days (4 days = 96 hours)." } }) });
    render(<ChangeFeedSettingsPanel />);
    fireEvent.change(await screen.findByLabelText("Default range (hours)"), { target: { value: "100" } });
    fireEvent.change(screen.getByLabelText("Longest range (days)"), { target: { value: "4" } });
    const save = screen.getByRole("button", { name: "Save" });
    await waitFor(() => expect(save).toBeEnabled());
    fireEvent.click(save);
    expect(await screen.findByTestId("change-feed-problem")).toHaveTextContent("default_range_hours (100 hours) must not exceed max_range_days (4 days = 96 hours).");
    expect(screen.getByTestId("change-feed-range-current")).toHaveTextContent("default range 24 hours, longest range 31 days");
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
    const calls = mockApi({ get: { body: view({ stale_after_hours: 168 }, "SETTING") } });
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
    mockApi({ get: { body: view({}, "DEFAULT", false) } });
    render(<ChangeFeedSettingsPanel />);
    expect(await screen.findByTestId("change-feed-read-only")).toHaveTextContent("Only a Security Admin can change these values.");
    expect(screen.queryByLabelText("Stale after (hours)")).toBeNull();
    expect(screen.queryByLabelText("Default range (hours)")).toBeNull();
    expect(screen.queryByLabelText("Longest range (days)")).toBeNull();
    expect(screen.queryByLabelText("Failed-read look-back (days)")).toBeNull();
    expect(screen.getByTestId("change-feed-read-only-max_range_days")).toHaveTextContent("Longest range (days): 31. Whole days, 1 to 31.");
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Use the default/ })).toBeNull();
  });
});
