import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { SPLUNK_EXAMPLES, SplunkSearchPanel } from "../src/app-shell/reports/splunk/SplunkSearchPanel";
import { resetSharedApiCache, noteMasking } from "../src/auth/apiClient";
import type { SplunkRun } from "../src/auth/splunkSearchApi";

// Synthetic data only.
const BASE = "/api/v2/splunk-search";
const run = (over: Partial<SplunkRun> = {}): SplunkRun => ({
  id: "run-1", state: "DONE", elapsedSeconds: 3, message: null, search: "index=checkpoint | head 2",
  columns: ["dest", "count"], rows: [["192.0.2.10", "9"], ["198.51.100.2", "4"]], totalRows: 2, whole: true, notes: [], ...over,
});

interface Call { readonly url: string; readonly method: string; readonly body: unknown }
type Reply = { status?: number; body: unknown };

function mockApi(replies: { current?: Reply; start?: Reply; read?: Reply; cancel?: Reply }): Call[] {
  const calls: Call[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const reply = (r: Reply) => new Response(JSON.stringify(r.body), { status: r.status ?? 200, headers: { "Content-Type": "application/json" } });
    if (url.includes("/session/status")) return reply({ body: { csrf_token: "csrf-test-token" } });
    calls.push({ url, method, body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined });
    if (url.endsWith("/cancel")) return reply(replies.cancel ?? { body: run({ state: "CANCELLED" }) });
    if (url === BASE && method === "POST") return reply(replies.start ?? { body: run({ state: "RUNNING" }) });
    if (url === BASE) return reply(replies.current ?? { body: { ready: true, run: null } });
    return reply(replies.read ?? { body: run() });
  });
  return calls;
}

const field = () => screen.findByRole("textbox", { name: "Splunk search" });
const button = (name: string) => screen.getByRole("button", { name });

describe("SplunkSearchPanel", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    resetSharedApiCache();
  });

  it("puts an example into the field, runs it with Ctrl+Enter and shows the table with its CSV download", async () => {
    const calls = mockApi({});
    render(<SplunkSearchPanel pollMs={5} />);
    const input = await field();
    fireEvent.click(button(SPLUNK_EXAMPLES[0].title));
    expect(input).toHaveValue(SPLUNK_EXAMPLES[0].search);
    fireEvent.keyDown(input, { key: "Enter", ctrlKey: true });
    const table = await screen.findByRole("table", { name: "Splunk search result" });
    expect(calls.find(c => c.method === "POST")?.body).toEqual({ search: SPLUNK_EXAMPLES[0].search, period: "24h" });
    expect(within(table).getAllByRole("columnheader").map(h => h.textContent)).toEqual(["dest", "count"]);
    expect(within(table).getByText("198.51.100.2")).toBeInTheDocument();
    expect(screen.getByText("2 rows")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Download CSV" })).toHaveAttribute("href", `${BASE}/run-1/results.csv`);

    fireEvent.click(within(table).getByRole("button", { name: "count" }));
    await waitFor(() => expect(calls.some(c => c.url === `${BASE}/run-1?sort=1&dir=asc`)).toBe(true));
  });

  it("says that a result is cut and how many rows are not shown", async () => {
    mockApi({ current: { body: { ready: true, run: run({ totalRows: 1500, whole: false, notes: ["The result is cut: 1,500 of 2,000 rows were read."] }) } } });
    render(<SplunkSearchPanel />);
    expect(await screen.findByText("The result is cut: 1,500 of 2,000 rows were read.")).toBeInTheDocument();
    expect(screen.getByText("1,500 rows read, not provably all")).toBeInTheDocument();
    expect(screen.getByText("+1,498 more rows; Download CSV has all of them.")).toBeInTheDocument();
    expect(await field()).toHaveValue("index=checkpoint | head 2");
  });

  it("cancels a running search and shows Splunk's own message for a refused one", async () => {
    const calls = mockApi({
      current: { body: { ready: true, run: run({ state: "RUNNING", columns: undefined, rows: undefined }) } },
    });
    render(<SplunkSearchPanel pollMs={60_000} />);
    await field();
    expect(screen.getByRole("status")).toHaveTextContent("Running · 3 s");
    expect(button("Run")).toBeDisabled();
    fireEvent.click(button("Cancel"));
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("Cancelled"));
    expect(calls.some(c => c.url === `${BASE}/run-1/cancel` && c.method === "POST")).toBe(true);
    cleanup();
    vi.restoreAllMocks();

    mockApi({ start: { status: 400, body: { error: "SEARCH_REFUSED", message: "The command 'delete' is not allowed: only read commands run here." } } });
    render(<SplunkSearchPanel />);
    fireEvent.change(await field(), { target: { value: "index=a | delete" } });
    fireEvent.click(button("Run"));
    expect(await screen.findByText("The command 'delete' is not allowed: only read commands run here.")).toBeInTheDocument();
  });

  it("names the place of the card when Splunk is not set up, and is restricted for others", async () => {
    mockApi({ current: { body: { ready: false, run: null } } });
    render(<SplunkSearchPanel />);
    expect(await screen.findByRole("link", { name: /Splunk integration/ })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Run" })).toBeNull();
    cleanup();
    vi.restoreAllMocks();

    mockApi({ current: { status: 403, body: { error: "ACTION_REFUSED" } } });
    render(<SplunkSearchPanel />);
    expect(await screen.findByText("This needs the Security Admin role. This account cannot view or change it.")).toBeInTheDocument();
  });

  it("asks nothing in a masked session", async () => {
    const calls = mockApi({});
    noteMasking(new Response("{}", { headers: { "X-Nexus-Masked": "true" } }));
    render(<SplunkSearchPanel />);
    expect(screen.getByText(/This account cannot view or change it\./)).toBeInTheDocument();
    expect(calls).toEqual([]);
  });
});
