import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyChangesTab, SLOW_AFTER_MS } from "../src/product-modules/policy/PolicyChangesTab";
import type { PolicyChangesPage } from "../src/auth/adminApi";
const page: PolicyChangesPage = {
  rows: [{ revision: "2", policyId: "p1", policyName: "POL-ALPHA-01", targets: [{ deviceId: "d1", name: "FW-TANGO-04", context: "", syncStatus: "UNKNOWN" }],
    ruleId: "r1", number: 7, name: "RULE-BRAVO-02", changedOn: "2026-10-09T12:00:00Z", observedAtCollection: true,
    changeType: "modified", changedBy: "UNKNOWN (observed by collection)", changedFields: ["action"], changes: [{ field: "action", before: "allow", after: "deny" }] }],
  summary: { total: 2, actors: 0, rules: 1, counts: { added: 1, modified: 1, removed: 0 } }, nextCursor: "synthetic_cursor",
  rangeStart: "2026-09-09T12:00:00Z", rangeEnd: "2026-10-09T12:00:00Z"
};
function mount() {
  const openRule = vi.fn();
  render(<ThemeProvider theme={m3Theme}><PolicyChangesTab policies={[]} devices={[]} openRule={openRule} /></ThemeProvider>);
  return openRule;
}
const response = (body: unknown) => new Response(JSON.stringify(body), { status: 200 });
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });
it("renders estate summary, UNKNOWN, collection fallback, expandable diffs and rule links", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => response(page))); const openRule = mount();
  expect(screen.getByText("Loading changes…")).toBeInTheDocument();
  fireEvent.click(await screen.findByRole("button", { name: "7 · RULE-BRAVO-02" }));
  expect(openRule).toHaveBeenCalledWith("p1", "r1");
  expect(screen.getByText("UNKNOWN (observed by collection)")).toBeInTheDocument();
  expect(screen.getByText("Observed at collection")).toBeInTheDocument();
  expect(screen.getByText("Distinct actors")).toBeInTheDocument();
  fireEvent.click(screen.getByText("Diff · Action: allow → deny", { selector: "summary" }));
  expect(document.querySelector('[data-field="action"] [data-line="text"]')?.textContent).toBe("allow → deny");
  expect(screen.getByText("~ Modified")).toBeInTheDocument();
});
it("formats times in GMT+3 with the raw ISO on hover and never prints raw ISO", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => response(page))); mount();
  await screen.findByText("Observed at collection");
  const table = screen.getByRole("table", { name: "Policy changes" });
  expect(within(table).queryByText(/2026-10-09T12:00:00Z/)).toBeNull();
  expect(within(table).getAllByText("2026-10-09 15:00 GMT+3").length).toBeGreaterThan(0);
  expect(within(table).getAllByLabelText("2026-10-09T12:00:00Z (UTC reference)").length).toBeGreaterThan(0);
  expect(screen.getByText("2026-09-09 15:00 GMT+3 — 2026-10-09 15:00 GMT+3")).toBeInTheDocument();
  expect(screen.getByLabelText("2026-09-09T12:00:00Z — 2026-10-09T12:00:00Z (UTC reference)")).toBeInTheDocument();
});
it("groups rows by collection, collapses initial captures and toggles them on request", async () => {
  const base = page.rows[0];
  const grouped: PolicyChangesPage = { ...page, summary: { ...page.summary, initialCaptures: 2, initialCapturesIncluded: false }, rows: [
    { ...base, revision: "9", collectedAt: "2026-10-09T12:00:00Z", initialCapture: false },
    { ...base, revision: "8", ruleId: "r2", number: 8, name: "RULE-CHARLIE-03", collectedAt: "2026-10-09T12:00:00Z", changeType: "modified", changedFields: ["number"],
      changes: [{ field: "number", before: 7, after: 8 }] },
    { ...base, revision: "7", ruleId: "r3", number: 1, name: "RULE-DELTA-04", collectedAt: "2026-10-01T06:00:00Z", changeType: "added", initialCapture: true },
  ] };
  const fetcher = vi.fn(async (_url: string) => response(grouped));
  vi.stubGlobal("fetch", fetcher); mount();
  const first = await screen.findByRole("button", { name: "Collection 2026-10-09 15:00 GMT+3 POL-ALPHA-01" });
  expect(first).toHaveAttribute("aria-expanded", "true");
  expect(screen.getByText("2 changes (2 modified)")).toBeInTheDocument();
  expect(screen.getByText("Position only")).toBeInTheDocument();
  // Initial-capture collection starts collapsed; its rows render on demand.
  const initial = screen.getByRole("button", { name: "Collection 2026-10-01 09:00 GMT+3 POL-ALPHA-01" });
  expect(initial).toHaveAttribute("aria-expanded", "false");
  expect(screen.queryByRole("button", { name: "1 · RULE-DELTA-04" })).toBeNull();
  fireEvent.click(initial);
  expect(screen.getByRole("button", { name: "1 · RULE-DELTA-04" })).toBeInTheDocument();
  fireEvent.click(first);
  expect(screen.queryByRole("button", { name: "7 · RULE-BRAVO-02" })).toBeNull();
  // Default request leaves initial captures out; the summary says how many and the toggle asks for them.
  expect(fetcher.mock.calls[0][0]).not.toContain("includeInitial");
  expect(screen.getByText("Initial captures (not shown)")).toBeInTheDocument();
  expect(screen.getByText(/2 initial-capture rows not shown/)).toBeInTheDocument();
  fireEvent.click(screen.getByLabelText("Include initial captures"));
  await waitFor(() => expect(fetcher.mock.calls.at(-1)?.[0]).toContain("includeInitial=true"));
  expect(fetcher.mock.calls.at(-1)?.[0]).toMatch(/cursor=$/);
  expect(fetcher.mock.calls.at(-1)?.[0]).toContain("from=2026-09-09T12%3A00%3A00Z");
  expect(await screen.findByText("Initial captures (included)")).toBeInTheDocument();
});
it("applies combined filters, resets pagination and pins the first page period", async () => {
  const fetcher = vi.fn(async (url: string) => response(url.includes("cursor=synthetic_cursor") ? { ...page, rows: [], nextCursor: "" } : page));
  vi.stubGlobal("fetch", fetcher); mount(); await screen.findByText("Observed at collection");
  await waitFor(() => expect(screen.getByText("Next changes page")).toBeEnabled());
  fireEvent.click(screen.getByText("Next changes page"));
  expect(await screen.findByText("No rule changes match these filters.")).toBeInTheDocument();
  expect(screen.getByText("Next changes page")).toBeDisabled();
  await waitFor(() => expect(screen.getByText("Previous changes page")).toBeEnabled());
  fireEvent.click(screen.getByText("Previous changes page")); await screen.findByText("Observed at collection");
  expect(fetcher.mock.calls.at(-1)?.[0]).toContain("from=2026-09-09T12%3A00%3A00Z");
  fireEvent.change(screen.getByLabelText("Actor"), { target: { value: "UNKNOWN" } });
  fireEvent.change(screen.getByLabelText("Rule name or number"), { target: { value: "7" } });
  fireEvent.change(screen.getByLabelText("From (GMT+3)"), { target: { value: "2026-10-01T09:30" } });
  fireEvent.click(screen.getByText("Apply change filters"));
  await waitFor(() => expect(fetcher.mock.calls.at(-1)?.[0]).toContain("actor=UNKNOWN"));
  expect(fetcher.mock.calls.at(-1)?.[0]).toContain("q=7");
  expect(fetcher.mock.calls.at(-1)?.[0]).toContain("from=2026-10-01T06%3A30%3A00.000Z");
  expect(screen.getByText("Previous changes page")).toBeDisabled();
});
it("reads the bulkhead's 503 POLICY_BUSY as a wait, not as a failed or timed-out read", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ error: "POLICY_BUSY" }), { status: 503, headers: { "Retry-After": "5" } })));
  mount();
  expect(await screen.findByRole("alert")).toHaveTextContent("Policy analysis is busy; retry in a few seconds.");
  expect(screen.getByRole("alert")).not.toHaveTextContent(/Could not load/);
});
it("reports read/export failures, retries and exports all matching pages with the active period", async () => {
  const fetcher = vi.fn().mockResolvedValueOnce(new Response("{}", { status: 500 })).mockImplementation(async (url: string) => url.includes(".csv") ? new Response("Time,Rule\n2026-10-09,RULE-BRAVO-02") : response(page));
  vi.stubGlobal("fetch", fetcher); mount();
  expect(await screen.findByRole("alert")).toHaveTextContent("Could not load changes");
  fireEvent.click(screen.getByRole("button", { name: "Retry" })); await screen.findByText("Observed at collection");
  const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  Object.defineProperty(URL, "createObjectURL", { configurable: true, value: vi.fn(() => "blob:synthetic") });
  Object.defineProperty(URL, "revokeObjectURL", { configurable: true, value: vi.fn() });
  fireEvent.click(screen.getByText("Export changes CSV")); await waitFor(() => expect(click).toHaveBeenCalled());
  expect(fetcher).toHaveBeenCalledWith(expect.stringContaining("/changes.csv?from=2026-09-09T12%3A00%3A00Z"), { credentials: "include" });
  fetcher.mockResolvedValueOnce(new Response("{}", { status: 500 }));
  fireEvent.click(screen.getByText("Export changes CSV"));
  expect(await screen.findByRole("alert")).toHaveTextContent("Changes CSV could not be exported.");
});

it("never leaves Loading… standing: a timed-out read ends in 'Could not load changes · Retry' and UNKNOWN cards, a slow one says so (R5)", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  try {
    let reject!: (reason: unknown) => void;
    vi.stubGlobal("fetch", vi.fn(() => new Promise((_, r) => { reject = r; })));
    render(<ThemeProvider theme={m3Theme}><PolicyChangesTab policies={[]} devices={[]} openRule={vi.fn()} /></ThemeProvider>);
    expect(screen.getByText("Loading changes…")).toBeInTheDocument();
    await act(async () => { vi.advanceTimersByTime(SLOW_AFTER_MS + 10); });
    expect(screen.getByText(/Loading changes… the estate-wide read of the period is still running/)).toBeInTheDocument();
    await act(async () => { reject({ status: 0, body: { error: "TIMEOUT" } }); });
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not load changes · the read timed out after 20 s");
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
    expect(screen.queryByText(/Loading/)).toBeNull();
    expect(screen.getAllByText("UNKNOWN")).toHaveLength(6);
  } finally { vi.useRealTimers(); }
});

it("stops waiting at the component bounded timeout even if fetch never settles and shows the API failure reason when given", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  try {
    vi.stubGlobal("fetch", vi.fn(() => new Promise(() => {})));
    const { unmount } = render(<ThemeProvider theme={m3Theme}><PolicyChangesTab policies={[]} devices={[]} openRule={vi.fn()} /></ThemeProvider>);
    expect(screen.getByText("Loading changes…")).toBeInTheDocument();
    await act(async () => { vi.advanceTimersByTime(20_100); });
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not load changes · the read timed out after 20 s");
    expect(screen.queryByText(/Loading changes/)).toBeNull();
    expect(screen.getAllByText("UNKNOWN")).toHaveLength(6);
    unmount();
  } finally { vi.useRealTimers(); }

  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ message: "Stored policy history is unavailable" }), { status: 500 })));
  mount();
  expect(await screen.findByRole("alert")).toHaveTextContent("Could not load changes · Stored policy history is unavailable");
});
it("shows a resolved administrator, and an AMBIGUOUS change offers its candidates on request only (PO D4/D6)", async () => {
  const base = page.rows[0];
  const resolved: PolicyChangesPage = { ...page, rows: [
    { ...base, revision: "3", changedBy: "admin-a", actorState: "MATCHED", actorCandidates: 1 },
    { ...base, revision: "2", ruleId: "r2", number: 8, name: "RULE-CHARLIE-03", changedBy: "AMBIGUOUS (2 administrators before the commit)", actorState: "AMBIGUOUS", actorCandidates: 2 },
  ] };
  const calls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    calls.push(String(url));
    if (String(url).includes("/actor-candidates")) return response({ revision: "2", candidates: ["admin-b", "admin-c"] });
    return response(resolved);
  }));
  mount();
  expect(await screen.findByText("admin-a")).toBeInTheDocument();
  expect(screen.getByText("AMBIGUOUS (2 administrators before the commit)")).toBeInTheDocument();
  // Only the AMBIGUOUS row has the button, and no candidate name is on screen or requested before the click.
  expect(screen.getAllByRole("button", { name: "Show candidates" })).toHaveLength(1);
  expect(screen.queryByText(/admin-b/)).toBeNull();
  expect(calls.some(url => url.includes("/actor-candidates"))).toBe(false);
  fireEvent.click(screen.getByRole("button", { name: "Show candidates" }));
  expect(await screen.findByText("Candidates: admin-b, admin-c")).toBeInTheDocument();
  expect(calls.filter(url => url.includes("/actor-candidates?revision=2"))).toHaveLength(1);
});
it("says the candidates are withheld when the masked persona is refused", async () => {
  const base = page.rows[0];
  const ambiguous: PolicyChangesPage = { ...page, rows: [{ ...base, revision: "2", changedBy: "AMBIGUOUS (2 administrators before the commit)", actorState: "AMBIGUOUS", actorCandidates: 2 }] };
  vi.stubGlobal("fetch", vi.fn(async (url: string) => String(url).includes("/actor-candidates")
    ? new Response(JSON.stringify({ error: "WITHHELD_IN_AIVIEW" }), { status: 403 }) : response(ambiguous)));
  mount();
  fireEvent.click(await screen.findByRole("button", { name: "Show candidates" }));
  expect(await screen.findByText("Withheld in AIView")).toBeInTheDocument();
});
it("starts on the selected policy, sends its id, and the All policies toggle drops the policy filter", async () => {
  const urls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string) => { urls.push(String(url)); return response(page); }));
  render(<ThemeProvider theme={m3Theme}><PolicyChangesTab policies={[]} devices={[]} openRule={vi.fn()} policyId="policy-alpha-id" /></ThemeProvider>);
  await screen.findByText("Observed at collection");
  expect(screen.getByRole("button", { name: "Selected policy" })).toHaveAttribute("aria-pressed", "true");
  expect(urls[0]).toContain("policy-alpha-id");
  fireEvent.click(screen.getByRole("button", { name: "All policies" }));
  await waitFor(() => expect(urls.some(u => !u.includes("policy-alpha-id"))).toBe(true));
  expect(screen.getByRole("button", { name: "All policies" })).toHaveAttribute("aria-pressed", "true");
});
