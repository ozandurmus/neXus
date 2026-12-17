import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyChangesTab, SLOW_AFTER_MS } from "../src/product-modules/policy/PolicyChangesTab";
import type { PolicyChangesPage, PolicyMetadata } from "../src/auth/adminApi";
import { sourceOutcomesOf, UNREAD_SOURCE_OUTCOMES, type SourceOutcomes } from "../src/product-modules/policy/policyCollectionOutcome";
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
it("a removed Check Point rule and an ASA or FortiGate row state their real reason, never OK and never an empty cell (f4)", async () => {
  const base = page.rows[0];
  const reasons: PolicyChangesPage = { ...page, rows: [
    { ...base, revision: "4", ruleId: "r4", number: 4, name: "RULE-DELTA-04", changeType: "removed", changedBy: "UNKNOWN (observed by collection)",
      attributionState: "UNKNOWN", actorReason: "REMOVED_RULE_NO_VENDOR_STAMP", actorName: null },
    { ...base, revision: "3", ruleId: "r3", number: 3, name: "RULE-ECHO-05", changedBy: "UNKNOWN (observed by collection)",
      attributionState: "UNSUPPORTED", actorReason: "VENDOR_RECORDS_NO_RULE_AUTHOR", actorName: null },
  ] };
  vi.stubGlobal("fetch", vi.fn(async () => response(reasons)));
  mount();
  expect(await screen.findByText("The vendor stamps the modifier on the rule; a removed rule carries none.")).toBeInTheDocument();
  expect(screen.getByText("This platform's configuration carries no per-rule author.")).toBeInTheDocument();
  const states = Array.from(document.querySelectorAll("[data-actor-state]")).map(node => node.getAttribute("data-actor-state"));
  expect(states).toEqual(["UNKNOWN", "UNSUPPORTED"]);
  expect(Array.from(document.querySelectorAll("[data-actor-badge]")).map(node => node.textContent)).toEqual(["UNKNOWN", "UNSUPPORTED"]);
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

/* Collections in scope (PO priority 4, 2026-11-30): an empty result names the last collection and its age of each policy in scope. */
const PINNED = "2026-10-09T12:00:00Z";
const hoursAgo = (hours: number) => new Date(Date.parse(PINNED) - hours * 3_600_000).toISOString();
const emptyPage: PolicyChangesPage = { ...page, rows: [], summary: { total: 0, actors: 0, rules: 0, counts: { added: 0, modified: 0, removed: 0 } }, nextCursor: "" };
function policy(id: string, name: string, collectedAt: string, deviceIds: string[] = []): PolicyMetadata {
  return { id, sourceId: "s1", sourceName: "MGMT-ALPHA-01", vendor: "CHECKPOINT", containerId: "c1", containerName: "CONT-ALPHA-01", name, collectedAt, artefactRef: "ref",
    targets: deviceIds.map(deviceId => ({ deviceId, name: `FW-${deviceId}`, context: "", syncStatus: "UNKNOWN" })) };
}
function mountWith(policies: PolicyMetadata[], body: PolicyChangesPage, props: { policyId?: string; devices?: { deviceId: string; name: string; context: string; syncStatus: string }[]; sourceOutcomes?: SourceOutcomes } = {}) {
  vi.stubGlobal("fetch", vi.fn(async () => response(body)));
  render(<ThemeProvider theme={m3Theme}><PolicyChangesTab policies={policies} devices={props.devices ?? []} openRule={vi.fn()} policyId={props.policyId} sourceOutcomes={props.sourceOutcomes} /></ThemeProvider>);
}
const pin = () => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date(PINNED)); };
afterEach(() => { vi.useRealTimers(); });

it("empty result over fresh policies: lists each policy with its age and says nothing alarming", async () => {
  pin(); mountWith([policy("p1", "POL-ALPHA-01", hoursAgo(2)), policy("p2", "POL-BRAVO-02", hoursAgo(5))], emptyPage);
  const block = await screen.findByRole("region", { name: "Collections in scope" });
  expect(screen.getByText("No rule changes match these filters.")).toBeInTheDocument();
  expect(within(block).getByText(/POL-ALPHA-01/)).toBeInTheDocument();
  expect(within(block).getByText(/Collected 2 h ago/)).toBeInTheDocument();
  expect(within(block).getByText(/Collected 5 h ago/)).toBeInTheDocument();
  expect(within(block).queryByText(/last collected more than/)).toBeNull();
  expect(block.querySelectorAll("li")).toHaveLength(2);
});
it("empty result over a policy collected 40 days ago: the warning count and the old-snapshot reason appear after the unchanged first line", async () => {
  pin(); mountWith([policy("p1", "POL-ALPHA-01", hoursAgo(2)), policy("p2", "POL-BRAVO-02", hoursAgo(40 * 24))], emptyPage);
  const block = await screen.findByRole("region", { name: "Collections in scope" });
  expect(screen.getByText("No rule changes match these filters.")).toBeInTheDocument();
  expect(within(block).getByText(/1 of 2 policies in scope was last collected more than 24 h ago/)).toBeInTheDocument();
  expect(within(block).getByText(/Snapshot is 40 days old/)).toBeInTheDocument();
  // The oldest policy is listed first.
  expect(block.querySelectorAll("li")[0].textContent).toContain("POL-BRAVO-02");
  expect(block.querySelectorAll("li")[0]).toHaveAttribute("data-freshness", "old");
});
it("a policy without a collection time is not evaluable, never fresh", async () => {
  pin(); mountWith([policy("p1", "POL-ALPHA-01", "")], emptyPage);
  const block = await screen.findByRole("region", { name: "Collections in scope" });
  expect(within(block).getByText("Collection time unknown")).toBeInTheDocument();
  expect(within(block).getByText(/1 with no collection time \(not evaluable\)/)).toBeInTheDocument();
  expect(block.querySelector("li")).toHaveAttribute("data-freshness", "unknown");
  expect(within(block).getByText(/carries no collection time/)).toBeInTheDocument();
});
it("with a policy selected only that policy is listed", async () => {
  pin(); mountWith([policy("p1", "POL-ALPHA-01", hoursAgo(2)), policy("p2", "POL-BRAVO-02", hoursAgo(3))], emptyPage, { policyId: "p2" });
  const block = await screen.findByRole("region", { name: "Collections in scope" });
  expect(block.querySelectorAll("li")).toHaveLength(1);
  expect(within(block).getByText(/POL-BRAVO-02/)).toBeInTheDocument();
  expect(within(block).queryByText(/POL-ALPHA-01/)).toBeNull();
});
it("ten policies list eight and count the rest", async () => {
  pin(); mountWith(Array.from({ length: 10 }, (_, i) => policy(`p${i}`, `POL-ALPHA-${String(i).padStart(2, "0")}`, hoursAgo(i + 1))), emptyPage);
  const block = await screen.findByRole("region", { name: "Collections in scope" });
  expect(block.querySelectorAll("li")).toHaveLength(8);
  expect(within(block).getByText("+2 more")).toBeInTheDocument();
});
function chooseDevice(name: string) {
  fireEvent.mouseDown(screen.getByRole("combobox", { name: "Device" }));
  fireEvent.click(within(screen.getByRole("listbox")).getByRole("option", { name }));
}
it("says when the device filter could not be applied to the list, and narrows it when the targets carry the device", async () => {
  pin();
  const devices = [{ deviceId: "d1", name: "FW-TANGO-04", context: "", syncStatus: "UNKNOWN" }, { deviceId: "d9", name: "FW-JULIET-06", context: "", syncStatus: "UNKNOWN" }];
  mountWith([policy("p1", "POL-ALPHA-01", hoursAgo(2), ["d1"]), policy("p2", "POL-BRAVO-02", hoursAgo(3), [])], emptyPage, { devices });
  await screen.findByRole("region", { name: "Collections in scope" });
  chooseDevice("FW-TANGO-04"); fireEvent.click(screen.getByText("Apply change filters"));
  await waitFor(() => expect(screen.getByRole("region", { name: "Collections in scope" }).querySelectorAll("li")).toHaveLength(1));
  expect(screen.queryByText(/device filter was not applied/)).toBeNull();
  chooseDevice("FW-JULIET-06"); fireEvent.click(screen.getByText("Apply change filters"));
  expect(await screen.findByText(/device filter was not applied to this list/)).toBeInTheDocument();
  expect(screen.getByRole("region", { name: "Collections in scope" }).querySelectorAll("li")).toHaveLength(2);
});
it("non-empty rows: one caption line when a policy in scope is old, nothing when all are fresh", async () => {
  pin(); mountWith([policy("p1", "POL-ALPHA-01", hoursAgo(2)), policy("p2", "POL-BRAVO-02", hoursAgo(40 * 24))], page);
  await screen.findByText("Observed at collection");
  expect(screen.getByText(/1 policy in scope was last collected long ago; later changes are not listed/)).toBeInTheDocument();
  expect(screen.queryByRole("region", { name: "Collections in scope" })).toBeNull();
  cleanup(); vi.unstubAllGlobals();
  mountWith([policy("p1", "POL-ALPHA-01", hoursAgo(2)), policy("p2", "POL-BRAVO-02", hoursAgo(3))], page);
  await screen.findByText("Observed at collection");
  expect(screen.queryByText(/last collected long ago/)).toBeNull();
});

/* Last collection outcome (PO priority 4): a policy whose newest collection failed or ended partial never reads as fresh. */
const onSource = (sourceId: string, p: PolicyMetadata): PolicyMetadata => ({ ...p, sourceId });
const job = (state: string, extra: Record<string, unknown> = {}) => ({ jobId: "j1", state, reason: "", step: 1, total: 1, ...extra });
const sourceRow = (sourceId: string, collection?: ReturnType<typeof job>) => ({ sourceId, sourceName: `MGMT-${sourceId}`, vendor: "CHECKPOINT", collection });
const outcomesOf = (...rows: ReturnType<typeof sourceRow>[]) => sourceOutcomesOf(rows as never);

it("fresh by age but the newest collection FAILED: the line says so, is not styled fresh, the summary counts it and the empty result is not reassurance", async () => {
  pin();
  mountWith([onSource("sA", policy("p1", "POL-ALPHA-01", hoursAgo(2))), onSource("sB", policy("p2", "POL-BRAVO-02", hoursAgo(3)))], emptyPage,
    { sourceOutcomes: outcomesOf(sourceRow("sA", job("FAILED", { reason: "TIMEOUT", collectedAt: hoursAgo(1) })), sourceRow("sB", job("COMPLETED"))) });
  const block = await screen.findByRole("region", { name: "Collections in scope" });
  expect(screen.getByText("No rule changes match these filters.")).toBeInTheDocument();
  const [failed, completed] = Array.from(block.querySelectorAll("li"));
  expect(failed.textContent).toContain("POL-ALPHA-01");
  expect(failed.textContent).toContain("last collection FAILED — the time limit was reached");
  expect(failed).toHaveAttribute("data-freshness", "fresh");
  expect(failed).toHaveAttribute("data-collection-outcome", "FAILED");
  expect(completed.textContent).not.toMatch(/last collection/);
  expect(within(block).getByText(/1 of 2 policies in scope has a last collection that is not known to have completed\. Changes after a policy's last successful collection are not listed for that policy\./)).toBeInTheDocument();
  expect(within(block).queryByText(/last collected more than/)).toBeNull();
});
it("PARTIAL gives the unit failure words; a COMPLETED source adds no text and no summary", async () => {
  pin();
  mountWith([onSource("sA", policy("p1", "POL-ALPHA-01", hoursAgo(2)))], emptyPage,
    { sourceOutcomes: outcomesOf(sourceRow("sA", job("COMPLETED", { outcome: "PARTIAL", gapUnits: 2, unitFailureCodes: ["TIMEOUT", "TIMEOUT"] }))) });
  const block = await screen.findByRole("region", { name: "Collections in scope" });
  expect(within(block).getByText(/last collection PARTIAL/)).toBeInTheDocument();
  expect(within(block).getByText(/A read reached its time limit\./)).toBeInTheDocument();
  cleanup(); vi.unstubAllGlobals(); pin();
  mountWith([onSource("sA", policy("p1", "POL-ALPHA-01", hoursAgo(2)))], emptyPage, { sourceOutcomes: outcomesOf(sourceRow("sA", job("COMPLETED"))) });
  const clean = await screen.findByRole("region", { name: "Collections in scope" });
  expect(clean.textContent).not.toMatch(/last collection|not known to have completed/);
  expect(clean.querySelector("[role=status]")).toBeNull();
});
it("a source missing from the sources answer is UNKNOWN; an unreadable sources answer says it could not be read and never reads completed", async () => {
  pin();
  mountWith([onSource("sZ", policy("p1", "POL-ALPHA-01", hoursAgo(2)))], emptyPage, { sourceOutcomes: outcomesOf(sourceRow("sA", job("COMPLETED"))) });
  const block = await screen.findByRole("region", { name: "Collections in scope" });
  expect(within(block).getByText(/last collection outcome UNKNOWN/)).toBeInTheDocument();
  expect(within(block).getByText(/no collection for this policy's source/)).toBeInTheDocument();
  expect(within(block).getByText(/1 of 1 policy in scope has a last collection that is not known to have completed/)).toBeInTheDocument();
  cleanup(); vi.unstubAllGlobals(); pin();
  mountWith([onSource("sA", policy("p1", "POL-ALPHA-01", hoursAgo(2)))], emptyPage, { sourceOutcomes: UNREAD_SOURCE_OUTCOMES });
  const unread = await screen.findByRole("region", { name: "Collections in scope" });
  expect(within(unread).getByText("The last collection outcome could not be read, so it is UNKNOWN for every policy here.")).toBeInTheDocument();
  expect(within(unread).getByText(/last collection outcome UNKNOWN/)).toBeInTheDocument();
  expect(unread.textContent).not.toMatch(/COMPLETED/);
});
it("an old policy with a failed newest collection keeps both clauses in the one summary", async () => {
  pin();
  mountWith([onSource("sA", policy("p1", "POL-ALPHA-01", hoursAgo(40 * 24)))], emptyPage, { sourceOutcomes: outcomesOf(sourceRow("sA", job("FAILED", { reason: "HTTP_403" }))) });
  const block = await screen.findByRole("region", { name: "Collections in scope" });
  expect(within(block).getByText(/1 of 1 policy in scope was last collected more than 24 h ago · 1 with a last collection that is not known to have completed/)).toBeInTheDocument();
  expect(within(block).getByText(/access was refused/)).toBeInTheDocument();
});
it("the cap lists unfinished policies first and +N more counts the hidden unfinished ones", async () => {
  pin();
  const many = Array.from({ length: 12 }, (_, i) => onSource(`s${i}`, policy(`p${i}`, `POL-ALPHA-${String(i).padStart(2, "0")}`, hoursAgo(i + 1))));
  // Ten sources failed, the two others completed: eight failed are listed; two failed and the two completed are hidden.
  const outcomes = outcomesOf(...many.map((p, i) => sourceRow(p.sourceId, job(i >= 10 ? "COMPLETED" : "FAILED", { reason: "TIMEOUT" }))));
  mountWith(many, emptyPage, { sourceOutcomes: outcomes });
  const block = await screen.findByRole("region", { name: "Collections in scope" });
  const lines = Array.from(block.querySelectorAll("li"));
  expect(lines).toHaveLength(8);
  expect(lines.every(li => li.getAttribute("data-collection-outcome") === "FAILED")).toBe(true);
  // Evidence-poorest first within the failed ones: the oldest failed policy leads.
  expect(lines[0].textContent).toContain("POL-ALPHA-09");
  expect(within(block).getByText("+4 more (2 of them with a last collection not known to have completed)")).toBeInTheDocument();
});
it("non-empty rows: the one caption names policies whose last collection did not complete; completed adds nothing", async () => {
  pin();
  mountWith([onSource("sA", policy("p1", "POL-ALPHA-01", hoursAgo(2))), onSource("sB", policy("p2", "POL-BRAVO-02", hoursAgo(40 * 24)))], page,
    { sourceOutcomes: outcomesOf(sourceRow("sA", job("FAILED")), sourceRow("sB", job("COMPLETED"))) });
  await screen.findByText("Observed at collection");
  const note = screen.getByRole("note");
  expect(note.textContent).toContain("1 policy in scope was last collected long ago; later changes are not listed.");
  expect(note.textContent).toContain("1 policy in scope has a last collection that is not known to have completed (failed, partial, cancelled, running or unknown); changes after the last successful collection are not listed.");
  expect(screen.getAllByRole("note")).toHaveLength(1);
  cleanup(); vi.unstubAllGlobals(); pin();
  mountWith([onSource("sA", policy("p1", "POL-ALPHA-01", hoursAgo(2)))], page, { sourceOutcomes: outcomesOf(sourceRow("sA", job("COMPLETED"))) });
  await screen.findByText("Observed at collection");
  expect(screen.queryByRole("note")).toBeNull();
});
it("without sourceOutcomes the age-only output is unchanged: no outcome text, no caption", async () => {
  pin(); mountWith([onSource("sA", policy("p1", "POL-ALPHA-01", hoursAgo(2)))], emptyPage);
  const block = await screen.findByRole("region", { name: "Collections in scope" });
  expect(block.textContent).not.toMatch(/last collection|not known to have completed|could not be read/);
  expect(block.querySelector("li")).not.toHaveAttribute("data-collection-outcome");
  expect(block.querySelector("[role=status]")).toBeNull();
});
