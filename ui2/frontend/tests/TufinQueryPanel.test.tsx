import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { TufinQueryPanel } from "../src/app-shell/reports/tufin/TufinQueryPanel";
import { filterPairs, NO_FILTER, noteOf, parseAddresses, parseService, queryLines, resultOf } from "../src/app-shell/reports/tufin/accessModel";
import type { AccessPair, AccessQuery, AccessRun } from "../src/modules/reporting/accessPathApi";

// Synthetic names and documentation addresses only.
const BASE = "/api/v2/access-path-reports";
const QUERY_ID = "11111111-2222-3333-4444-555555555555";
const RUN_ID = "66666666-7777-8888-9999-000000000000";

const run = (over: Partial<AccessRun> = {}): AccessRun => ({
  runId: RUN_ID, queryId: QUERY_ID, state: "DONE", failureCode: null, service: "tcp:443", requestedAt: "2026-12-24T08:00:00Z",
  finishedAt: "2026-12-24T08:05:00Z", firstReadAt: "2026-12-24T08:01:00Z", readAt: "2026-12-24T08:04:00Z", cancelRequested: false,
  pairsTotal: 3, pairsDone: 3, pairsFailed: 1, verdicts: { BLOCKED: 1, UNKNOWN: 1 }, excludedUserRules: 2, ciscoListsIgnored: 0, ...over,
});

const query = (over: Partial<AccessQuery> = {}): AccessQuery => ({
  queryId: QUERY_ID, name: "synthetic check", sources: ["192.0.2.10"], destinations: ["198.51.100.20"], service: "tcp:443",
  accesses: [{ sourceIp: "192.0.2.10", destinationIp: "198.51.100.20", service: "tcp:443" }], unreadableLines: [], saved: false,
  updatedAt: "2026-12-24T08:00:00Z", retired: false, latestRun: null, ...over,
});

const pair = (pairNo: number, over: Partial<AccessPair> = {}): AccessPair => ({
  pairNo, sourceIp: `192.0.2.${pairNo}`, destinationIp: "198.51.100.20", service: "tcp:443", state: "DONE", failureCode: null,
  verdict: "UNKNOWN", readAt: "2026-12-24T08:04:00Z", routes: [], blockingFirewalls: [], pathIncomplete: false, routeReasons: [],
  commonServices: [], commonServicesComplete: true, excludedUserRules: 0, unknownReasons: [], blockingRules: [], permittingRules: [],
  rules: [], ...over,
});

const rule = (order: number, firewall: string, role: "BLOCKING" | "NOTE", number: string) => ({
  order, firewall, vendor: "Checkpoint", role, ruleNumber: number, name: `synthetic-rule-${number}`, uid: `synthetic-uid-${number}`,
  tufinRuleId: `47${number}`, detailUnreadable: null,
  sourceMembers: { total: 2, members: [{ group: "synthetic-group", member: "synthetic-host", value: "192.0.2.10", path: ["synthetic-group"] }] },
  destinationMembers: null, serviceMembers: null, sources: ["synthetic-group"], sourceNegated: false, destinations: ["Any"],
  destinationNegated: false, services: [{ name: "synthetic-https" }], serviceNegated: false, applications: [], action: role === "BLOCKING" ? "Drop" : "Accept",
  listName: null, note: role === "BLOCKING" ? "BLOCKS_REMAINING" : "PERMITS",
});

const blocked = pair(1, {
  verdict: "BLOCKED", blockingFirewalls: ["FW-TANGO-04"],
  routes: [{ verdict: "BLOCKED", firewalls: [
    { name: "FW-TANGO-04", vendor: "Checkpoint", mandatory: true, verdict: "BLOCKS" },
    { name: "FW-TANGO-05", vendor: "Checkpoint", mandatory: true, verdict: "PERMITS_SPECIFIC" }] }],
  blockingRules: [{ firewall: "FW-TANGO-04", ruleNumber: "12", name: "synthetic-rule-12", uid: "synthetic-uid-12" }],
  permittingRules: [{ firewall: "FW-TANGO-05", ruleNumber: "7", name: "synthetic-rule-7", uid: "synthetic-uid-7" }],
  rules: [rule(1, "FW-TANGO-04", "BLOCKING", "12"), rule(2, "FW-TANGO-05", "NOTE", "7")],
});
const failed = pair(3, { state: "FAILED", verdict: null, failureCode: "TUFIN_UNREACHABLE" });
const PAIRS = [blocked, pair(2), failed];

interface Call { readonly url: string; readonly method: string; readonly body: any }

function mockApi(options: {
  enabled?: boolean; canRun?: boolean; queries?: AccessQuery[]; runs?: AccessRun[]; pairs?: AccessPair[]; listStatus?: number;
} = {}): Call[] {
  const calls: Call[] = [];
  const runs = options.runs ?? [run()];
  let read = 0;
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    const reply = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status, headers: { "Content-Type": "application/json" } });
    if (url.includes("/session/status")) return reply({ csrf_token: "csrf-test-token" });
    calls.push({ url, method, body });
    if (url.endsWith(BASE) && method === "GET") {
      if (options.listStatus) return reply({ error: "ACTION_REFUSED" }, options.listStatus);
      return reply({ source: "TUFIN", enabled: options.enabled ?? true, canRun: options.canRun ?? true,
        limits: { sources: 50, destinations: 20, pairs: 200 }, queries: options.queries ?? [] });
    }
    if (url.endsWith(BASE) && method === "POST") return reply({ query: query({ unreadableLines: [2] }) });
    if (url.endsWith(`/queries/${QUERY_ID}`) && method === "PUT") return reply({ query: query({ name: body.name, saved: true }) });
    if (url.endsWith(`/queries/${QUERY_ID}/runs`)) return reply({ run: runs[0] });
    if (url.endsWith(`${BASE}/runs/${RUN_ID}`)) return reply({ run: runs[Math.min(read++, runs.length - 1)] });
    if (url.includes(`${BASE}/runs/${RUN_ID}/pairs`)) return reply({ run: runs[0], pageSize: 10, pairs: url.endsWith("page=0") ? options.pairs ?? PAIRS : [] });
    if (url.endsWith(`${BASE}/runs/${RUN_ID}/cancel`)) return reply({ run: run({ state: "CANCELLED" }) });
    if (url.endsWith("/api/v2/reports/runs")) return reply({ run_id: "report-1", state: "SUCCEEDED", downloadable: true });
    return reply({}, 404);
  });
  return calls;
}

const button = (name: string | RegExp) => screen.getByRole("button", { name });

async function ask(text = "192.0.2.1 198.51.100.20 TCP 443\nsynthetic words") {
  fireEvent.change(await screen.findByLabelText("Access lines"), { target: { value: text } });
  fireEvent.click(button("Ask"));
  await screen.findByRole("table", { name: "Access check results" });
}

describe("the access check words and parsing", () => {
  it("takes one address per line or separated by commas, spaces and semicolons, once each, and names a bad word", () => {
    const list = parseAddresses("192.0.2.1\n192.0.2.2, 192.0.2.1; 192.0.2.3/32\n\n192.0.2.999 host-a");
    expect(list.addresses).toEqual(["192.0.2.1", "192.0.2.2", "192.0.2.3"]);
    expect(list.bad).toEqual([{ line: 4, word: "192.0.2.999" }, { line: 4, word: "host-a" }]);
    expect(parseService("TCP 443")).toBe("tcp:443");
    expect(parseService("udp/53")).toBe("udp:53");
    expect(parseService("")).toBe("any");
    expect(parseService("tcp:70000")).toBeNull();
    expect(parseService("https")).toBeNull();
    expect(queryLines(query())).toBe("192.0.2.10 198.51.100.20 TCP 443");
  });

  it("never reads a failed or unasked pair as a verdict and filters on every column", () => {
    expect(resultOf(failed)).toBe("FAILED");
    expect(resultOf(pair(4, { state: "PENDING", verdict: null }))).toBe("NOT_ASKED");
    expect(filterPairs(PAIRS, { ...NO_FILTER, result: "BLOCKED" })).toEqual([blocked]);
    expect(filterPairs(PAIRS, { ...NO_FILTER, firewall: "FW-TANGO-05" })).toEqual([blocked]);
    expect(filterPairs(PAIRS, { ...NO_FILTER, source: "192.0.2.3" })).toEqual([failed]);
    expect(filterPairs(PAIRS, { ...NO_FILTER, destination: "203." })).toEqual([]);
    expect(noteOf(blocked)).toBe("Permitted on FW-TANGO-05 rule 7 synthetic-rule-7");
    expect(noteOf(pair(5, { verdict: "OPEN_ROUTE", commonServices: ["tcp 443"], commonServicesComplete: false })))
      .toContain("Passes: tcp 443 (some definitions not read)");
    expect(noteOf(pair(6, { verdict: "BLOCKED", routeReasons: ["NO_COMMON_SERVICE"] }))).toContain("No service passes every firewall");
  });
});

describe("TufinQueryPanel", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("lists the ready-made queries with one open and closes it", async () => {
    mockApi();
    render(<TufinQueryPanel rawAllowed={false} />);
    const entry = button(/Access check/);
    expect(entry).toHaveAttribute("aria-expanded", "true");
    expect(await screen.findByRole("region", { name: "Check with Tufin" })).toBeInTheDocument();
    fireEvent.click(entry);
    expect(screen.queryByRole("region", { name: "Check with Tufin" })).not.toBeInTheDocument();
  });

  it("says the connection is not set up, links to its settings card and asks nothing", async () => {
    mockApi({ enabled: false });
    render(<TufinQueryPanel rawAllowed={false} />);
    expect(await screen.findByText("The Tufin connection is not set up")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open Tufin integration" })).toHaveAttribute("href", "/admin/platform?section=tufin-integration");
    fireEvent.change(screen.getByLabelText("Access lines"), { target: { value: "192.0.2.1 198.51.100.20 TCP 443" } });
    expect(button("Ask")).toBeDisabled();
  });

  it("only reads for a session that may not run, as a masked view is", async () => {
    mockApi({ canRun: false, queries: [query({ saved: true, latestRun: run() })] });
    render(<TufinQueryPanel rawAllowed={false} />);
    expect(await screen.findByText(/this view only reads/)).toBeInTheDocument();
    expect(button("Ask")).toBeDisabled();
    expect(button("Results")).toBeEnabled();
    for (const name of ["Run", "Edit", "Retire", "New query"]) expect(screen.queryByRole("button", { name })).not.toBeInTheDocument();
  });

  it("shows a restriction, not a fault, when the session may not read", async () => {
    mockApi({ listStatus: 403 });
    render(<TufinQueryPanel rawAllowed={false} />);
    expect(await screen.findByText(/This account cannot view or change it/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Retry" })).not.toBeInTheDocument();
  });

  it("asks pasted lines as an unsaved check, names unread lines and shows the source, counts and blocking rules", async () => {
    const calls = mockApi({ queries: [query()] });
    render(<TufinQueryPanel rawAllowed={false} />);
    await ask();
    const created = calls.find(c => c.method === "POST" && c.url.endsWith(BASE))!;
    expect(created.body.save).toBe(false);
    expect(created.body.lines).toContain("192.0.2.1 198.51.100.20 TCP 443");
    expect(screen.getByText("Not read, so not asked: line 2.")).toBeInTheDocument();
    const source = document.querySelector("[data-run-source]")!;
    expect(source.textContent).toContain("Source: Tufin, read ");
    expect(source.textContent).toContain("Failed pairs: 1 of 3");
    expect(source.textContent).toContain("Excluded user rules: 2");

    const table = screen.getByRole("table", { name: "Access check results" });
    expect(within(table).getByText("BLOCKED")).toBeInTheDocument();
    expect(within(table).getByText("UNKNOWN")).toBeInTheDocument();
    expect(within(table).getByText("FAILED")).toBeInTheDocument();
    expect(within(table).getByText("FW-TANGO-04 rule 12 synthetic-rule-12")).toBeInTheDocument();
    expect(document.querySelector("[data-stat='Blocked'] [data-stat-figure]")).toHaveTextContent("1");

    fireEvent.click(button("Show rules of pair 1"));
    const detail = document.querySelector("[data-pair-detail='1']") as HTMLElement;
    expect(within(detail).getByText("BLOCKING")).toBeInTheDocument();
    expect(within(detail).getByText("NOTE")).toBeInTheDocument();
    expect([...detail.querySelectorAll("[data-firewall]")].map(e => e.getAttribute("data-firewall"))).toEqual(["FW-TANGO-04", "FW-TANGO-05"]);
    expect(detail.textContent).toContain("Rule uid synthetic-uid-12 · Tufin id 4712");
    expect(detail.textContent).toContain("Group members, source (2)");
    expect(detail.textContent).toContain("synthetic-group > synthetic-host: 192.0.2.10");
    expect(detail.textContent).toContain("+1 more");

    fireEvent.click(within(document.querySelector("[data-stat='Blocked']") as HTMLElement).getByRole("button", { name: "Show" }));
    expect(within(table).queryByText("FAILED")).not.toBeInTheDocument();
    expect(within(table).getByText("BLOCKED")).toBeInTheDocument();
  });

  it("saves the asked check under a name with the pasted text", async () => {
    const calls = mockApi({ queries: [query()] });
    render(<TufinQueryPanel rawAllowed={false} />);
    await ask("192.0.2.1 198.51.100.20 TCP 443");
    fireEvent.change(screen.getByLabelText("Save under a name"), { target: { value: "synthetic weekly" } });
    fireEvent.click(button("Save query"));
    await waitFor(() => expect(calls.some(c => c.method === "PUT")).toBe(true));
    expect(calls.find(c => c.method === "PUT")!.body).toEqual({ name: "synthetic weekly", lines: "192.0.2.1 198.51.100.20 TCP 443" });
  });

  it("opens a run that is still going, shows its progress and cancels it", async () => {
    const going = run({ state: "RUNNING", pairsTotal: 42, pairsDone: 12, pairsFailed: 0, verdicts: {}, finishedAt: null });
    const calls = mockApi({ queries: [query({ saved: true, latestRun: going })], runs: [going],
      pairs: [pair(1), pair(2, { state: "PENDING", verdict: null })] });
    render(<TufinQueryPanel rawAllowed={false} pollMs={60_000} />);
    expect(await screen.findByText("12 of 42 pairs")).toBeInTheDocument();
    expect(screen.getByText(/A large run takes minutes/)).toBeInTheDocument();
    expect(await screen.findByText("NOT ASKED")).toBeInTheDocument();
    expect(button("XLSX")).toBeDisabled();
    fireEvent.click(button("Cancel run"));
    await waitFor(() => expect(calls.some(c => c.url.endsWith("/cancel") && c.method === "POST")).toBe(true));
  });

  it("says a run with no pair has none and offers the remaining pairs of a failed run", async () => {
    const stopped = run({ state: "FAILED", failureCode: "TUFIN_UNREACHABLE", pairsDone: 0, pairsFailed: 0, verdicts: {}, readAt: null, firstReadAt: null });
    mockApi({ queries: [query({ saved: true, latestRun: stopped })], runs: [stopped], pairs: [] });
    render(<TufinQueryPanel rawAllowed={false} />);
    fireEvent.click(await screen.findByRole("button", { name: "Results" }));
    expect(await screen.findByText("No pair is stored for this run.")).toBeInTheDocument();
    expect(screen.getByText(/The run failed: TUFIN_UNREACHABLE/)).toBeInTheDocument();
    expect(document.querySelector("[data-run-source]")!.textContent).toContain("read not yet (UNKNOWN)");
    expect(button("Ask the remaining pairs")).toBeEnabled();
  });

  it("builds the export through the report pipeline, masked unless RAW is chosen", async () => {
    const calls = mockApi({ queries: [query({ saved: true, latestRun: run() })] });
    render(<TufinQueryPanel rawAllowed={false} />);
    fireEvent.click(await screen.findByRole("button", { name: "Results" }));
    expect(await screen.findByText("Exported files are masked for this account.")).toBeInTheDocument();
    fireEvent.click(button("XLSX"));
    expect(await screen.findByRole("link", { name: "Download" })).toHaveAttribute("href", "/api/v2/reports/runs/report-1/download");
    expect(calls.find(c => c.url.endsWith("/api/v2/reports/runs"))!.body).toEqual(
      { template_id: "ACC-01", access_run_id: RUN_ID, projection: "MASKED", format: "XLSX" });
  });

  it("refuses a bad address line of a new query by name before anything is sent", async () => {
    const calls = mockApi();
    render(<TufinQueryPanel rawAllowed={false} />);
    fireEvent.click(await screen.findByRole("button", { name: "New query" }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "synthetic lists" } });
    fireEvent.change(screen.getByLabelText("Sources"), { target: { value: "192.0.2.1\nhost-a" } });
    fireEvent.change(screen.getByLabelText("Destinations"), { target: { value: "198.51.100.20, 198.51.100.21" } });
    expect(screen.getByText('Sources: not an IPv4 address on line 2: "host-a".')).toBeInTheDocument();
    expect(button("Save")).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Sources"), { target: { value: "192.0.2.1\n192.0.2.1" } });
    expect(document.querySelector("[data-pair-count]")!.textContent).toContain("Sources: 1 · destinations: 2 · pairs: 2");
    fireEvent.click(button("Save"));
    await waitFor(() => expect(calls.some(c => c.method === "POST" && c.url.endsWith(BASE))).toBe(true));
    expect(calls.find(c => c.method === "POST" && c.url.endsWith(BASE))!.body).toEqual(
      { name: "synthetic lists", sources: ["192.0.2.1"], destinations: ["198.51.100.20", "198.51.100.21"], service: "any" });
  });
});
