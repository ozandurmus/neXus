import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { SOURCE_REACH_LIMITATION, SourceReachPanel } from "../src/product-modules/policy/SourceReachPanel";
import type { SourceReachAnswer, SourceReachResult, SourceReachRow, SourceReachValue } from "../src/auth/adminApi";

const port = (verdict: "PASSES" | "DROPPED", ports: string, rule: string) => ({
  verdict, ports: [ports], addresses: "198.51.100.7", reason: null,
  rule: { ruleId: `edge-id/${rule}`, ruleNumber: "1", ruleName: rule, section: "" },
});
const cell = (policyId: string, value: SourceReachValue, ports: ReturnType<typeof port>[] = []) =>
  ({ policyId, value, reasons: value === "UNKNOWN" ? ["zone evidence not collected"] : [], ports });
const row = (destination: string, result: SourceReachResult, behind: string | null, others: number[]): SourceReachRow => ({
  group: 0, ruleId: "entry-id/web", ruleNumber: "12", ruleName: "RULE-WEB", section: "", sourceProven: true, needsUser: false, destination,
  addresses: "198.51.100.7", services: ["tcp/443", "tcp/8080"], state: "COMPARED", result, behind, crossed: [], firewallNote: null, entry: 0, others,
});

const answer: SourceReachAnswer = {
  computedAt: "2026-12-24T10:00:00Z", limitation: "",
  counts: { reachable: 0, partly: 1, blocked: 0, undecided: 1, notCompared: 0, reasons: [] },
  userCounts: { reachable: 0, partly: 0, blocked: 0, undecided: 0, notCompared: 0, reasons: [], rows: 0 }, userMoreRows: 0,
  oldestSnapshot: "2026-12-20T10:00:00Z", snapshotsUsed: 3, snapshotsOfUnknownAge: 0,
  oldestInventory: "2026-12-23T10:00:00Z", firewallsWithoutInventory: 0, firewallsInPolicies: 3,
  columns: [
    { policyId: "edge-id", label: "POL-EDGE [FW-TANGO-04]", destinationsBehind: 1, collectedAt: "2026-12-20T10:00:00Z" },
    { policyId: "other-id", label: "POL-OTHER [FW-BRAVO-02]", destinationsBehind: 0, collectedAt: "2026-12-21T10:00:00Z" },
  ],
  groups: [{ sources: ["192.0.2.10"], entryPolicyId: "entry-id", entryPolicy: "POL-ENTRY [FW-JULIET-06]", entryRules: 1,
    destinationAnyRules: 0, destinationsNotComputed: 0, userEntryRules: 0, userDestinationAnyRules: 0, userDestinationsNotComputed: 0 }],
  rows: [row("SRV-WEB", "PARTLY", "edge-id", [1, 2]), row("SRV-LOST", "UNKNOWN", null, [3, 2])],
  cells: [
    cell("entry-id", "PASSES", [port("PASSES", "tcp/443", "RULE-ENTRY")]),
    cell("edge-id", "PARTLY", [port("PASSES", "tcp/443", "RULE-EDGE"), port("DROPPED", "tcp/8080", "RULE-CLEANUP")]),
    cell("other-id", "BLOCKED"),
    cell("edge-id", "UNKNOWN"),
  ],
  moreRows: 0, unresolved: [], unreadable: [], sourcesBeyondLimit: 0, maxSources: 20, policiesNotRead: [],
  tufin: { accesses: 0, requests: [], beyondLimit: 0, answered: 0, failed: 0 }, dataCenterTableUnread: false,
  policiesWithoutNetworks: [], firewallPolicies: 3, allFirewalls: true, policiesNotEvaluated: [],
};

// The second step: two destinations whose firewall nothing on file names.
const RUN_ID = "22222222-aaaa-4bbb-8ccc-000000000002";
const toAsk: SourceReachAnswer = {
  ...answer,
  rows: [answer.rows[0], { ...answer.rows[1], firewallNote: "Firewall in front: not known: not asked in Tufin" }],
  tufin: { accesses: 2, requests: ["192.0.2.10 198.51.100.7 tcp 443\n192.0.2.10 198.51.100.9 any"], beyondLimit: 0, answered: 0, failed: 0 },
};
const asked: SourceReachAnswer = {
  ...answer,
  counts: { reachable: 1, partly: 1, blocked: 0, undecided: 0, notCompared: 0, reasons: [] },
  rows: [answer.rows[0], {
    ...answer.rows[1], result: "NO_OTHER_FIREWALL", firewallNote: "Firewall in front: Tufin's opinion: no other firewall",
  }],
  tufin: { accesses: 0, requests: [], beyondLimit: 0, answered: 2, failed: 1 },
};

/** The access path report beside the source reach stub; `start` holds the run back until the test lets it go. */
function stubTufin(enabled: boolean, start: Promise<unknown> = Promise.resolve()) {
  const calls: Call[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const path = String(input).split("?")[0];
    const body = typeof init?.body === "string" ? JSON.parse(init.body) as Record<string, unknown> : null;
    calls.push({ path, body });
    if (path.endsWith("/api/v2/policy/devices")) return json({ policies: [], devices: [] });
    if (path.endsWith("/api/v2/policy/source-reach")) return json(body?.tufinRuns ? asked : toAsk);
    if (path.endsWith("/api/v2/access-path-reports")) {
      return init?.method === "POST" ? json({ query: { queryId: "query-1" } }) : json({ enabled, canRun: true, queries: [] });
    }
    if (path.endsWith("/queries/query-1/runs")) {
      await start;
      return json({ run: { runId: RUN_ID, state: "DONE", pairsDone: 2, pairsTotal: 2, failureCode: null } });
    }
    if (path.endsWith("/api/v2/reports/runs")) return json({ run_id: "11111111-run", state: "SUCCEEDED", downloadable: true, error_code: null });
    return json({});
  }));
  return calls;
}

const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers });

interface Call { readonly path: string; readonly body: Record<string, unknown> | null }

function stub(reach: (body: Record<string, unknown>) => Response) {
  const calls: Call[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const path = String(input).split("?")[0];
    const body = typeof init?.body === "string" ? JSON.parse(init.body) as Record<string, unknown> : null;
    calls.push({ path, body });
    if (path.endsWith("/api/v2/policy/devices")) return json({ policies: [], devices: [] });
    if (path.endsWith("/api/v2/policy/source-reach")) return reach(body ?? {});
    if (path.endsWith("/api/v2/reports/runs")) return json({ run_id: "11111111-run", state: "SUCCEEDED", downloadable: true, error_code: null });
    return json({});
  }));
  return calls;
}

async function show(sources = "192.0.2.10") {
  render(<ThemeProvider theme={m3Theme}><SourceReachPanel /></ThemeProvider>);
  fireEvent.change(screen.getByLabelText("Source addresses"), { target: { value: sources } });
  fireEvent.click(screen.getByRole("button", { name: "Show" }));
}

const matrix = () => screen.getByRole("table", { name: "Source reach matrix" });
const headers = () => within(matrix()).getAllByRole("columnheader").map(h => h.textContent ?? "");

afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); window.history.replaceState(null, "", "/"); });

describe("Source reach", () => {
  it("opens with the four numbers, the limitation with the age of the oldest snapshot, and only the firewall in front", async () => {
    const calls = stub(() => json(answer));
    await show();
    expect(await screen.findByRole("group", { name: "destinations partly reachable: 1" })).toBeInTheDocument();
    expect(screen.getByRole("group", { name: "destinations reachable: 0" })).toBeInTheDocument();
    expect(screen.getByRole("group", { name: "destinations blocked: 0" })).toBeInTheDocument();
    expect(screen.getByRole("group", { name: "destinations not known: 1" })).toBeInTheDocument();
    expect(screen.getByTestId("source-reach-limitation")).toHaveTextContent(SOURCE_REACH_LIMITATION);
    expect(screen.getByTestId("source-reach-limitation")).toHaveTextContent(/Oldest policy snapshot used: \d+ d ago/);
    expect(headers().some(h => h.startsWith("POL-EDGE"))).toBe(true);
    expect(headers().some(h => h.startsWith("POL-OTHER"))).toBe(false);
    // A destination whose firewall is not proven stays on the screen and says so.
    expect(within(matrix()).getByText("Firewall in front: not known from the inventory")).toBeInTheDocument();
    // An empty entry policy is not sent: it is found by the server.
    expect(calls.find(c => c.path.endsWith("/source-reach"))?.body).toEqual({ sources: "192.0.2.10" });
  });

  it("shows every firewall or only the problems on request, and searches the text", async () => {
    stub(() => json(answer));
    await show();
    await screen.findByRole("table", { name: "Source reach matrix" });
    fireEvent.click(screen.getByRole("button", { name: "All firewalls" }));
    expect(headers().some(h => h.startsWith("POL-OTHER"))).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Behind the destination" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "Only blocked or partly" }));
    expect(within(matrix()).queryByText("SRV-LOST")).not.toBeInTheDocument();
    expect(screen.getByText(/1 undecided rows are hidden/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("checkbox", { name: "Only blocked or partly" }));
    fireEvent.change(screen.getByLabelText("Search the matrix"), { target: { value: "srv-lost" } });
    expect(within(matrix()).queryByText("SRV-WEB")).not.toBeInTheDocument();
    expect(within(matrix()).getByText("SRV-LOST")).toBeInTheDocument();
  });

  it("names the firewalls the first answer did not evaluate and asks for all of them when they are opened", async () => {
    const first: SourceReachAnswer = {
      ...answer, allFirewalls: false, policiesNotEvaluated: ["POL-OTHER [FW-BRAVO-02]"],
      columns: [answer.columns[0]], rows: [{ ...answer.rows[0], others: [1] }, { ...answer.rows[1], others: [] }],
    };
    const calls = stub(body => json(body.allFirewalls ? answer : first));
    await show();
    expect(await screen.findByTestId("source-reach-not-evaluated"))
      .toHaveTextContent("1 of 3 firewall policies are not evaluated yet: POL-OTHER [FW-BRAVO-02].");
    expect(calls.filter(c => c.path.endsWith("/source-reach"))).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "All firewalls" }));
    await waitFor(() => expect(headers().some(h => h.startsWith("POL-OTHER"))).toBe(true));
    expect(screen.queryByTestId("source-reach-not-evaluated")).not.toBeInTheDocument();
    expect(calls.filter(c => c.path.endsWith("/source-reach")).map(c => c.body))
      .toEqual([{ sources: "192.0.2.10" }, { sources: "192.0.2.10", allFirewalls: true }]);
  });

  it("keeps the first answer when all firewalls cannot be evaluated, and words no missing cell as an answer", async () => {
    const first: SourceReachAnswer = { ...answer, allFirewalls: false, policiesNotEvaluated: [],
      rows: [answer.rows[0], { ...answer.rows[1], others: [3] }] };
    stub(body => body.allFirewalls
      ? json({ error: "SOURCE_REACH_TIME_LIMIT", message: "This answer takes longer than the screen waits." }, 503) : json(first));
    await show();
    await screen.findByRole("table", { name: "Source reach matrix" });
    fireEvent.click(screen.getByRole("button", { name: "All firewalls" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("All firewalls were not evaluated");
    expect(within(matrix()).getByText("not evaluated")).toBeInTheDocument();
    expect(screen.getByRole("group", { name: "destinations partly reachable: 1" })).toBeInTheDocument();
  });

  it("opens the ports of a cell with the deciding rule of each, linked to the rule list", async () => {
    stub(() => json(answer));
    await show();
    fireEvent.click(await screen.findByRole("button", { name: "SRV-WEB at POL-EDGE [FW-TANGO-04]: partly. Show ports" }));
    const ports = screen.getByRole("table", { name: "Ports and deciding rules" });
    expect(within(ports).getByText("tcp/8080")).toBeInTheDocument();
    expect(within(ports).getByText("dropped")).toBeInTheDocument();
    expect(within(ports).getByRole("link", { name: "rule 1 RULE-CLEANUP" }))
      .toHaveAttribute("href", "?screen=policy&policy_id=edge-id&rule=edge-id%2FRULE-CLEANUP");
  });

  it("never paints or words an unknown answer as passing", async () => {
    stub(() => json(answer));
    await show();
    await screen.findByRole("table", { name: "Source reach matrix" });
    fireEvent.click(screen.getByRole("button", { name: "All firewalls" }));
    const unknown = screen.getByRole("button", { name: "SRV-LOST at POL-EDGE [FW-TANGO-04]: unknown. Show ports" });
    expect(unknown).toHaveAttribute("data-value", "UNKNOWN");
    expect(unknown).toHaveTextContent("unknown");
    expect(unknown).not.toHaveTextContent("passes");
    const lost = matrix().querySelector('[data-row="SRV-LOST"]') as HTMLElement;
    expect(lost.querySelector('td [data-value="UNKNOWN"]')).not.toBeNull();
    fireEvent.click(unknown);
    expect(screen.getByText("Unknown for every port: zone evidence not collected.")).toBeInTheDocument();
  });

  it("keeps a wide matrix inside its own scrolling region, reachable by keyboard", async () => {
    stub(() => json(answer));
    await show();
    const region = await screen.findByRole("region", { name: "Source reach matrix, scrolls sideways" });
    expect(region).toHaveAttribute("tabindex", "0");
    expect(region).toContainElement(matrix());
    expect(getComputedStyle(region).overflow).toBe("auto");
  });

  it("tells a masked session how its typing is read and shows the server's pseudonyms", async () => {
    stub(() => json(answer, 200, { "X-Nexus-Masked": "true" }));
    await show();
    expect(await screen.findByText(/This session sees masked values/)).toBeInTheDocument();
    expect(matrix()).toHaveTextContent("POL-EDGE [FW-TANGO-04]");
  });

  it("states the time limit in plain words and offers the report with the same input", async () => {
    const message = "This answer takes longer than the 30 seconds the screen waits. The SRC-01 report computes the same answer without this limit.";
    const calls = stub(() => json({ error: "SOURCE_REACH_TIME_LIMIT", message }, 503));
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    await show();
    expect(await screen.findByText(message)).toBeInTheDocument();
    expect(screen.queryByRole("group", { name: /destinations reachable/ })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Export" }));
    await screen.findByText(/Excel report downloaded/);
    expect(calls.find(c => c.path.endsWith("/reports/runs"))?.body)
      .toEqual({ template_id: "SRC-01", source_addresses: "192.0.2.10", projection: "MASKED", format: "XLSX" });
  });

  it("offers the candidate entry policies as choices and runs again with the chosen one", async () => {
    const open: SourceReachAnswer = { ...answer, groups: [], rows: [], cells: [], columns: [],
      counts: { reachable: 0, partly: 0, blocked: 0, undecided: 0, notCompared: 0, reasons: [] },
      unresolved: [{ source: "192.0.2.10", why: "SEVERAL_OWNERS", message: "several policies have a firewall with an interface on its network",
        candidates: [{ policyId: "entry-id", label: "POL-ENTRY [FW-JULIET-06]" }], moreCandidates: 0 }] };
    const calls = stub(body => json(body.policyId ? answer : open));
    await show();
    const choice = await screen.findByRole("button", { name: "Enter at POL-ENTRY [FW-JULIET-06]" });
    // Nothing was computed: no number may read as "nothing is blocked".
    expect(screen.queryByRole("group", { name: /destinations blocked/ })).not.toBeInTheDocument();
    fireEvent.click(choice);
    expect(await screen.findByRole("table", { name: "Source reach matrix" })).toBeInTheDocument();
    expect(calls.filter(c => c.path.endsWith("/source-reach")).map(c => c.body))
      .toEqual([{ sources: "192.0.2.10" }, { sources: "192.0.2.10", policyId: "entry-id" }]);
  });

  it("says what an empty answer means", async () => {
    stub(() => json({ ...answer, rows: [], cells: [], counts: { reachable: 0, partly: 0, blocked: 0, undecided: 0, notCompared: 0, reasons: [] },
      groups: [{ ...answer.groups[0], entryRules: 0, destinationAnyRules: 2 }] }));
    await show();
    expect(await screen.findByText(/no permit rule of POL-ENTRY \[FW-JULIET-06\] matches/)).toBeInTheDocument();
    expect(screen.getByText(/2 permit rules allow destination ANY/)).toBeInTheDocument();
    expect(screen.getByTestId("source-reach-no-rows")).toHaveTextContent("No destination");
  });

  it("shows the rules answer first, then asks Tufin and finishes with what it said", async () => {
    let release = () => {};
    const calls = stubTufin(true, new Promise<void>(resolve => { release = resolve; }));
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    await show();
    expect(await screen.findByText(/Step 2 of 2: asking Tufin, 0 of 2/)).toBeInTheDocument();
    // The answer from the rules is already on the screen.
    expect(matrix()).toHaveTextContent("Firewall in front: not known: not asked in Tufin");
    expect(screen.getByRole("button", { name: "Export" })).toBeDisabled();
    release();
    await waitFor(() => expect(matrix()).toHaveTextContent("Firewall in front: Tufin's opinion: no other firewall"));
    expect(screen.queryByText(/asking Tufin/)).not.toBeInTheDocument();
    expect(within(matrix()).getByText("no other firewall")).toHaveAttribute("data-value", "NO_OTHER_FIREWALL");
    expect(screen.getByText("Tufin did not answer 1 of 3 accesses; those rows say so.")).toBeInTheDocument();
    expect(calls.find(c => c.path.endsWith("/api/v2/access-path-reports") && c.body)?.body)
      .toEqual({ name: "Source reach", lines: toAsk.tufin.requests[0], save: false });
    expect(calls.filter(c => c.path.endsWith("/source-reach")).map(c => c.body))
      .toEqual([{ sources: "192.0.2.10" }, { sources: "192.0.2.10", tufinRuns: RUN_ID }]);
    await waitFor(() => expect(screen.getByRole("button", { name: "Export" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Export" }));
    await screen.findByText(/Excel report downloaded/);
    expect(calls.find(c => c.path.endsWith("/reports/runs"))?.body)
      .toEqual({ template_id: "SRC-01", source_addresses: "192.0.2.10", tufin_runs: RUN_ID, projection: "MASKED", format: "XLSX" });
  });

  it("leaves the rows not known with the Tufin connection off", async () => {
    const calls = stubTufin(false);
    await show();
    expect(await screen.findByText("The Tufin connection is off.")).toBeInTheDocument();
    expect(matrix()).toHaveTextContent("Firewall in front: not known: not asked in Tufin");
    expect(screen.getByText(/2 accesses to destinations whose firewall is not known have not been asked/)).toBeInTheDocument();
    expect(calls.filter(c => c.path.endsWith("/source-reach"))).toHaveLength(1);
    expect(calls.some(c => c.path.endsWith("/runs"))).toBe(false);
  });

  it("says how many firewall policies have no known network and names them", async () => {
    stub(() => json({ ...answer, policiesWithoutNetworks: ["POL-VIRTUAL [FW-TANGO-04]"] }));
    await show();
    expect(await screen.findByText(/1 of 3 firewall policies have no known network: POL-VIRTUAL \[FW-TANGO-04\]\./)).toBeInTheDocument();
  });

  it("does not send an empty list", async () => {
    const calls = stub(() => json(answer));
    render(<ThemeProvider theme={m3Theme}><SourceReachPanel /></ThemeProvider>);
    expect(screen.getByRole("button", { name: "Show" })).toBeDisabled();
    await waitFor(() => expect(calls.length).toBeGreaterThan(0));
    expect(calls.some(c => c.path.endsWith("/source-reach"))).toBe(false);
  });

  it("keeps the rules for named users closed, apart from the numbers, and says the most frequent reasons", async () => {
    const userRow: SourceReachRow = { ...row("SRV-STAFF", "UNKNOWN", null, []), ruleId: "entry-id/staff", ruleNumber: "3",
      needsUser: true, sourceProven: false };
    stub(() => json({ ...answer, rows: [...answer.rows, userRow],
      counts: { ...answer.counts, reasons: [{ reason: "zone evidence not collected", rows: 1 }] },
      userCounts: { ...answer.userCounts, undecided: 1, rows: 4, reasons: [{ reason: "user or category constraint", rows: 1 }] },
      groups: [{ ...answer.groups[0], userEntryRules: 1, userDestinationsNotComputed: 3 }] }));
    await show();
    expect(await screen.findByTestId("source-reach-reasons")).toHaveTextContent("Not known, most often: zone evidence not collected (1).");
    expect(screen.getByRole("group", { name: "destinations not known: 1" })).toBeInTheDocument();
    const apart = screen.getByRole("region", { name: "Rules for named users only" });
    expect(apart).toHaveTextContent("4 destinations, +3 of them not computed");
    expect(apart).toHaveTextContent("These rules apply only to the named users; the address alone does not decide them.");
    expect(screen.queryByText("SRV-STAFF")).not.toBeInTheDocument();
    fireEvent.click(within(apart).getByRole("button", { name: "Show named-user rules" }));
    const table = within(apart).getByRole("table", { name: "Source reach matrix, named users" });
    expect(table).toHaveTextContent("SRV-STAFF");
    expect(table).not.toHaveTextContent("SRV-WEB");
    expect(matrix()).not.toHaveTextContent("SRV-STAFF");
  });

  it("says per layer what is known under a row a later layer leaves not known", async () => {
    const words = "Layer 1 permits by rule 5. Layer 2 (Apps): not known, dynamic or unsupported object type.";
    stub(() => json({ ...answer, rows: [answer.rows[1]], cells: [{ ...answer.cells[0], value: "UNKNOWN", layerWords: words },
      ...answer.cells.slice(1)] }));
    await show();
    expect(await screen.findByText(`Entry policy: ${words}`)).toBeInTheDocument();
  });

  it("asks for the policies a time-limited answer did not evaluate and joins the two parts", async () => {
    const first: SourceReachAnswer = { ...answer, policiesNotEvaluated: ["POL-OTHER [FW-BRAVO-02]"], resume: "v1.token",
      evaluatedPolicyIds: ["edge-id"], columns: [answer.columns[0]],
      rows: [{ ...answer.rows[0], others: [1] }, { ...answer.rows[1], others: [3] }] };
    const rest: SourceReachAnswer = { ...answer, rows: [{ ...answer.rows[0], others: [1] }, { ...answer.rows[1], others: [1] }],
      cells: [answer.cells[0], answer.cells[2]], columns: [answer.columns[1]] };
    const calls = stub(body => json(body.resume ? rest : body.allFirewalls ? first : { ...first, allFirewalls: false, resume: undefined }));
    await show();
    await screen.findByRole("table", { name: "Source reach matrix" });
    fireEvent.click(screen.getByRole("button", { name: "All firewalls" }));
    expect(await screen.findByTestId("source-reach-not-evaluated"))
      .toHaveTextContent("1 of 3 firewall policies are not evaluated yet: POL-OTHER [FW-BRAVO-02].");
    fireEvent.click(screen.getByRole("button", { name: "Evaluate the remaining 1 policies" }));
    await waitFor(() => expect(headers().some(h => h.startsWith("POL-OTHER"))).toBe(true));
    expect(headers().some(h => h.startsWith("POL-EDGE"))).toBe(true);
    expect(screen.queryByTestId("source-reach-not-evaluated")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "SRV-WEB at POL-EDGE [FW-TANGO-04]: partly. Show ports" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "SRV-WEB at POL-OTHER [FW-BRAVO-02]: blocked. Show ports" })).toBeInTheDocument();
    expect(calls.filter(c => c.path.endsWith("/source-reach")).at(-1)?.body)
      .toEqual({ sources: "192.0.2.10", allFirewalls: true, answeredPolicies: ["edge-id"], resume: "v1.token" });
  });
});
