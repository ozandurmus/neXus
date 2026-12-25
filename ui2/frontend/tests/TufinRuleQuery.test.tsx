import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { TufinQueryPanel } from "../src/app-shell/reports/tufin/TufinQueryPanel";
import { DEFAULT_PORTS, NEW_FORM, formOf, requestOf } from "../src/app-shell/reports/tufin/ruleQueryModel";
import type { RuleQueryFirewall, RuleQueryRow, RuleQueryRun } from "../src/modules/reporting/ruleQueryApi";

// Synthetic names and documentation addresses only.
const BASE = "/api/v2/access-path-reports/rule-queries";
const RUN_ID = "66666666-7777-8888-9999-000000000000";

const run: RuleQueryRun = {
  runId: RUN_ID, type: "OPEN_FROM_INTERNET",
  input: { type: "OPEN_FROM_INTERNET", targets: ["FW-TANGO-04", "FW-TANGO-05", "FW-TANGO-06"], ports: ["22", "3389"] },
  state: "DONE", failureCode: null, requestedAt: "2026-12-24T08:00:00Z", finishedAt: "2026-12-24T08:05:00Z", cancelRequested: false,
  firewallsTotal: 2, firewallsRead: 1, firewallsNotRead: 1, firstReadAt: "2026-12-24T08:01:00Z", readAt: "2026-12-24T08:01:00Z",
};

const firewalls: RuleQueryFirewall[] = [
  { firewallNo: 1, firewall: "FW-TANGO-04", vendor: "Checkpoint", domain: null, state: "DONE", notReadReason: null,
    readAt: "2026-12-24T08:01:00Z", counts: { rulesRead: 40, hits: { ANY_SOURCE: 3, SPECIFIC_EXTERNAL_SOURCE: 1 },
      nonWeb: { ANY_SOURCE: 2 }, excludedUserRules: 4, leftOut: { DESTINATION_NOT_OWN: 5 }, notEvaluated: 1 } },
  { firewallNo: 2, firewall: "FW-TANGO-05", vendor: "Cisco", domain: null, state: "NOT_READ",
    notReadReason: "NO_ACCESS_LIST_BINDINGS", readAt: null },
];

const row: RuleQueryRow = {
  group: "ANY_SOURCE", notEvaluatedReasons: [], firewall: "FW-TANGO-04", vendor: "Checkpoint", policy: "synthetic-policy",
  ruleNumber: "12", ruleName: "synthetic-rule-12", ruleUid: "synthetic-uid-12", tufinRuleId: "4712", action: "Accept",
  ruleType: null, sources: ["Any"], sourceNegated: false, sourceZones: [], destinations: ["synthetic-group"],
  destinationNegated: false, destinationZones: [], sourceZoneType: "ANY", destinationZoneType: "INTERNAL",
  ownNetworks: ["198.51.100.0/24"], openPorts: ["tcp/22"], opensNonWeb: true, services: ["synthetic-ssh"], serviceNegated: false,
  applications: [], urlCategories: [], sourceMembers: { total: 0, members: [] },
  destinationMembers: { total: 3, members: [{ group: "synthetic-group", member: "synthetic-host", value: "198.51.100.20",
    path: ["synthetic-group"] }] },
  serviceMembers: null, coveringDrop: { ruleNumber: "3", name: "synthetic-drop", uid: "synthetic-uid-3" },
  comment: "synthetic comment", askedSources: [], askedDestinations: [],
};

interface Call { readonly url: string; readonly method: string; readonly body: any }

function mockApi(options: { canRun?: boolean; saved?: unknown[]; runs?: RuleQueryRun[] } = {}): Call[] {
  const calls: Call[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    const reply = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status, headers: { "Content-Type": "application/json" } });
    if (url.includes("/session/status")) return reply({ csrf_token: "csrf-test-token" });
    calls.push({ url, method, body });
    if (url.endsWith(BASE) && method === "GET") {
      return reply({ source: "TUFIN", enabled: true, canRun: options.canRun ?? true, runs: options.runs ?? [], saved: options.saved ?? [] });
    }
    if (url.endsWith(BASE) && method === "POST") return reply({ run, warnings: ["NO_PUBLIC_NETWORKS_GIVEN"] });
    if (url.endsWith(`${BASE}/saved`)) {
      return reply({ query: { queryId: "saved-1", name: body.name, input: body.query, updatedAt: null }, warnings: [] });
    }
    if (url.endsWith(`${BASE}/${RUN_ID}`)) {
      return reply({ run, unknownTargets: ["FW-TANGO-06"], repeatedNames: [], targetsNotTaken: 0, warnings: [], firewalls });
    }
    if (url.includes(`${BASE}/${RUN_ID}/rows`)) return reply({ rows: [row], more: false, pageSize: 200 });
    if (url.endsWith("/api/v2/reports/runs")) return reply({ run_id: "report-1", state: "SUCCEEDED", downloadable: true });
    return reply({}, 404);
  });
  return calls;
}

async function openQuery() {
  render(<TufinQueryPanel rawAllowed={false} />);
  fireEvent.click(screen.getByRole("button", { name: /Open from the internet/ }));
  return await screen.findByLabelText("Firewalls or policies");
}

describe("ready-made rule queries", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("keeps the form of a query through the stored input", () => {
    const request = requestOf("OPEN_FROM_INTERNET", { ...NEW_FORM, targets: "FW-TANGO-04; FW-TANGO-05\nFW-TANGO-04",
      publicNetworks: "203.0.113.0/24 198.51.100.7", includeInterfaceNetworks: false });
    expect(request.targets).toEqual(["FW-TANGO-04", "FW-TANGO-05"]);
    expect(request.ports).toEqual(["21", "22", "23", "80", "389", "3389", "8080"]);
    expect(request.publicNetworks).toEqual(["203.0.113.0/24", "198.51.100.7"]);
    expect(request.leaveOutUserRules).toBe(true);
    const { includeInterfaceNetworks, ...stored } = request;
    expect(includeInterfaceNetworks).toBe(false);
    expect(requestOf("OPEN_FROM_INTERNET", formOf({ ...stored, leaveOutInterfaceNetworks: true }))).toEqual(request);
  });

  it("starts with the default ports, runs the pasted names and saves them under a name", async () => {
    const calls = mockApi();
    const names = await openQuery();
    expect(screen.getByLabelText("Ports")).toHaveValue(DEFAULT_PORTS);
    expect(screen.getByRole("button", { name: "Run" })).toBeDisabled();
    fireEvent.change(names, { target: { value: "FW-TANGO-04\nFW-TANGO-05" } });
    fireEvent.change(screen.getByLabelText("Own public networks"), { target: { value: "203.0.113.0/24" } });
    fireEvent.change(screen.getByLabelText("Save under a name"), { target: { value: "synthetic weekly" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save query" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save query" }));
    await waitFor(() => expect(calls.some(c => c.url.endsWith(`${BASE}/saved`))).toBe(true));
    expect(calls.find(c => c.url.endsWith(`${BASE}/saved`))!.body.name).toBe("synthetic weekly");
    await waitFor(() => expect(screen.getByRole("button", { name: "Run" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Run" }));
    await waitFor(() => expect(calls.some(c => c.method === "POST" && c.url.endsWith(BASE))).toBe(true));
    expect(calls.find(c => c.method === "POST" && c.url.endsWith(BASE))!.body).toMatchObject({
      type: "OPEN_FROM_INTERNET", targets: ["FW-TANGO-04", "FW-TANGO-05"], publicNetworks: ["203.0.113.0/24"],
      leaveOutUserRules: true, includeInterfaceNetworks: true,
    });
    expect(await screen.findByText("No own public network was given.")).toBeInTheDocument();
  });

  it("names unknown and unread firewalls above the tables, filters by a count and opens a rule with its members", async () => {
    const calls = mockApi({ runs: [run] });
    await openQuery();
    fireEvent.click(screen.getByRole("button", { name: "Results" }));
    expect(await screen.findByText(/Names not found in Tufin \(1\): FW-TANGO-06/)).toBeInTheDocument();
    expect(document.querySelector("[data-not-read]")!.textContent).toContain("without 1 firewalls");
    expect(document.querySelector("[data-not-read]")!.textContent).toContain("NO_ACCESS_LIST_BINDINGS");
    expect(document.querySelector("[data-stat='Any source'] [data-stat-figure]")).toHaveTextContent("3");
    expect(document.querySelector("[data-stat='Any source, non-web'] [data-stat-figure]")).toHaveTextContent("2");
    const summary = screen.getByRole("table", { name: "Summary per firewall" });
    expect(within(summary).getByText("NOT READ")).toBeInTheDocument();

    fireEvent.click(within(summary).getByRole("button", { name: "Show non-web rules of FW-TANGO-04: 2" }));
    await waitFor(() => expect(calls.some(c => c.url.includes("firewall=1&section=HIT&group=ANY_SOURCE&nonWeb=true"))).toBe(true));
    fireEvent.click(await screen.findByRole("button", { name: "Show details of rule 12 on FW-TANGO-04" }));
    const detail = document.querySelector("[data-rule-detail]") as HTMLElement;
    expect(detail.textContent).toContain("synthetic-group > synthetic-host: 198.51.100.20");
    expect(detail.textContent).toContain("+2 more");
    expect(detail.textContent).toContain("4712");
    expect(detail.textContent).toContain("synthetic-drop");

    await waitFor(() => expect(screen.getByRole("button", { name: "XLSX" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "XLSX" }));
    expect(await screen.findByRole("link", { name: "Download" })).toBeInTheDocument();
    expect(calls.find(c => c.url.endsWith("/api/v2/reports/runs"))!.body).toEqual(
      { template_id: "EXP-01", access_run_id: RUN_ID, projection: "MASKED", format: "XLSX" });
  });

  it("says on a rule's line where its application default ports came from and which are not known", async () => {
    mockApi({ runs: [run] });
    const rows = vi.mocked(globalThis.fetch).getMockImplementation()!;
    vi.mocked(globalThis.fetch).mockImplementation(async (input, init) => String(input).includes(`${BASE}/${RUN_ID}/rows`)
      ? new Response(JSON.stringify({ rows: [{ ...row, defaultPortsReadAt: "2026-12-24T08:00:00Z",
        unknownPortApplications: ["synthetic-app"] }], more: false, pageSize: 200 }),
      { status: 200, headers: { "Content-Type": "application/json" } })
      : rows(input, init));
    await openQuery();
    fireEvent.click(screen.getByRole("button", { name: "Results" }));
    const listed = await screen.findByRole("table", { name: "Listed rules" });
    expect(listed.textContent).toContain("application's default ports from Overwatch's Panorama read of");
    expect(listed.textContent).toContain("default ports not known for synthetic-app");
  });

  it("says what a name was resolved to, what is not known and which close names were not used", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      const reply = (value: unknown) => new Response(JSON.stringify(value), { status: 200, headers: { "Content-Type": "application/json" } });
      if (url.endsWith(BASE)) return reply({ source: "TUFIN", enabled: true, canRun: true, runs: [run], saved: [] });
      if (url.includes("/rows")) return reply({ rows: [], more: false, pageSize: 200 });
      return reply({
        run, unknownTargets: ["FW-TANGO-4"], repeatedNames: [], targetsNotTaken: 0, warnings: [],
        firewalls: [{ ...firewalls[0]!, askedAs: [{ name: "synthetic-policy-a", via: "POLICY", byAddress: false },
          { name: "synthetic-policy-c", via: "POLICY_TARGET_NAME", byAddress: false }],
          installedPolicy: "synthetic-policy-b", boundFirewalls: 2, ownNetworksUnknown: 1, sameRulesListedElsewhere: 3 }],
        totals: { namesAsked: 2, namesResolved: 1, namesUnknown: 1, firewallsRead: 1, firewallsNotRead: 0 },
        ownNetworkGaps: [{ firewall: "DG-SYNTHETIC", bound: 2, unknown: 1, boundToAll: false }],
        policyGaps: [{ name: "synthetic-policy-a", bound: 3, notInTufin: 2, boundToAll: false }],
        suggestions: [{ asked: "FW-TANGO-4", close: [{ name: "FW-TANGO-04", kind: "TUFIN" }] }],
      });
    });
    await openQuery();
    fireEvent.click(screen.getByRole("button", { name: "Results" }));
    await screen.findByRole("table", { name: "Summary per firewall" });
    expect(document.querySelector("[data-run-totals]")!.textContent).toContain("2 names asked · 1 resolved · 1 unknown");
    expect(document.querySelector("[data-unknown-names]")!.textContent).toContain("close names, not used: FW-TANGO-04");
    expect(document.querySelector("[data-own-network-gaps]")!.textContent)
      .toContain("DG-SYNTHETIC: own networks not known for 1 of 2 firewalls");
    expect(document.querySelector("[data-policy-gaps]")!.textContent).toContain("2 of 3 bound firewalls");
    const summary = screen.getByRole("table", { name: "Summary per firewall" });
    expect(summary.textContent).toContain("asked synthetic-policy-a: an Overwatch policy → FW-TANGO-04");
    expect(summary.textContent).toContain("asked synthetic-policy-c: an Overwatch policy, by the name of its installation target");
    expect(summary.textContent).toContain("the rules are of the installed policy, not the asked one");
    expect(summary.textContent).toContain("own networks not known for 1 of 2 firewalls");
    expect(summary.textContent).toContain("3 rules are the same as on another line");
  });

  it("says on the line and above the table that a firewall was judged with the public networks only", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      const reply = (value: unknown) => new Response(JSON.stringify(value), { status: 200, headers: { "Content-Type": "application/json" } });
      if (url.endsWith(BASE)) return reply({ source: "TUFIN", enabled: true, canRun: true, runs: [run], saved: [] });
      if (url.includes("/rows")) return reply({ rows: [], more: false, pageSize: 200 });
      return reply({
        run, unknownTargets: [], repeatedNames: [], targetsNotTaken: 0, warnings: [],
        firewalls: [{ ...firewalls[0]!, ownNetworksMissing: "NOT_IN_INVENTORY" },
          { ...firewalls[0]!, firewallNo: 2, firewall: "FW-JULIET-VS1", networksByVirtualSystemName: true,
            accessListBindingsFrom: "TUFIN_INTERFACE_LIST" }],
        ownNetworkGaps: [{ firewall: "FW-TANGO-04", publicNetworksOnly: true, reason: "NOT_IN_INVENTORY" }],
      });
    });
    await openQuery();
    fireEvent.click(screen.getByRole("button", { name: "Results" }));
    const summary = await screen.findByRole("table", { name: "Summary per firewall" });
    const words = "judged with the given public networks only (NOT_IN_INVENTORY); rules towards other addresses behind this firewall were not judged";
    expect(document.querySelector("[data-own-network-gaps]")!.textContent).toContain(`FW-TANGO-04: ${words}`);
    expect(summary.textContent).toContain(words);
    expect(within(summary).getByText("IN PART")).toBeInTheDocument();
    expect(summary.textContent).toContain("interface networks found by virtual system name");
    expect(summary.textContent).toContain("access lists bound to interfaces from Tufin's interface list");
    expect(await screen.findByText(/On 1 firewalls rules towards other addresses behind this firewall were not judged\./))
      .toBeInTheDocument();
  });

  it("only reads for a session that may not run", async () => {
    mockApi({ canRun: false, saved: [{ queryId: "saved-1", name: "synthetic weekly",
      input: { type: "OPEN_FROM_INTERNET", targets: ["FW-TANGO-04"] }, updatedAt: null }] });
    await openQuery();
    expect(screen.getByText(/this view only reads/)).toBeInTheDocument();
    expect(screen.getByText("Read only")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Run" })).toBeDisabled();
  });
});
