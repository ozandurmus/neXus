import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { openPicker } from "./fastQueries";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyScreen } from "../src/product-modules/policy/PolicyScreen";
import { PolicyDomainTab } from "../src/product-modules/policy/PolicyDomainTabs";
import type { PolicyMetadata } from "../src/auth/adminApi";

const metadata: PolicyMetadata = { id: "policy-1", sourceId: "source-1", sourceName: "MGR-BRAVO-01", vendor: "CP",
  containerId: "domain-1", containerName: "DOM-TANGO-01", name: "POL-TANGO-01", collectedAt: "2026-10-05T00:00:00Z", artefactRef: "artifact-1", targets: [] };
const objects = [{ id: "object-1", uid: "uid-1", name: "ADDR-TANGO-01", type: "host", status: "RESOLVED", values: ["ipv4-address: 192.0.2.8"],
  members: [], unused: true, emptyGroup: false, singleMember: false, duplicateId: "duplicate-1", ruleCount: 1, groupCount: 1 }];
const types = [{ type: "hosts", status: "RESOLVED", collectedAt: metadata.collectedAt, objects: 1 }];
const objectPage = { objects, types, total: 201, page: 0, pageSize: 200 };
const installationPage = { installations: [{ id: "gateway-1", policyId: metadata.id, policyName: metadata.name,
  name: "FW-TANGO-04", deviceId: "device-1", allTargets: true, targeted: true, installed: null }], types, total: 1, page: 0, pageSize: 200 };
function mount(node: React.ReactNode) { return render(<ThemeProvider theme={m3Theme}>{node}</ThemeProvider>); }
function mock(result: unknown = objectPage) {
  const request = vi.fn(async (url: string) => new Response(JSON.stringify(result), { status: 200, headers: { "X-Nexus-Masked": "true" } }));
  vi.stubGlobal("fetch", request); return request;
}
afterEach(() => { vi.restoreAllMocks(); vi.unstubAllGlobals(); });

it("opens the tabs and the Installation section, retains Rules and sends hit filters alongside the existing query", async () => {
  const request = vi.fn(async (url: string) => {
    const body = url.endsWith("/sources") ? { sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName, vendor: "CP" }], canCollect: false }
      : url.endsWith("/devices") ? { policies: [metadata], devices: [] }
      : url.includes("/domains/") ? url.includes("/installation?") ? installationPage : objectPage
      : { metadata, sections: [{ id: "layer-1", name: "LAYER-TANGO-01", parentRuleId: null, source: "CP access layer", total: 0, rules: [] }], objects: [], page: 0, pageSize: 200, total: 0 };
    return new Response(JSON.stringify(body), { status: 200, headers: { "X-Nexus-Masked": "true" } });
  });
  vi.stubGlobal("fetch", request); mount(<PolicyScreen />);
  await openPicker();
  await screen.findByRole("button", { name: metadata.sourceName, expanded: true });
  fireEvent.click(screen.getByRole("button", { name: metadata.containerName }));
  await waitFor(() => expect(screen.getByRole("button", { name: `Policy ${metadata.name}` })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: `Policy ${metadata.name}` }));
  await screen.findByRole("region", { name: "Policy rulebase" });
  expect(screen.getByRole("tab", { name: "Rules & Containers" })).toHaveAttribute("aria-selected", "true");
  // Four tabs (Policy Insights and the extra Rule improvements, PO 2026-12-27; Hygiene merged into Insights, PO 2026-12-09; UI review 2026-11-05, C2; Insights added by Policy Insights P1; Changes moved out in module step 8b), each named by its own label, grouped Browse · Judge.
  const tabs = within(screen.getByRole("tablist", { name: "Policy tabs" })).getAllByRole("tab");
  expect(tabs.map(t => t.getAttribute("aria-label"))).toEqual(["Rules & Containers", "Objects", "Policy Insights", "Rule improvements"]);
  expect(tabs.map(t => t.getAttribute("data-tab-group"))).toEqual(["Browse", "Browse", "Judge", "Judge"]);
  // The old fifth tab is Changes and install > Policy rule revisions, scoped to the open policy.
  expect(screen.queryByRole("tab", { name: "Changes" })).toBeNull();
  expect(screen.getByRole("link", { name: "Rule revisions" })).toHaveAttribute("href", "/m/policy/changes?view=policy&policy_id=policy-1");
  // The deep link to Trace > Policy rule lookup, scoped to the open policy.
  expect(screen.getByRole("link", { name: "Search in this policy" })).toHaveAttribute("href", "/m/policy/trace?mode=lookup&policy_id=policy-1");
  fireEvent.mouseDown(screen.getByLabelText("Usage filter")); fireEvent.click(await screen.findByRole("option", { name: "No hits recorded (0 hits)" }));
  await waitFor(() => expect(request.mock.calls.some(([url]) => url.includes("hitFilter=never"))).toBe(true));
  fireEvent.mouseDown(screen.getByLabelText("Usage filter")); fireEvent.click(await screen.findByRole("option", { name: "Unused 180 d" }));
  await waitFor(() => expect(request.mock.calls.some(([url]) => url.includes("hitFilter=inactive&days=180"))).toBe(true));
  fireEvent.mouseDown(screen.getByLabelText("Usage filter")); fireEvent.click(await screen.findByRole("option", { name: "Unused N days" }));
  fireEvent.change(screen.getByLabelText("Days without hits"), { target: { value: "30" } });
  fireEvent.change(screen.getByLabelText("Rule query"), { target: { value: "action='Accept'" } });
  await waitFor(() => expect(request.mock.calls.some(([url]) => url.includes("hitFilter=inactive&days=30") && url.includes("q=action%3D"))).toBe(true));
  // "Hit in last 30 d" is the query grammar's own clause, ANDed to the typed query; no hitFilter parameter is sent for it.
  fireEvent.mouseDown(screen.getByLabelText("Usage filter")); fireEvent.click(await screen.findByRole("option", { name: "Hit in last 30 d" }));
  await waitFor(() => expect(request.mock.calls.some(([url]) => url.includes("q=(action%3D'Accept')%20AND%20lasthit.days%3C30") && !url.includes("hitFilter="))).toBe(true));
  fireEvent.click(screen.getByRole("tab", { name: "Objects" }));
  expect(await screen.findByRole("table", { name: "Policy objects" })).toHaveTextContent("192.0.2.8");
  fireEvent.click(screen.getByRole("tab", { name: "Rules & Containers" }));
  fireEvent.click(within(screen.getByRole("region", { name: "Installation" })).getByRole("button", { name: /Installation: where/ }));
  expect(await screen.findByRole("table", { name: "Policy installation" })).toHaveTextContent("FW-TANGO-04");
  // The Installation section is part of the Rules panel, not a tab panel inside it.
  expect(screen.getAllByRole("tabpanel")).toHaveLength(1);
  expect(screen.getByLabelText("Rule query")).toHaveValue("action='Accept'");
  expect(screen.getByRole("region", { name: "Policy rulebase" })).toBeVisible();
});

it("loads and pages masked objects and sends type, hygiene and search to the server", async () => {
  const request = mock(); mount(<PolicyDomainTab tab="Objects" metadata={metadata} policies={[metadata]} />);
  expect(screen.getByRole("status")).toHaveTextContent("Loading objects");
  const table = await screen.findByRole("table", { name: "Policy objects" });
  expect(within(table).getByText("Unused")).toBeInTheDocument(); expect(within(table).getByText("Duplicate set")).toBeInTheDocument();
  await waitFor(() => expect(screen.getByRole("button", { name: "Next" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Next" }));
  await waitFor(() => expect(request.mock.calls.at(-1)?.[0]).toContain("page=1"));
  fireEvent.mouseDown(screen.getByLabelText("Object type")); fireEvent.click(await screen.findByRole("option", { name: "host" })); // disabled-click-ok: a select option, never disabled
  fireEvent.mouseDown(screen.getByLabelText("Hygiene")); fireEvent.click(await screen.findByRole("option", { name: "Unused" }));
  fireEvent.change(screen.getByLabelText("Search objects"), { target: { value: "ADDR-TANGO" } });
  await waitFor(() => expect(request.mock.calls.at(-1)?.[0]).toContain("page=0&q=ADDR-TANGO&type=host&hygiene=unused"));
});

it("shows where-used rule locations and group references in a masked, paged drawer", async () => {
  const request = vi.fn(async (url: string) => new Response(JSON.stringify(url.includes("/object-usage?") ? {
    object: objects[0], rules: [{ policyId: "policy-1", policyName: "POL-TANGO-01", layerRef: "layer-1", layerName: "LAYER-TANGO-01", ruleId: "rule-1", number: 7 }],
    groups: [{ id: "group-1", uid: "group-uid", name: "GRP-TANGO-01", type: "group" }], ruleCount: 201, groupCount: 1, page: 0, pageSize: 200,
  } : objectPage), { status: 200, headers: { "X-Nexus-Masked": "true" } }));
  vi.stubGlobal("fetch", request); mount(<PolicyDomainTab tab="Objects" metadata={metadata} policies={[metadata]} />);
  fireEvent.click(await screen.findByRole("button", { name: "Where used: ADDR-TANGO-01" }));
  const drawer = await screen.findByRole("dialog", { name: "Object usage" });
  expect(await within(drawer).findByRole("table", { name: "Rules using object" })).toHaveTextContent("LAYER-TANGO-01");
  expect(within(drawer).getByText("7")).toBeInTheDocument(); expect(within(drawer).getByText("GRP-TANGO-01")).toBeInTheDocument();
  await waitFor(() => expect(within(drawer).getByRole("button", { name: "Next" })).toBeEnabled());
  fireEvent.click(within(drawer).getByRole("button", { name: "Next" }));
  await waitFor(() => expect(request.mock.calls.at(-1)?.[0]).toContain("object-usage?source=source-1&page=1&q=&uid=uid-1"));
});

it.each(["Objects", "Installation"] as const)("shows %s empty and incomplete evidence instead of invented results", async tab => {
  mock({ ...(tab === "Objects" ? { objects: [] } : { installations: [] }), total: 0, page: 0, pageSize: 200,
    types: [{ ...types[0], type: "unused-objects", status: "COLLECTION_FAILED" }] });
  mount(<PolicyDomainTab tab={tab} metadata={metadata} policies={[metadata]} />);
  expect(screen.getByRole("status")).toHaveTextContent(`Loading ${tab.toLowerCase()}`);
  expect(await screen.findByText(`No matching ${tab.toLowerCase()}.`)).toBeInTheDocument();
  expect(screen.getByText("unused-objects: Collection failed")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Next" })).toBeDisabled();
});

it("keeps ALL intent distinct from unknown installation and links only matched inventory IDs", async () => {
  const request = mock(installationPage); mount(<PolicyDomainTab tab="Installation" metadata={metadata} policies={[metadata]} />);
  const table = await screen.findByRole("table", { name: "Policy installation" });
  expect(within(table).getByRole("link", { name: "FW-TANGO-04" })).toHaveAttribute("href", "/m/inventory/devices?device_id=device-1");
  expect(within(table).getByText("ALL")).toBeInTheDocument(); expect(within(table).getByText("UNKNOWN")).toBeInTheDocument();
  fireEvent.mouseDown(screen.getByLabelText("Package")); fireEvent.click(await screen.findByRole("option", { name: metadata.name }));
  await waitFor(() => expect(request.mock.calls.at(-1)?.[0]).toContain("policy=policy-1"));
});

it("reports sanitized load errors and retries without displaying response details", async () => {
  const debug = vi.spyOn(console, "debug").mockImplementation(() => {});
  const request = vi.fn().mockResolvedValueOnce(new Response(JSON.stringify({ error: "Synthetic private detail" }), { status: 500 }))
    .mockImplementation(async () => new Response(JSON.stringify(objectPage), { status: 200 }));
  vi.stubGlobal("fetch", request); mount(<PolicyDomainTab tab="Objects" metadata={metadata} policies={[metadata]} />);
  expect(await screen.findByRole("alert")).toHaveTextContent("Objects could not be loaded.");
  expect(screen.queryByText("Synthetic private detail")).toBeNull();
  expect(debug).toHaveBeenCalledWith("policy-load", "inventory", "HTTP_500");
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  await screen.findByRole("table", { name: "Policy objects" });
});

it("renders empty/single-member flags and readable schedule values in Objects", async () => {
  mock({ ...objectPage, total: 2, objects: [
    { ...objects[0], id: "empty-group", name: "GRP-TANGO-01", type: "group", values: [], emptyGroup: true, unused: null, duplicateId: null },
    { ...objects[0], id: "time-group", name: "TIME-TANGO-01", type: "time", singleMember: true, schedule: {
      kind: "recurring", start: "2026-10-01T00:00", end: "2026-10-31T23:59", windows: [{ days: [1, 2, 3, 4, 5], monthDays: [], start: "08:00", end: "17:00" }], timezone: "UNKNOWN", timezoneKnown: false,
    } },
  ] });
  mount(<PolicyDomainTab tab="Objects" metadata={metadata} policies={[metadata]} />);
  const table = await screen.findByRole("table", { name: "Policy objects" });
  expect(within(table).getByText("Empty group")).toBeInTheDocument();
  expect(within(table).getByText("Single member")).toBeInTheDocument();
  expect(within(table).getByText("Unused: not proven")).toBeInTheDocument();
  expect(within(table).getByText(/Weekdays 08:00–17:00/)).toHaveTextContent("From 1 Oct 2026 00:00");
});


it("opens a rule of another policy in the rule viewer from the deep link Policy rule revisions uses (module step 8b)", async () => {
  const cell = { refs: [], negated: false };
  const request = vi.fn(async (url: string) => {
    if (url.includes("/api/v2/policy/changes?")) return new Response(JSON.stringify({
      rows: [{ revision: "1", policyId: "policy-2", policyName: "POL-BRAVO-02", targets: [], ruleId: "rule-2", number: 2, name: "RULE-BRAVO-02",
        changedOn: "2026-10-09T00:00:00Z", observedAtCollection: true, changedBy: "UNKNOWN (observed by collection)", changeType: "modified", changedFields: ["action"], changes: [] }],
      summary: { total: 1, actors: 0, rules: 1, counts: { added: 0, modified: 1, removed: 0 } }, nextCursor: "", rangeStart: "2026-09-09T00:00:00Z", rangeEnd: "2026-10-09T00:00:00Z"
    }), { status: 200 });
    if (url.includes("/policy/policies/policy-2/rules?")) return new Response(JSON.stringify({
      metadata: { ...metadata, id: "policy-2", name: "POL-BRAVO-02" }, section: { id: "s2", name: "Pre rules", source: "Shared", rules: [], total: 1 }, objects: [],
      rule: { id: "rule-2", uuid: "uuid-2", number: 2, name: "RULE-BRAVO-02", enabled: true, source: cell, destination: cell, service: cell, application: cell, action: "allow", log: "Log", comment: "", extras: {} }
    }), { status: 200 });
    if (url.includes("/policy/devices")) return new Response(JSON.stringify({ policies: [metadata], devices: [] }), { status: 200 });
    if (url.includes("/policy/tree")) return new Response(JSON.stringify({ sources: [] }), { status: 200 });
    return new Response(JSON.stringify({ metadata, sections: [], objects: [], total: 0, page: 0, pageSize: 200 }), { status: 200 });
  });
  // Changes and install > Policy rule revisions links a rule as `?screen=policy&policy_id=<id>&rule=<id>`.
  window.history.replaceState(null, "", "/?screen=policy&policy_id=policy-2&rule=rule-2");
  vi.stubGlobal("fetch", request); mount(<PolicyScreen />);
  await waitFor(() => expect(request).toHaveBeenCalledWith(expect.stringContaining("/policy/policies/policy-2/rules?ruleId=rule-2"), expect.anything()));
  const dialog = await screen.findByRole("dialog", { name: "Rule details" });
  expect(dialog).toHaveTextContent("RULE-BRAVO-02");
  expect(within(dialog).getByText("UUID: uuid-2")).toBeInTheDocument();
  expect(within(dialog).getByText(/Section: Pre rules/)).toBeInTheDocument();
  expect(within(dialog).getByRole("button", { name: "Rule history" })).toBeInTheDocument();
});

it("has no Changes tab (it is Changes and install), and Lookup and Offline analysis are no Policy tabs either", async () => {
  const request = vi.fn(async (url: string) => {
    const body = url.includes("/changes?") ? { rows: [], summary: { total: 0, actors: 0, rules: 0, counts: {} }, nextCursor: "", rangeStart: "", rangeEnd: "" }
      : url.endsWith("/devices") ? { policies: [metadata], devices: [] }
      : url.endsWith("/tree") ? { sources: [] }
      : { metadata, sections: [], objects: [], total: 0, page: 0, pageSize: 200 };
    return new Response(JSON.stringify(body), { status: 200, headers: { "X-Nexus-Masked": "true" } });
  });
  vi.stubGlobal("fetch", request); mount(<PolicyScreen />);
  expect(screen.queryByRole("tab", { name: "Lookup" })).toBeNull();
  expect(screen.queryByRole("tab", { name: "Offline analysis" })).toBeNull();
  expect(screen.queryByRole("tab", { name: "Changes" })).toBeNull();
  expect(request).not.toHaveBeenCalledWith(expect.stringContaining("/api/v2/policy/changes"), expect.anything());
  window.history.replaceState(null, "", "/");
});
