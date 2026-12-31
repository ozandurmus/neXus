import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3, m3Theme } from "../src/theme/m3Theme";
import { PolicyScreen, collectionOutcome, progress, csvCell, collectedLabel, sourceStatusLabel, collectionStalled, runningLabel, collectionSummaryLine, usageRequest, oldestCollectedAt, snapshotDot } from "../src/product-modules/policy/PolicyScreen";
import { PolicyRuleTable, RULE_ROW_HEIGHT } from "../src/product-modules/policy/PolicyRuleViewer";
import { loadErrorText } from "../e2e/safety";
import { expandByText, openPicker, findButtonByText, findByAria, getFieldByLabel } from "./fastQueries";
import type { PolicyMetadata, PolicyPage, PolicyRule, PolicyCollectionStatus } from "../src/auth/adminApi";

const metadata: PolicyMetadata = { id: "policy-1", sourceId: "source-1", sourceName: "MGR-BRAVO-01", vendor: "PAN", containerId: "container-1",
  containerName: "DOM-TANGO-01", name: "OBJ-POLICY-01", collectedAt: "2026-10-01T12:00:00Z", artefactRef: "artifact-1", ruleCount: 1, accessRuleCount: 1, natRuleCount: 0,
  targets: [{ deviceId: "device-1", name: "FW-TANGO-04", context: "VS-ROMEO-01", syncStatus: "UNKNOWN" }] };
const rule: PolicyRule = { id: "rule-1", uuid: "uuid-1", number: 1, name: "OBJ-RULE-01", enabled: false,
  source: { refs: ["object-1"], negated: true }, destination: { refs: ["any-1"], negated: false }, service: { refs: ["any-1"], negated: false },
  application: { refs: [], negated: false }, action: "allow", log: "UNKNOWN", comment: "Withheld in AIView", extras: { withheld: ["Withheld in AIView"] } };
const page: PolicyPage = { metadata, sections: [{ id: "section-1", name: "OBJ-SECTION-01", source: "Shared", parentRuleId: null, rules: [rule], total: 1 }],
  objects: [{ id: "object-1", name: "OBJ-GROUP-01", type: "address-group", status: "RESOLVED" }, { id: "any-1", name: "ANY", type: "any", status: "RESOLVED" }], page: 0, pageSize: 200, total: 1 };
function treeBody(input: string, vendor = metadata.vendor) {
  if (input === "/api/v2/policy/devices") return { policies: [{ ...metadata, vendor }], devices: metadata.targets };
  if (!input.startsWith("/api/v2/policy/tree")) return undefined;
  const params = new URL(input, "https://example.invalid").searchParams;
  if (params.get("device") === "missing-device") return { sources: [] };
  return params.get("container") ? { policies: [{ ...metadata, vendor }] }
    : params.get("source") ? { containers: [{ containerId: metadata.containerId, containerName: metadata.containerName }] }
    : { sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName, vendor }] };
}
function mockFetch(result: PolicyPage = page) {
  const fetch = vi.fn(async (input: string) => {
    const body = treeBody(input) ?? (input === "/api/v2/policy/sources" ? { sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName, vendor: metadata.vendor }], canCollect: false }
      : input.includes("/objects/") ? { object: { ...page.objects[0], children: [
        { id: "leaf-1", name: "OBJ-ADDRESS-01", type: "address", status: "RESOLVED", values: ["192.0.2.8"] },
        { id: "cycle-1", name: "OBJ-GROUP-01", type: "address-group", status: "CYCLE" },
      ] } } : result);
    return new Response(JSON.stringify(body), { status: 200, headers: { "X-Nexus-Masked": "true" } });
  });
  vi.stubGlobal("fetch", fetch);
  return fetch;
}
function mount() { return render(<ThemeProvider theme={m3Theme}><PolicyScreen /></ThemeProvider>); }
// The first source opens on its own, so navigation starts at the container.
async function navigate() {
  await openPicker();
  await expandByText(metadata.sourceName);
  fireEvent.click(await findButtonByText(metadata.containerName));
  fireEvent.click(await findByAria(`Policy ${metadata.name}`));
}
// Collection and batch actions live behind compact menus: open the trigger, then pick the item.
async function pickItem(trigger: HTMLElement, name: string) {
  fireEvent.click(trigger);
  fireEvent.click(await screen.findByRole("menuitem", { name }));
}
const collectTrigger = async (name: string) => { await openPicker(); return screen.findByRole("button", { name: `Collection actions for ${name}` }); };
afterEach(() => { vi.useRealTimers(); vi.restoreAllMocks(); vi.unstubAllGlobals(); window.history.replaceState(null, "", "/"); });

it("renders masked management navigation, assignments, section collapse, negation and disabled rules", async () => {
  mockFetch(); mount(); await navigate();
  const table = await screen.findByRole("region", { name: "Policy rulebase" });
  expect(screen.getAllByText(/MGR-BRAVO-01/).length).toBeGreaterThan(0);
  expect(screen.getAllByText("FW-TANGO-04").length).toBeGreaterThan(0);
  expect(screen.getByLabelText("Sync UNKNOWN")).toBeInTheDocument();
  expect(screen.queryByText(/FW-TANGO-04.*VS-ROMEO-01/)).toBeNull();
  expect(within(table).getByText("NOT")).toBeInTheDocument();
  expect(within(table).getByText("Disabled")).toBeInTheDocument();
  expect(within(table).getAllByText("ANY")).toHaveLength(2);
  const section = within(table).getByRole("button", { name: /OBJ-SECTION-01/ });
  fireEvent.click(section);
  expect(within(table).queryByText("OBJ-RULE-01")).toBeNull();
  fireEvent.click(section);
  expect(within(table).getByText("OBJ-RULE-01")).toBeInTheDocument();
});
it("opens recursive object members with cycle status and complete rule details", async () => {
  mockFetch(); mount(); await navigate();
  fireEvent.click(await screen.findByText("OBJ-GROUP-01"));
  let drawer = await screen.findByRole("dialog", { name: "Object details" });
  await within(drawer).findByText("192.0.2.8");
  expect(within(drawer).getAllByText(/CYCLE/).length).toBeGreaterThan(0);
  fireEvent.click(within(drawer).getByText("Close"));
  const row = screen.getByRole("row", { name: "Rule 1: OBJ-RULE-01" });
  fireEvent.click(row);
  expect(row).toHaveAttribute("aria-expanded", "true");
  const details = screen.getByRole("region", { name: "Rule 1 details" });
  expect(within(details).getByText("UUID: uuid-1")).toBeInTheDocument();
  expect(within(details).getByText("Enabled: false")).toBeInTheDocument();
  expect(within(details).getByText("withheld").closest("li")).toHaveTextContent("Withheld in AIView");
  expect(screen.queryByRole("dialog", { name: "Rule details" })).toBeNull();
});
it("renders only a 200-rule page from a 5000-rule policy and requests the next page", async () => {
  const large = { ...page, total: 5000, sections: [{ ...page.sections[0], total: 5000,
    rules: Array.from({ length: 200 }, (_, i) => ({ ...rule, id: `rule-${i}`, number: i + 1, name: `OBJ-RULE-${i}` })) }] };
  const fetch = mockFetch(large); mount(); await navigate();
  const table = await screen.findByRole("region", { name: "Policy rulebase" });
  expect(table.querySelectorAll("[data-policy-rule]").length).toBeLessThanOrEqual(24);
  expect(screen.getByText("1–200 of 5,000 rules")).toBeInTheDocument();
  await waitFor(() => expect(screen.getByRole("button", { name: "Go to next page" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Go to next page" }));
  await waitFor(() => expect(fetch.mock.calls.some(([url]) => url.includes("page=1"))).toBe(true));
});
it("scrolls the content pane as the single scroll container and renders the rule rows under it", async () => {
  const large = { ...page, total: 200, sections: [{ ...page.sections[0], total: 200,
    rules: Array.from({ length: 200 }, (_, i) => ({ ...rule, id: `rule-${i}`, number: i + 1, name: `OBJ-RULE-${i}` })) }] };
  mockFetch(large); mount(); await navigate();
  const rulebase = await screen.findByRole("region", { name: "Policy rulebase" });
  const pane = screen.getByRole("region", { name: "Policy content" });
  expect(screen.queryByText("OBJ-RULE-150")).toBeNull();
  vi.spyOn(pane, "getBoundingClientRect").mockReturnValue({ top: 0 } as DOMRect);
  vi.spyOn(rulebase, "getBoundingClientRect").mockReturnValue({ top: -150 * RULE_ROW_HEIGHT } as DOMRect);
  fireEvent.scroll(pane);
  expect(await screen.findByText("OBJ-RULE-150")).toBeInTheDocument();
  expect(screen.queryByText("OBJ-RULE-0")).toBeNull();
  expect(rulebase.querySelectorAll("[data-policy-rule]").length).toBeLessThanOrEqual(24);
});
function mockFetchWithRulesCsv(csv: Response | (() => Response), result: PolicyPage = page) {
  const fetch = vi.fn(async (input: string, _init?: RequestInit) => {
    if (input.includes("/rules.csv") || input.includes("/rules.xlsx")) return typeof csv === "function" ? csv() : csv;
    const body = treeBody(input) ?? (input === "/api/v2/policy/sources" ? { sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName, vendor: metadata.vendor }], canCollect: false } : result);
    return new Response(JSON.stringify(body), { status: 200, headers: { "X-Nexus-Masked": "true" } });
  });
  vi.stubGlobal("fetch", fetch);
  return fetch;
}
function stubDownload() {
  const created: Blob[] = [];
  vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: (blob: Blob) => { created.push(blob); return "blob:rules"; }, revokeObjectURL: () => undefined }));
  const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
  return { created, click };
}
it("exports the rules that match the query and filters as a CSV file, and says what it exports", async () => {
  const fetch = mockFetchWithRulesCsv(new Response("Policy,Rule number\r\n", { status: 200, headers: { "Content-Type": "text/csv" } }));
  const download = stubDownload(); mount(); await navigate();
  const button = await screen.findByRole("button", { name: "Export CSV (1 rules)" });
  expect(button).toBeEnabled();
  fireEvent.change(await screen.findByLabelText("Rule query"), { target: { value: "action='accept'" } });
  await waitFor(() => expect(fetch.mock.calls.some(([url]) => String(url).includes("page=0&q=action%3D'accept'"))).toBe(true));
  fireEvent.click(await screen.findByRole("button", { name: "Export CSV (1 rules)" }));
  await waitFor(() => expect(download.click).toHaveBeenCalledTimes(1));
  const call = fetch.mock.calls.find(([url]) => String(url).includes("/rules.csv"))!;
  expect(String(call[0])).toBe(`/api/v2/policy/policies/${metadata.id}/rules.csv?q=action%3D'accept'`);
  expect(call[1]).toEqual({ credentials: "include" });
  expect(download.created).toHaveLength(1);
  expect(screen.queryByText(/narrow the query/)).toBeNull();
});
it("says the file holds only the first 20000 rules when the server capped it, and shows a failure in words", async () => {
  mockFetchWithRulesCsv(new Response("Policy\r\n", { status: 200, headers: { "X-Rows-Capped": "true" } }));
  stubDownload(); mount(); await navigate();
  fireEvent.click(await screen.findByRole("button", { name: "Export CSV (1 rules)" }));
  expect(await screen.findByText("The file holds the first 20000 rules; narrow the query")).toBeInTheDocument();
  vi.unstubAllGlobals();
  mockFetchWithRulesCsv(new Response(JSON.stringify({ error: "POLICY_BUSY" }), { status: 503 }));
  stubDownload();
  fireEvent.click(await screen.findByRole("button", { name: "Export CSV (1 rules)" }));
  expect(await screen.findByText(/Rules CSV could not be exported|Policy analysis is busy/)).toBeInTheDocument();
});
it("disables the rules export when no rule matches", async () => {
  mockFetch({ ...page, sections: [{ ...page.sections[0], rules: [] }], total: 0 }); mount(); await navigate();
  expect(await screen.findByRole("button", { name: "Export CSV (0 rules)" })).toBeDisabled();
});
it("asks for the object contents only when 'names and contents' is chosen", async () => {
  const fetch = mockFetchWithRulesCsv(() => new Response("Policy,Rule number\r\n", { status: 200, headers: { "Content-Type": "text/csv", "X-Cells-Cut": "true" } }));
  const download = stubDownload(); mount(); await navigate();
  fireEvent.change(await screen.findByLabelText("CSV content"), { target: { value: "contents" } });
  fireEvent.click(await screen.findByRole("button", { name: "Export CSV (1 rules)" }));
  await waitFor(() => expect(download.click).toHaveBeenCalledTimes(1));
  expect(String(fetch.mock.calls.find(([url]) => String(url).includes("/rules.csv"))![0])).toContain("&contents=true");
  expect(await screen.findByText(/Some contents cells were too long/)).toBeInTheDocument();
  vi.unstubAllGlobals();
});
it("downloads the Excel file for the same query and contents choice, under the server's file name", async () => {
  const fetch = mockFetchWithRulesCsv(() => new Response("xlsx", { status: 200, headers: { "Content-Disposition": "attachment; filename=\"OBJ-POLICY-rules.xlsx\"" } }));
  const download = stubDownload(); mount(); await navigate();
  fireEvent.change(await screen.findByLabelText("Rule query"), { target: { value: "action='accept'" } });
  await waitFor(() => expect(fetch.mock.calls.some(([url]) => String(url).includes("page=0&q=action%3D'accept'"))).toBe(true));
  fireEvent.change(await screen.findByLabelText("CSV content"), { target: { value: "contents" } });
  const button = await screen.findByRole("button", { name: "Export Excel" });
  await waitFor(() => expect(button).toBeEnabled());
  fireEvent.click(button);
  await waitFor(() => expect(download.click).toHaveBeenCalledTimes(1));
  const call = fetch.mock.calls.find(([url]) => String(url).includes("/rules.xlsx"))!;
  expect(String(call[0])).toBe(`/api/v2/policy/policies/${metadata.id}/rules.xlsx?q=action%3D'accept'&contents=true`);
  expect(call[1]).toEqual({ credentials: "include" });
  expect((download.click.mock.contexts[0] as HTMLAnchorElement).download).toBe("OBJ-POLICY-rules.xlsx");
});
/** The smallest whole ZIP: an end record alone. */
const zipBytes = () => new Uint8Array([0x50, 0x4b, 0x05, 0x06, ...new Array(18).fill(0)]);
/** The download of all policies with a response body the test drives. */
async function startAllDownload(body: (signal: AbortSignal) => ReadableStream<Uint8Array>) {
  const fetch = vi.fn(async (input: string, init?: RequestInit) => {
    if (input.includes("/export.zip")) return new Response(body(init!.signal!), { status: 200 });
    const tree = treeBody(input) ?? (input === "/api/v2/policy/sources" ? { sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName, vendor: metadata.vendor }], canCollect: false } : page);
    return new Response(JSON.stringify(tree), { status: 200, headers: { "X-Nexus-Masked": "true" } });
  });
  vi.stubGlobal("fetch", fetch);
  const download = stubDownload(); mount(); await openPicker();
  const button = await screen.findByRole("button", { name: "Download all policies" });
  await waitFor(() => expect(button).toBeEnabled());
  fireEvent.click(button);
  return { fetch, download, button };
}
it("says how many bytes arrived, cannot be pressed twice and can be cancelled", async () => {
  const { fetch, download, button } = await startAllDownload(signal => new ReadableStream({
    start(controller) {
      controller.enqueue(new Uint8Array(2048));
      signal.addEventListener("abort", () => controller.error(new DOMException("aborted", "AbortError")));
    },
  }));
  expect(await screen.findByText(/Preparing the file… 2\.0 KB received\./)).toBeInTheDocument();
  expect(button).toBeDisabled();
  fireEvent.click(button);
  expect(fetch.mock.calls.filter(([url]) => String(url).includes("/export.zip"))).toHaveLength(1);
  fireEvent.click(screen.getByRole("button", { name: "Cancel download" }));
  expect(await screen.findByText("Download cancelled. Nothing was saved.")).toBeInTheDocument();
  expect(download.click).not.toHaveBeenCalled();
  expect(button).toBeEnabled();
  vi.unstubAllGlobals();
});
it.each([
  ["a broken stream", () => new ReadableStream<Uint8Array>({ start(controller) { controller.error(new TypeError("network error")); } })],
  ["a stream without the end of the ZIP", () => new ReadableStream<Uint8Array>({ start(controller) { controller.enqueue(new Uint8Array(100)); controller.close(); } })],
])("saves no file after %s", async (_name, body) => {
  const { download } = await startAllDownload(body);
  expect(await screen.findByText("The download stopped before the file was complete. Nothing was saved; try again.")).toBeInTheDocument();
  expect(download.click).not.toHaveBeenCalled();
  vi.unstubAllGlobals();
});
it("downloads all policies as one ZIP with the chosen content", async () => {
  const fetch = vi.fn(async (input: string, _init?: RequestInit) => {
    if (input.includes("/export.zip")) return new Response(zipBytes(), { status: 200, headers: { "Content-Type": "application/zip" } });
    const body = treeBody(input) ?? (input === "/api/v2/policy/sources" ? { sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName, vendor: metadata.vendor }], canCollect: false } : page);
    return new Response(JSON.stringify(body), { status: 200, headers: { "X-Nexus-Masked": "true" } });
  });
  vi.stubGlobal("fetch", fetch);
  const download = stubDownload(); mount(); await openPicker();
  const button = await screen.findByRole("button", { name: "Download all policies" });
  await waitFor(() => expect(button).toBeEnabled());
  fireEvent.change(screen.getByLabelText("Content of all policies download"), { target: { value: "contents" } });
  fireEvent.click(button);
  await waitFor(() => expect(download.click).toHaveBeenCalledTimes(1));
  expect(fetch.mock.calls.map(([url]) => String(url))).toContain("/api/v2/policy/export.zip?contents=true");
  vi.unstubAllGlobals();
});
it("sends only the name/comment search and resets pagination", async () => {
  const fetch = mockFetch(); mount(); await navigate();
  fireEvent.change(await screen.findByLabelText("Rule query"), { target: { value: "OBJ-RULE" } });
  await waitFor(() => expect(fetch.mock.calls.some(([url]) => url.includes("page=0&q=OBJ-RULE"))).toBe(true));
});
it("keeps an unassigned policy navigable and a device jump scoped to its assignments", async () => {
  window.history.replaceState(null, "", "?screen=policy&device_id=missing-device");
  mockFetch(); mount(); await openPicker();
  await screen.findByRole("button", { name: metadata.sourceName, expanded: true });
  expect(await screen.findByText("No policy containers in this snapshot.")).toBeInTheDocument();
  expect(screen.getByRole("status", { name: "No assigned policy snapshot" })).toHaveTextContent("This device has no stored policy snapshot.");
  expect(screen.queryByRole("region", { name: "Policy rulebase" })).toBeNull();
});
it("shows empty and failed reads distinctly", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ policies: [], devices: [] }), { status: 200 })));
  const view = mount();
  expect(await screen.findByRole("status", { name: "No policy snapshot" })).toHaveTextContent("No management policy has been collected yet."); view.unmount();
  vi.stubGlobal("fetch", vi.fn(async () => new Response("{}", { status: 500 })));
  mount(); expect(await screen.findByText("Policy unavailable")).toBeInTheDocument();
  expect(screen.queryByText("No policy snapshot")).toBeNull();
});

it("offers first collection on an empty MDS and sends only opaque scope with CSRF", async () => {
  const fetch = vi.fn(async (input: string, init?: RequestInit) => {
    const body = input === "/session/status" ? { csrf_token: "synthetic-csrf" }
      : input === "/api/v2/policy/sources" ? { sources: [{ sourceId: "mds-1", sourceName: "MGR-BRAVO-01", vendor: "CP" }], canCollect: true }
      : input.endsWith("/collect") ? { jobId: "job-1" } : { policies: [], devices: [] };
    return new Response(JSON.stringify(body), { status: init?.method === "POST" ? 202 : 200 });
  });
  vi.stubGlobal("fetch", fetch); mount(); await openPicker();
  await pickItem(await collectTrigger("MGR-BRAVO-01"), "Collect changes");
  await screen.findByText("Collecting · 0 steps");
  const call = fetch.mock.calls.find(([url]) => url.endsWith("/collect"));
  expect(call?.[0]).toBe("/api/v2/policy/sources/mds-1/collect");
  expect(JSON.parse(call?.[1]?.body as string)).toEqual({ domainRef: "", mode: "CHANGED_ONLY" });
  expect(new Headers(call?.[1]?.headers).get("X-CSRF-Token")).toBe("synthetic-csrf");
  expect(screen.getByRole("button", { name: "Refresh snapshots" })).toBeInTheDocument();
});
it("uses server authorization and exposes no collection action to AIView", async () => {
  mockFetch(); mount(); await navigate();
  await screen.findByRole("region", { name: "Policy rulebase" });
  expect(screen.queryByRole("button", { name: /^Collection actions for / })).toBeNull();
  await openPicker();
  fireEvent.click(screen.getByRole("button", { name: "Selection actions" }));
  expect(screen.queryByRole("menuitem", { name: "Collect selected" })).toBeNull();
  expect(screen.getByRole("menuitem", { name: "Export selected rules (CSV)" })).toBeInTheDocument();
});
it("offers domain collection with its opaque reference and reports queue refusal", async () => {
  vi.stubGlobal("fetch", vi.fn(async (input: string, init?: RequestInit) => {
    if (init?.method === "POST") return new Response("{}", { status: 409 });
    const body = input === "/api/v2/policy/sources" ? { sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName, vendor: "CP" }], canCollect: true }
      : treeBody(input, "CP") ?? page;
    return new Response(JSON.stringify(body), { status: 200 });
  }));
  mount(); await navigate();
  await screen.findByRole("region", { name: "Policy rulebase" });
  await openPicker();
  const actions = screen.getAllByRole("button", { name: /^Collection actions for / });
  expect(actions).toHaveLength(2);
  expect(actions[1]).toHaveAccessibleName(`Collection actions for ${metadata.containerName}`);
  await pickItem(actions[1], "Collect changes");
  await screen.findByText(/collection is temporarily unavailable/);
  const fetch = vi.mocked(window.fetch);
  expect(fetch.mock.calls.some(([url, init]) => String(url).endsWith("/collect") && JSON.parse(init?.body as string).domainRef === metadata.containerId)).toBe(true);
});

it("queues Panorama node collection with opaque intent and hides DG-specific actions", async () => {
  const fetch = vi.fn(async (input: string, init?: RequestInit) => {
    const body = input === "/api/v2/policy/sources"
      ? { sources: [{ sourceId: metadata.sourceId, sourceName: "MGR-BRAVO-01", vendor: "PAN" }], canCollect: true }
      : (input.startsWith("/api/v2/policy/tree") || input === "/api/v2/policy/devices") ? treeBody(input)
      : input === "/session/status" ? { csrf_token: "synthetic-csrf" }
      : input.endsWith("/collect") ? { jobId: "job-pan" } : page;
    return new Response(JSON.stringify(body), { status: init?.method === "POST" ? 202 : 200 });
  });
  vi.stubGlobal("fetch", fetch); mount(); await navigate();
  await screen.findByRole("region", { name: "Policy rulebase" });
  await openPicker();
  const actions = screen.getAllByRole("button", { name: /^Collection actions for / });
  expect(actions).toHaveLength(1); await pickItem(actions[0], "Collect changes");
  await screen.findByText("Collecting · 0 steps");
  const call = fetch.mock.calls.find(([url]) => url.endsWith("/collect"));
  expect(call?.[0]).toBe(`/api/v2/policy/sources/${metadata.sourceId}/collect`);
  expect(JSON.parse(call?.[1]?.body as string)).toEqual({ domainRef: "", mode: "CHANGED_ONLY" });
});
it("badges the stored local firewall policy under AIView", async () => {
  mockFetch({ ...page, policyKind: "LOCAL_FIREWALL" }); mount(); await navigate();
  expect(await screen.findByText("local firewall policy")).toBeInTheDocument();
  expect(screen.getByText(/Stored local config/)).toBeInTheDocument();
});

/** The calls of the screen's own catalog reads: the one schedule-settings read a Policy screen makes on mount is counted apart (exactly once). */
const catalogCalls = (fetch: { mock: { calls: ReadonlyArray<ReadonlyArray<unknown>> } }) => {
  expect(fetch.mock.calls.filter(([url]) => String(url) === "/api/v2/policy/schedule-settings")).toHaveLength(1);
  // The approved labels of the picker's filter and chips are read once per screen too.
  expect(fetch.mock.calls.filter(([url]) => String(url) === "/api/v2/labels/assignments")).toHaveLength(1);
  // So is the paused-managers notice.
  expect(fetch.mock.calls.filter(([url]) => String(url) === "/api/v2/manager-reads")).toHaveLength(1);
  return fetch.mock.calls.filter(([url]) => !["/api/v2/policy/schedule-settings", "/api/v2/labels/assignments", "/api/v2/manager-reads"].includes(String(url)));
};

it("loads catalog counts and shows the first source's containers without any click, then expands each level on request", async () => {
  const fetch = mockFetch(); mount(); await openPicker();
  const tree = await screen.findByRole("navigation", { name: "Management policies" });
  expect(within(tree).getByRole("group", { name: "Policy source" })).toBeInTheDocument();
  await waitFor(() => expect(catalogCalls(fetch)).toHaveLength(2));
  expect(screen.queryByRole("region", { name: "Policy rulebase" })).toBeNull();
  const source = within(tree).getByRole("button", { name: metadata.sourceName });
  expect(source).toHaveAttribute("aria-expanded", "true");
  await within(tree).findByRole("button", { name: metadata.containerName });
  expect(within(tree).queryByText(metadata.name)).toBeNull();
  fireEvent.click(within(tree).getByRole("button", { name: metadata.containerName }));
  const container = await screen.findByRole("group", { name: "Policy container" });
  const toggle = within(container).getByRole("button", { name: metadata.containerName });
  const policy = await within(container).findByRole("button", { name: /^Policy / });
  expect(policy).not.toBe(toggle);
  expect(policy).toHaveAttribute("aria-pressed", "false");
  expect(policy).toHaveTextContent(metadata.name);
  expect(fetch.mock.calls.some(([url]) => url.includes("/policies/"))).toBe(false);
  fireEvent.click(policy);
  await screen.findByRole("region", { name: "Policy rulebase" });
  // Choosing a policy closes the picker; reopened, the tree shows it pressed and its container open.
  await openPicker();
  const reopened = within(screen.getByRole("navigation", { name: "Management policies" }));
  expect(reopened.getByRole("button", { name: /^Policy / })).toHaveAttribute("aria-pressed", "true");
  expect(reopened.getByRole("button", { name: metadata.containerName })).toHaveAttribute("aria-expanded", "true");
  expect(reopened.getByRole("button", { name: metadata.containerName })).not.toHaveAttribute("aria-pressed");
});

// Two sources: the first Panorama-like with two containers, the second a Check Point-like one with one container and no gateways.
const second = { ...metadata, id: "policy-3", sourceId: "source-2", sourceName: "MGR-ROMEO-02", vendor: "CP", containerId: "container-3",
  containerName: "DOM-ROMEO-03", name: "OBJ-POLICY-03", ruleCount: 7, accessRuleCount: 7, natRuleCount: 0, targets: [], collectedAt: "2026-10-01T09:00:00Z" };
const firstTwo = [metadata, { ...metadata, id: "policy-2", containerId: "container-2", containerName: "DOM-TANGO-02", name: "OBJ-POLICY-02", ruleCount: 4, accessRuleCount: 4, natRuleCount: 0 }];
function mockTwoSources() {
  const fetch = vi.fn(async (input: string) => new Response(JSON.stringify(input === "/api/v2/policy/sources"
    ? { canCollect: false, sources: [{ sourceId: "source-1", sourceName: "MGR-BRAVO-01", vendor: "PAN" }, { sourceId: "source-2", sourceName: "MGR-ROMEO-02", vendor: "CP" }] }
    : input === "/api/v2/policy/devices" ? { policies: [...firstTwo, second], devices: metadata.targets } : page), { status: 200, headers: { "X-Nexus-Masked": "true" } }));
  vi.stubGlobal("fetch", fetch); return fetch;
}
it("auto-expands only the first source and toggles each source with an explicit chevron", async () => {
  mockTwoSources(); mount(); await openPicker();
  const tree = await screen.findByRole("navigation", { name: "Management policies" });
  const [one, two] = await waitFor(() => { const groups = within(tree).getAllByRole("group", { name: "Policy source" }); expect(groups).toHaveLength(2); return groups; });
  const first = within(one).getByRole("button", { name: "MGR-BRAVO-01" }), other = within(two).getByRole("button", { name: "MGR-ROMEO-02" });
  expect(first).toHaveAttribute("aria-expanded", "true");
  expect(first.querySelector("[data-chevron]")).toHaveAttribute("data-chevron", "open");
  expect(within(one).getAllByRole("group", { name: "Policy container" })).toHaveLength(2);
  expect(other).toHaveAttribute("aria-expanded", "false");
  expect(other.querySelector("[data-chevron]")).toHaveAttribute("data-chevron", "closed");
  expect(within(two).queryByRole("group", { name: "Policy container" })).toBeNull();
  fireEvent.click(other);
  expect(other).toHaveAttribute("aria-expanded", "true");
  expect(other.querySelector("[data-chevron]")).toHaveAttribute("data-chevron", "open");
  expect(within(two).getAllByRole("group", { name: "Policy container" })).toHaveLength(1);
  fireEvent.click(first);
  expect(first).toHaveAttribute("aria-expanded", "false");
  expect(within(one).queryByRole("group", { name: "Policy container" })).toBeNull();
  // A refresh must not re-open what the user closed.
  fireEvent.click(screen.getByRole("button", { name: "Refresh snapshots" }));
  await waitFor(() => expect(screen.getAllByRole("button", { name: /^Refresh/ })).toHaveLength(1));
  expect(within(tree).getByRole("button", { name: "MGR-BRAVO-01" })).toHaveAttribute("aria-expanded", "false");
});
it("summarizes every stored container until one is opened, using only loaded data", async () => {
  vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date("2026-10-01T15:00:00Z"));
  mockTwoSources(); mount(); await openPicker();
  const summary = await screen.findByRole("region", { name: "Stored policy containers" });
  vi.useRealTimers();
  expect(screen.queryByText("No assigned policy snapshot")).toBeNull();
  expect(screen.queryByRole("status", { name: /policy snapshot|collected policy/i })).toBeNull();
  expect(within(summary).getByText("3 stored containers from 2 sources. Open one to browse its rules; nothing is collected from here.")).toBeInTheDocument();
  expect(within(summary).getAllByRole("columnheader").map(cell => cell.textContent)).toEqual(["Container", "Source", "Policies", "Access rules", "NAT rules", "Installation targets", "Installation status", "Last collected", ""]);
  // Fixed layout with whole header words (post-release review 2026-10-20, N7): `POLICIES` and `RULES` never wrap mid-word.
  const containerTable = within(summary).getByRole("table", { name: "Stored policy containers" });
  expect(containerTable).toHaveStyle({ tableLayout: "fixed" });
  expect(containerTable.querySelectorAll("colgroup col")).toHaveLength(9);
  within(summary).getAllByRole("columnheader").forEach(cell => expect(getComputedStyle(cell).whiteSpace).toBe("nowrap"));
  const rows = within(summary).getAllByRole("row").slice(1);
  expect(rows).toHaveLength(3);
  expect(rows[0]).toHaveTextContent("DOM-TANGO-01MGR-BRAVO-01Panorama110FW-TANGO-04");
  expect(rows[0]).toHaveTextContent(/3 h ago/);
  expect(rows[2]).toHaveTextContent("DOM-ROMEO-03MGR-ROMEO-02MDS170UnassignedNo target6 h ago");
  fireEvent.click(within(summary).getByRole("button", { name: "Open DOM-TANGO-02" }));
  expect(await screen.findByRole("region", { name: "Policy rulebase" })).toBeInTheDocument();
  expect(screen.queryByRole("region", { name: "Stored policy containers" })).toBeNull();
  // The tree follows the click-through: its container is open and the policy is the pressed one.
  await openPicker();
  const tree = screen.getByRole("navigation", { name: "Management policies" });
  expect(within(tree).getByRole("button", { name: "DOM-TANGO-02" })).toHaveAttribute("aria-expanded", "true");
  expect(within(tree).getByRole("button", { name: "Policy OBJ-POLICY-02", pressed: true })).toBeInTheDocument();
  expect(screen.queryByRole("status", { name: "No assigned policy snapshot" })).toBeNull();
});
it("states unknown rule counts and many gateways honestly in the summary", async () => {
  const many = { ...metadata, ruleCount: undefined, accessRuleCount: undefined, natRuleCount: undefined, targets: [1, 2, 3, 4, 5].map(n => ({ deviceId: `dev-${n}`, name: `FW-TANGO-0${n}`, context: "", syncStatus: "UNKNOWN" })) };
  vi.stubGlobal("fetch", vi.fn(async (input: string) => new Response(JSON.stringify(input === "/api/v2/policy/sources"
    ? { canCollect: false, sources: [{ sourceId: "source-1", sourceName: "MGR-BRAVO-01", vendor: "PAN" }] } : { policies: [many], devices: [] }), { status: 200 })));
  mount();
  const row = within(await screen.findByRole("region", { name: "Stored policy containers" })).getAllByRole("row")[1];
  expect(row).toHaveTextContent("UNKNOWN");
  expect(row).toHaveTextContent("FW-TANGO-01, FW-TANGO-02, FW-TANGO-03 +2 more");
});
it("filters the summary with the tree search and says so when nothing matches", async () => {
  mockTwoSources(); mount(); await openPicker();
  const summary = await screen.findByRole("region", { name: "Stored policy containers" });
  fireEvent.change(screen.getByLabelText("Search containers, policies"), { target: { value: "ROMEO-03" } });
  expect(within(summary).getAllByRole("row")).toHaveLength(2);
  fireEvent.change(screen.getByLabelText("Search containers, policies"), { target: { value: "no-such-thing" } });
  expect(screen.queryByRole("region", { name: "Stored policy containers" })).toBeNull();
  expect(screen.getByRole("status", { name: "No matching container" })).toHaveTextContent("Clear the search");
});
it("keeps batch and collection actions out of the tree pane until a menu is opened, with every action reachable", async () => {
  vi.stubGlobal("fetch", vi.fn(async (input: string) => new Response(JSON.stringify(input === "/api/v2/policy/sources"
    ? { canCollect: true, sources: [{ sourceId: "source-1", sourceName: "MGR-BRAVO-01", vendor: "PAN" }] } : { policies: [metadata], devices: metadata.targets }), { status: 200 })));
  mount(); await openPicker();
  const tree = await screen.findByRole("navigation", { name: "Management policies" });
  await within(tree).findByRole("button", { name: "Collection actions for MGR-BRAVO-01" });
  for (const name of ["Collect selected", "Export selected rules (CSV)", "Collect changes", "Full refresh (incl. hit counts)"]) {
    expect(within(tree).queryByRole("button", { name })).toBeNull();
    expect(within(tree).queryByRole("menuitem", { name })).toBeNull();
  }
  expect(within(tree).getByRole("button", { name: "Selection actions" })).toHaveAttribute("aria-haspopup", "menu");
  fireEvent.click(within(tree).getByRole("button", { name: "Selection actions" }));
  const batch = within(await screen.findByRole("menu", { name: "Selection actions" }));
  expect(batch.getAllByRole("menuitem").map(item => item.textContent)).toEqual(["Collect selected", "Export selected rules (CSV)"]);
  expect(batch.getAllByRole("menuitem").every(item => item.getAttribute("aria-disabled") === "true")).toBe(true);
  fireEvent.keyDown(screen.getByRole("menu"), { key: "Escape" });
  await waitFor(() => expect(screen.queryByRole("menu")).toBeNull());
  fireEvent.click(within(tree).getByRole("button", { name: "Collection actions for MGR-BRAVO-01" }));
  const source = within(await screen.findByRole("menu", { name: "Collection actions for MGR-BRAVO-01" }));
  expect(source.getAllByRole("menuitem").map(item => item.textContent)).toEqual(["Collect changes", "Full refresh (incl. hit counts)"]);
});
it("virtualizes a 5000-rule response and reaches the final row on scroll", async () => {
  const rules = Array.from({ length: 5000 }, (_, i) => ({ ...rule, id: `rule-${i}`, name: `OBJ-RULE-${i}`, number: i + 1 }));
  const props = { sections: [{ ...page.sections[0], rules, total: 5000 }], collapsed: new Set<string>(), toggle: vi.fn(), objects: new Map(page.objects.map(o => [o.id, o])), metadata, openObject: vi.fn(), selected: new Set<string>(), onSelect: vi.fn() };
  const view = render(<ThemeProvider theme={m3Theme}><PolicyRuleTable {...props} scrollTop={0} /></ThemeProvider>);
  expect(view.container.querySelectorAll("[data-policy-rule]").length).toBeLessThanOrEqual(24);
  expect(screen.queryByText("OBJ-RULE-4999")).toBeNull();
  view.rerender(<ThemeProvider theme={m3Theme}><PolicyRuleTable {...props} scrollTop={4995 * RULE_ROW_HEIGHT} /></ThemeProvider>);
  expect(screen.getByText("OBJ-RULE-4999")).toBeInTheDocument();
  expect(view.container.querySelectorAll("[data-policy-rule]").length).toBeLessThanOrEqual(24);
});
it("backs off polling, suspends while hidden and stops on the precise terminal reason", async () => {
  let hidden = false, polls = 0;
  vi.spyOn(document, "hidden", "get").mockImplementation(() => hidden);
  vi.stubGlobal("fetch", vi.fn(async (input: string, init?: RequestInit) => {
    const body = input === "/session/status" ? { csrf_token: "synthetic-csrf" }
      : input === "/api/v2/policy/sources" ? { sources: [{ sourceId: "mds-1", sourceName: "MGR-BRAVO-01", vendor: "CP" }], canCollect: true }
      : input.endsWith("/collect") ? { jobId: "job-1" }
      : input.includes("/collections/") ? (++polls < 3 ? { jobId: "job-1", state: "EXECUTING", step: 2, total: 8, reason: "" }
        : { jobId: "job-1", state: "FAILED", step: 3, total: 8, reason: "show devicegroups target=source-1: HTTP_403" })
      : { sources: [] };
    return new Response(JSON.stringify(body), { status: init?.method === "POST" ? 202 : 200 });
  }));
  const view = mount();
  const trigger = await collectTrigger("MGR-BRAVO-01");
  fireEvent.click(trigger);
  const action = await screen.findByRole("menuitem", { name: "Collect changes" });
  vi.useFakeTimers();
  expect(action).toBeEnabled();   // fake timers are active: a synchronous check, waitFor would never poll
  await act(async () => { fireEvent.click(action); });
  const advance = async (ms: number) => { await act(async () => { await vi.advanceTimersByTimeAsync(ms); }); };
  await advance(4999); expect(polls).toBe(0);
  await advance(1); expect(polls).toBe(1);
  expect(screen.getByText("Collecting · 2/8")).toBeInTheDocument();
  await advance(9999); expect(polls).toBe(1);
  await advance(1); expect(polls).toBe(2);
  hidden = true; fireEvent(document, new Event("visibilitychange"));
  await advance(60000); expect(polls).toBe(2);
  hidden = false; fireEvent(document, new Event("visibilitychange"));
  await advance(20000); expect(polls).toBe(3);
  expect(screen.getByText(/Last collection failed at collection step 3 of 8 — access was refused/)).toBeInTheDocument();
  expect(screen.getByText("show devicegroups target=source-1: HTTP_403").closest("details")).not.toHaveAttribute("open");
  expect(screen.queryByText(/Collecting ·/)).toBeNull();
  await advance(60000); expect(polls).toBe(3);
  view.unmount(); vi.useRealTimers(); vi.restoreAllMocks();
});
it("clearly badges a partial snapshot and its safe layer failure", async () => {
  mockFetch({ ...page, failures: [{ layerRef: "layer-1", reason: "access target=layer-1: TIMEOUT" }] }); mount(); await navigate();
  expect(await screen.findByText("Partial snapshot · incomplete")).toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent("the time limit was reached");
  expect(screen.queryByText(/access target=/)).toBeNull();
});
it("words a mapper snapshot failure with its sentence and token, not as an unanswered source", async () => {
  mockFetch({ ...page, failures: [{ layerRef: "snap-1", layerName: "config-structure", offset: 0, reason: "FGT_CONFIG_UNBALANCED" }] }); mount(); await navigate();
  expect(await screen.findByText("Partial snapshot · incomplete")).toBeInTheDocument();
  const alert = screen.getByRole("alert");
  expect(alert).toHaveTextContent("config-structure · offset 0: The configuration was read, but its block structure is damaged");
  expect(alert).toHaveTextContent("(FGT_CONFIG_UNBALANCED)");
  expect(screen.queryByText(/the source did not answer/)).toBeNull();
  expect(screen.queryByText(/Last collection failed/)).toBeNull();
});
it("states a NAT part the vendor cannot address uniquely as unknown, not as a failed or missing snapshot", async () => {
  mockFetch({ ...page, failures: [{ layerRef: "nat-1", layerName: "NAT", offset: 0, reason: "VENDOR_NAME_NOT_UNIQUE" }] }); mount(); await navigate();
  expect(await screen.findByText("Complete · some parts unknown")).toBeInTheDocument();
  expect(screen.getByText("NAT: unknown — vendor reported a name that is not unique")).toBeInTheDocument();
  expect(screen.queryByText("Partial snapshot · incomplete")).toBeNull();
  expect(screen.queryByRole("alert")).toBeNull();
});

it("discovers automatic collections and stops all pending polling on unmount", async () => {
  const fetch = vi.fn(async (input: string) => {
    const body = input === "/api/v2/policy/sources" ? { canCollect: false, sources: [{ sourceId: "pan-1", sourceName: "MGR-BRAVO-01", vendor: "PAN",
      collection: { jobId: "job-auto", state: "EXECUTING", reason: "", step: 4, total: 8 } }] }
      : input.includes("/collections/") ? { jobId: "job-auto", state: "EXECUTING", reason: "", step: 5, total: 8 } : { sources: [] };
    return new Response(JSON.stringify(body), { status: 200 });
  });
  vi.stubGlobal("fetch", fetch);
  vi.useFakeTimers();
  let view: ReturnType<typeof mount> | undefined;
  await act(async () => { view = mount(); });
  await openPicker();
  expect(screen.getByText("Collecting · 4/8")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /^Collection actions for / })).toBeNull();
  view!.unmount();
  await act(async () => { await vi.advanceTimersByTimeAsync(60000); });
  expect(fetch.mock.calls.some(([url]) => url.includes("/collections/"))).toBe(false);
});

it("keeps an uncollected source navigable with an accessible empty state without collecting", async () => {
  const fetch = vi.fn(async (input: string) => new Response(JSON.stringify(input === "/api/v2/policy/sources"
    ? { sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName, vendor: "PAN" }], canCollect: true }
    : { sources: [], containers: [] }), { status: 200 }));
  vi.stubGlobal("fetch", fetch); mount(); await openPicker();
  const tree = await screen.findByRole("navigation", { name: "Management policies" });
  await waitFor(() => expect(catalogCalls(fetch)).toHaveLength(2));
  expect(within(tree).getByRole("button", { expanded: true, name: metadata.sourceName })).toBeInTheDocument();
  expect(screen.getByRole("status", { name: "No collected policy" })).toHaveTextContent("nothing has been collected from them yet");
  expect(screen.queryByRole("region", { name: "Stored policy containers" })).toBeNull();
  expect(within(tree).queryByRole("button", { pressed: false })).toBeNull();
  expect(screen.queryByRole("region", { name: "Policy rulebase" })).toBeNull();
  expect(fetch.mock.calls.some(([url]) => url.endsWith("/collect"))).toBe(false);
});

it("displays each latest collection outcome without treating a partial completion as failure", async () => {
  const fetch = vi.fn(async (_input: string) => new Response(JSON.stringify({ canCollect: false, sources: [
    { sourceId: "pan-1", sourceName: "MGR-BRAVO-01", vendor: "PAN", collection: { jobId: "job-1", state: "FAILED", reason: "COLLECTION_FAILED: HTTP_403", step: 2, total: 8 } },
    { sourceId: "pan-partial", sourceName: "MGR-TANGO-02", vendor: "PAN", collection: { jobId: "job-2", state: "COMPLETED", reason: "PARTIAL_SNAPSHOT access target=layer-1: TIMEOUT", step: 4, total: 8 } },
    { sourceId: "pan-2", sourceName: "MGR-ROMEO-03", vendor: "PAN", collection: { jobId: "job-3", state: "COMPLETED", reason: "", step: 8, total: 8 } },
  ] }), { status: 200 }));
  vi.stubGlobal("fetch", fetch); mount(); await openPicker();
  await screen.findByRole("button", { name: "MGR-BRAVO-01" });
  expect(screen.getByText("Last collection failed at collection step 2 of 8 — access was refused")).toBeInTheDocument();
  expect(screen.getByText(/Completed with gaps \(unit count unknown\) · UNKNOWN/)).toBeInTheDocument();
  expect(screen.getByText("Collected · UNKNOWN")).toBeInTheDocument();
  expect(screen.queryByText("Loading policies…")).toBeNull();
  expect(catalogCalls(fetch)).toHaveLength(2);
  expect(catalogCalls(fetch)[0][0]).toBe("/api/v2/policy/sources");
});
it("reports catalog read failure explicitly without inventing zero containers", async () => {
  const fetch = mockFetch();
  fetch.mockImplementation(async (input: string) => input === "/api/v2/policy/devices" ? new Response("{}", { status: 500 })
    : new Response(JSON.stringify({ sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName, vendor: "PAN" }] }), { status: 200 }));
  mount();
  expect(await screen.findByText("Policy snapshots could not be loaded.")).toBeInTheDocument();
  expect(screen.queryByText("No policy containers in this snapshot.")).toBeNull();
});
it("preserves masked policy dates and numeric counts in the rendered view", async () => {
  mockFetch({ ...page, metadata: { ...metadata, collectedAt: "2026-10-02T03:50:21Z" }, total: 122 });
  mount(); await navigate();
  expect(await screen.findByText(/^Collected \d+ d ago \(2 Oct 2026, 06:50 GMT\+3\)$/)).toBeInTheDocument();
  expect(screen.getByText("1–122 of 122 rules")).toBeInTheDocument();
});
it("keeps the snapshot age and its warning visible on every tab, stronger past a week", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true, now: new Date("2026-10-30T12:00:00Z") });
  mockFetch({ ...page, metadata: { ...metadata, collectedAt: "2026-10-01T12:00:00Z" } });
  mount(); await navigate();
  const header = await screen.findByRole("region", { name: "Snapshot" });
  expect(header.querySelector("[data-freshness]")).toHaveAttribute("data-freshness", "old");
  expect(within(header).getByText("Collected 29 d ago (1 Oct 2026, 15:00 GMT+3)")).toBeInTheDocument();
  expect(within(header).getByRole("status")).toHaveTextContent(/^Snapshot is 29 days old: the scheduled refresh .* has not updated it\./);
  // The same line stays above the Policy Insights tab: its numbers are read against the same age.
  fireEvent.click(screen.getByRole("tab", { name: "Policy Insights" }));
  expect(screen.getByRole("region", { name: "Snapshot" })).toBeVisible();
  expect(within(screen.getByRole("region", { name: "Snapshot" })).getByRole("status")).toHaveTextContent("29 days old");
});
it.each([
  ["2026-10-30T11:00:00Z", "fresh", false, "Default"],
  ["2026-10-29T06:00:00Z", "stale", true, "Warning"],
  ["2026-10-20T06:00:00Z", "old", true, "Warning"],
])("colours the snapshot chip by age (%s → %s)", async (collectedAt, state, warned, colour) => {
  vi.useFakeTimers({ shouldAdvanceTime: true, now: new Date("2026-10-30T12:00:00Z") });
  mockFetch({ ...page, metadata: { ...metadata, collectedAt } });
  mount(); await navigate();
  const header = await screen.findByRole("region", { name: "Snapshot" });
  await waitFor(() => expect(header.querySelector("[data-freshness]")).toHaveAttribute("data-freshness", state));
  expect(within(header).queryByRole("status") !== null).toBe(warned);
  expect(header.querySelector(".MuiChip-root")!.className).toContain(`MuiChip-color${colour}`);
});
it("reads a Check Point target's missing sync state as not reported, and a Panorama sync claim as the claim", async () => {
  mockFetch({ ...page, metadata: { ...metadata, vendor: "CP", targets: [{ deviceId: "device-1", name: "FW-TANGO-04", context: "VS-ROMEO-01", syncStatus: "UNKNOWN" }] } });
  const { unmount } = mount(); await navigate();
  const dot = await screen.findByLabelText("Sync not reported by Check Point");
  expect(dot.closest("[data-sync]")).toHaveAttribute("data-sync", "not-reported");
  expect(screen.queryByLabelText("Sync UNKNOWN")).toBeNull();
  unmount(); vi.unstubAllGlobals();
  mockFetch({ ...page, metadata: { ...metadata, targets: [{ deviceId: "device-1", name: "FW-TANGO-04", context: "", syncStatus: "IN_SYNC" }, { deviceId: "device-2", name: "FW-TANGO-05", context: "", syncStatus: "OUT_OF_SYNC" }] } });
  mount(); await navigate();
  expect((await screen.findByLabelText("In sync")).closest("[data-sync]")).toHaveAttribute("data-sync", "good");
  expect(screen.getByLabelText("Out of sync").closest("[data-sync]")).toHaveAttribute("data-sync", "warn");
});
it("colours the tree's snapshot dots by age: a container as its stalest package, a policy as its own snapshot", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true, now: new Date("2026-10-30T12:00:00Z") });
  const fresh = { ...metadata, id: "policy-2", name: "OBJ-POLICY-02", collectedAt: "2026-10-30T06:00:00Z" };
  vi.stubGlobal("fetch", vi.fn(async (input: string) => new Response(JSON.stringify(input === "/api/v2/policy/sources"
    ? { canCollect: false, sources: [{ sourceId: "source-1", sourceName: "MGR-BRAVO-01", vendor: "PAN" }] } : { policies: [metadata, fresh], devices: [] }), { status: 200 })));
  mount(); await openPicker();
  const tree = await screen.findByRole("navigation", { name: "Management policies" });
  const containerDot = (await within(tree).findByRole("button", { name: metadata.containerName })).querySelector("[data-freshness]")!;
  expect(containerDot).toHaveAttribute("data-freshness", "old");
  expect(containerDot).toHaveAttribute("aria-label", "Stored snapshot · older than a week");
  fireEvent.click(within(tree).getByRole("button", { name: metadata.containerName }));
  const dots = (await within(tree).findAllByRole("button", { name: /^Policy / })).map(button => button.querySelector("[data-freshness]")!);
  expect(dots.map(dot => dot.getAttribute("data-freshness"))).toEqual(["old", "fresh"]);
  expect(dots[1]).toHaveAttribute("aria-label", "Stored snapshot · current");
  expect(getComputedStyle(dots[0]).backgroundColor).not.toBe(getComputedStyle(dots[1]).backgroundColor);
  expect(within(tree).queryByLabelText("Stored snapshot")).toBeNull();
  // The helpers behind the dots: the oldest stamp wins, an unreadable one is "age unknown".
  expect(oldestCollectedAt([metadata, fresh])).toBe("2026-10-01T12:00:00.000Z"); expect(oldestCollectedAt([{ collectedAt: "" }])).toBeUndefined();
  expect(snapshotDot(undefined, new Date())).toMatchObject({ state: "unknown", label: "Stored snapshot · age unknown" });
  expect(snapshotDot("2026-10-29T06:00:00Z", new Date("2026-10-30T12:00:00Z"))).toMatchObject({ state: "stale", label: "Stored snapshot · older than a day", color: m3.warningInk });
  expect(snapshotDot("2026-10-01T12:00:00Z", new Date("2026-10-30T12:00:00Z"))).toMatchObject({ state: "old", color: m3.warningInk });
  expect(snapshotDot("2026-10-30T10:00:00Z", new Date("2026-10-30T12:00:00Z"))).toMatchObject({ state: "fresh", color: m3.neutralInk });
});
it("reads the bulkhead's 503 POLICY_BUSY as a wait on the catalog and on the rules read", async () => {
  const busy = () => new Response(JSON.stringify({ error: "POLICY_BUSY" }), { status: 503, headers: { "Retry-After": "5" } });
  vi.stubGlobal("fetch", vi.fn(async (input: string) => input === "/api/v2/policy/sources" ? busy() : new Response("{}", { status: 200 })));
  const view = mount();
  const failed = await screen.findByText("Policy analysis is busy; retry in a few seconds.");
  expect(failed.closest("[data-error-code]")).toHaveAttribute("data-error-code", "POLICY_BUSY");
  view.unmount(); vi.unstubAllGlobals();
  const fetch = mockFetch();
  fetch.mockImplementation(async (input: string) => input.includes("/policies/") ? busy()
    : new Response(JSON.stringify(treeBody(input) ?? { sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName, vendor: metadata.vendor }], canCollect: false }), { status: 200, headers: { "X-Nexus-Masked": "true" } }));
  mount(); await navigate();
  expect(await screen.findByText("Policy analysis is busy; retry in a few seconds.")).toBeInTheDocument();
  expect(screen.queryByText("Policy rules could not be loaded.")).toBeNull();
});
it("inks the container table's last-collected age by freshness", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true, now: new Date("2026-10-30T12:00:00Z") });
  const stale = { ...metadata, id: "policy-2", containerId: "container-2", containerName: "DOM-TANGO-02", collectedAt: "2026-10-28T12:00:00Z",
    targets: [{ deviceId: "d1", name: "FW-TANGO-01", context: "", syncStatus: "IN_SYNC" }, { deviceId: "d2", name: "FW-TANGO-02", context: "", syncStatus: "OUT_OF_SYNC" }] };
  vi.stubGlobal("fetch", vi.fn(async (input: string) => new Response(JSON.stringify(input === "/api/v2/policy/sources"
    ? { canCollect: false, sources: [{ sourceId: "source-1", sourceName: "MGR-BRAVO-01", vendor: "PAN" }] } : { policies: [metadata, stale], devices: [] }), { status: 200 })));
  mount();
  const rows = within(await screen.findByRole("region", { name: "Stored policy containers" })).getAllByRole("row");
  expect(rows[1].querySelector("[data-freshness]")).toHaveAttribute("data-freshness", "old");
  expect(rows[2].querySelector("[data-freshness]")).toHaveAttribute("data-freshness", "stale");
  expect(rows[2].querySelector("[data-freshness]")).toHaveTextContent("2 d ago");
  expect(rows[2].querySelector("[data-installation]")).toHaveTextContent("1 in sync · 1 out of sync");
  expect(rows[2].querySelector('[data-installation-word="out-of-sync"]')).toHaveTextContent("out of sync");
});
it("ends an empty rule response with an explicit failure", async () => {
  const fetch = mockFetch();
  fetch.mockImplementation(async (input: string) => new Response(JSON.stringify(treeBody(input)
    ?? (input === "/api/v2/policy/sources" ? { sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName, vendor: "PAN" }] } : {})), { status: 200 }));
  mount(); await navigate();
  expect(await screen.findByText("Policy rules could not be loaded.")).toBeInTheDocument();
  expect(screen.getByText("Policy rules could not be loaded.").textContent).toMatch(loadErrorText);
  expect(screen.queryByText("Loading rules…")).toBeNull();
});

it("shows layer and rule progress and labels incomplete layers with reached offsets", async () => {
  vi.stubGlobal("fetch", vi.fn(async (input: string) => {
    const body = input === "/api/v2/policy/sources" ? { sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName,
      vendor: "CP", collection: { jobId: "job-auto", state: "EXECUTING", reason: "", step: 12, total: 0, layer: 2, layers: 5, rulesFetched: 4000 } }], canCollect: false }
      : treeBody(input) ?? { ...page, failures: [{ layerRef: "layer-2", layerName: "OBJ-LAYER-02", offset: 4000, reason: "COLLECTION_FAILED: JOB_DEADLINE" }] };
    return new Response(JSON.stringify(body), { status: 200, headers: { "X-Nexus-Masked": "true" } });
  }));
  mount();
  await openPicker();
  expect(await screen.findByText("Collecting · unit 2/5, rules fetched 4000")).toBeInTheDocument();
  await navigate();
  expect(await screen.findByText("OBJ-LAYER-02 · offset 4000: Last collection failed — the time limit was reached")).toBeInTheDocument();
});
it("keeps UUIDs out of primary names and the empty state inside content only", async () => {
  const id = "00000000-0000-4000-8000-000000000001";
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ canCollect: false,
    sources: [{ sourceId: id, sourceName: `Panorama ${id}`, vendor: "PAN" }] }), { status: 200 })));
  mount(); await openPicker();
  await screen.findByRole("button", { name: "Management server" });
  expect(screen.queryByText(new RegExp(id))).toBeNull();
  const content = screen.getByRole("region", { name: "Policy content" });
  expect(within(content).getByRole("status", { name: "No collected policy" })).toBeInTheDocument();
  expect(within(screen.getByRole("navigation")).queryByText("No assigned policy snapshot")).toBeNull();
  await openPicker(); expect(screen.getByLabelText("Jump to device's policy")).toBeInTheDocument();
});
it("keeps every collection failure sentence clear of the screen load-error guard", async () => {
  const reasons = ["TIMEOUT", "TimedOut", "JOB_DEADLINE", "HTTP_403", "AuthenticationFailed", "HostKeyRejected",
    "PARSE", "INVALID", "RESPONSE", "XML", "COLLECTION_FAILED", ""];
  const sources = reasons.flatMap(reason => [reason, `PARTIAL_SNAPSHOT ${reason}`]).map((reason, index) => ({
    sourceId: `source-${index}`, sourceName: `MGR-TANGO-${String(index + 1).padStart(2, "0")}`, vendor: "CP",
    collection: { jobId: `job-${index}`, state: "FAILED", reason, step: 2, total: index % 2 ? 0 : 8 },
  }));
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ canCollect: false, sources }), { status: 200 })));
  mount(); await openPicker();
  await screen.findByRole("button", { name: "MGR-TANGO-01" });
  const sentences = screen.getAllByText(/^Last collection/);
  expect(sentences).toHaveLength(sources.length);
  for (const sentence of sentences) expect(sentence.textContent).not.toMatch(loadErrorText);
});

it("shows a human failure and relative time once with admin-only details and transcript", async () => {
  const reason = "mgmt_cli show-access-rulebase target=layer-1: INVALID_OR_INCOMPLETE_RESPONSE";
  const at = new Date(Date.now() - 8 * 60000).toISOString();
  const respond = (allowed: boolean) => vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ canCollect: allowed,
    sources: [{ sourceId: "source-1", sourceName: "MGR-BRAVO-01", vendor: "CP",
      collection: { jobId: "job-1", state: "FAILED", reason, step: 12, total: 55, collectedAt: at, hasTranscript: true } }] }), { status: 200 })));
  respond(true);
  const view = mount(); await openPicker();
  const sentence = await screen.findByText(/Last collection failed.*the reply was incomplete/);
  expect(sentence).toHaveTextContent("8 min ago");
  expect(screen.getAllByText(/Last collection failed/)).toHaveLength(1);
  const disclosure = screen.getByText("Details").closest("details")!;
  expect(disclosure.open).toBe(false);
  fireEvent.click(screen.getByText("Details"));
  expect(within(disclosure).getByText(reason)).toBeInTheDocument();
  expect(within(disclosure).getByRole("button", { name: "Transcript" })).toBeInTheDocument();
  // The Download beside it reads this job's transcript through the same admin-gated path (PO 2026-10-25).
  fireEvent.click(within(disclosure).getByRole("button", { name: "Download" }));
  await waitFor(() => expect(fetch).toHaveBeenCalledWith("/jobs/job-1/transcript", expect.anything()));
  view.unmount(); respond(false); mount();
  await openPicker();
  await screen.findByText(/Last collection failed/);
  expect(screen.queryByText("Details")).toBeNull();
  expect(screen.queryByText(reason)).toBeNull();
  expect(screen.queryByRole("button", { name: "Transcript" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Download" })).toBeNull();
});
it("refreshes opened navigation and the selected rulebase automatically after polling ends", async () => {
  let completed = false;
  const fetch = vi.fn(async (input: string) => {
    const body = input === "/api/v2/policy/sources" ? { canCollect: false, sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName, vendor: "PAN",
      collection: { jobId: "job-auto", state: completed ? "COMPLETED" : "EXECUTING", reason: "", step: completed ? 8 : 6, total: 8 } }] }
      : input.includes("/collections/") ? (completed = true, { jobId: "job-auto", state: "COMPLETED", reason: "", step: 8, total: 8 })
      : treeBody(input) ?? page;
    return new Response(JSON.stringify(body), { status: 200 });
  });
  vi.stubGlobal("fetch", fetch); mount(); await navigate();
  await screen.findByRole("region", { name: "Policy rulebase" });
  await openPicker();
  const source = screen.getByRole("group", { name: "Policy source" });
  expect(within(source).getByText("Collecting · 6/8")).toBeInTheDocument();
  const before = fetch.mock.calls.filter(([url]) => url.includes("/policies/")).length;
  vi.useFakeTimers();
  fireEvent(document, new Event("visibilitychange"));
  await act(async () => { await vi.advanceTimersByTimeAsync(5000); });
  await act(async () => { await Promise.resolve(); });
  expect(completed).toBe(true);
  expect(screen.queryByText("Collecting · 6/8")).toBeNull();
  expect(screen.getByRole("button", { name: `Policy ${metadata.name}`, pressed: true })).toBeInTheDocument();
  expect(screen.getByRole("region", { name: "Policy rulebase" })).toBeInTheDocument();
  expect(fetch.mock.calls.filter(([url]) => url.includes("/policies/")).length).toBeGreaterThan(before);
});
it("jumps to a loaded assigned policy from the content header", async () => {
  mockFetch(); mount(); await navigate();
  await screen.findByRole("region", { name: "Policy rulebase" });
  await openPicker();
  fireEvent.mouseDown(screen.getByLabelText("Jump to device's policy"));
  fireEvent.click(await screen.findByRole("option", { name: "FW-TANGO-04" }));
  expect(screen.getByRole("button", { name: `Policy ${metadata.name}`, pressed: true })).toBeInTheDocument();
  expect(screen.queryByText("No assigned policy snapshot")).toBeNull();
});

it.each([true, false])("gates source progress cancellation with canCancel=%s", async canCancel => {
  const fetch = vi.fn(async (input: string, init?: RequestInit) => {
    const body = input === "/session/status" ? { csrf_token: "synthetic-csrf" }
      : input === "/api/v2/policy/sources" ? { canCollect: true, canCancel, sources: [{
        sourceId: "mds-1", sourceName: "MGR-BRAVO-01", vendor: "CP", collection: {
          jobId: "job-1", state: "EXECUTING", reason: "", step: 2, total: 5,
        },
      }] }
      : input.endsWith("/cancel") ? { jobId: "job-1", state: "EXECUTING", cancelRequested: true }
      : input.includes("/collections/") ? { jobId: "job-1", state: "EXECUTING", reason: "", step: 2, total: 5 }
      : { sources: [] };
    return new Response(JSON.stringify(body), { status: init?.method === "POST" ? 202 : 200 });
  });
  vi.stubGlobal("fetch", fetch); mount();
  await openPicker();
  await screen.findByText("Collecting · 2/5");
  if (!canCancel) { expect(screen.queryByRole("button", { name: "Cancel" })).toBeNull(); return; }
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(await screen.findByRole("button", { name: "Cancel requested" })).toBeDisabled();
  expect(fetch.mock.calls.some(([url, init]) => url === "/api/v2/jobs/job-1/cancel" && init?.method === "POST")).toBe(true);
});

it("maps outcomes independently of generic reasons and bounds every progress form", () => {
  const base = { jobId: "job-latest", state: "COMPLETED", reason: "COLLECTION_FAILED", step: 221, total: 60 };
  expect(collectionOutcome(base)).toBe("COMPLETED");
  expect(collectionOutcome({ ...base, outcome: "PARTIAL" })).toBe("PARTIAL");
  expect(collectionOutcome({ ...base, reason: "PARTIAL_SNAPSHOT layer-1: TIMEOUT" })).toBe("PARTIAL");
  expect(collectionOutcome({ ...base, state: "FAILED" })).toBe("FAILED");
  expect(collectionOutcome({ ...base, state: "FAILED", outcome: "PARTIAL" })).toBe("FAILED");
  expect(collectionOutcome({ ...base, state: "EXECUTING", outcome: "PARTIAL" })).toBe("RUNNING");
  expect(progress(221, 60)).toBe("step 60 of 60");
  expect(progress(221, 60, false)).toBe("60/60");
  expect(progress(221, 0)).toBe("221 steps");
  expect(progress(-1, 60)).toBe("step 0 of 60");
  expect(progress(NaN, 0)).toBe("0 steps");
  expect(csvCell(' ="synthetic"')).toBe('"\' =""synthetic"""');
  expect(csvCell(null)).toBe('""');
  expect(csvCell(undefined)).toBe('""');
  expect(csvCell(42)).toBe('"42"');
  expect(csvCell(-1)).toBe('"\'-1"');
  expect(csvCell("\t+cmd")).toBe('"\'\t+cmd"');
});

it("reaches all 54 catalog containers even when the collection source is ineligible and searches descendants", async () => {
  const policies = Array.from({ length: 54 }, (_, i) => ({ ...metadata, id: `policy-${i}`, containerId: `container-${i}`,
    containerName: `DOM-TANGO-${i}`, name: `OBJ-POLICY-${i}`, ruleCount: i + 1, accessRuleCount: i + 1, natRuleCount: 0 }));
  vi.stubGlobal("fetch", vi.fn(async (input: string) => new Response(JSON.stringify(input.endsWith("/sources")
    ? { sources: [], canCollect: false } : { policies, devices: metadata.targets }), { status: 200 })));
  mount(); await openPicker();
  await screen.findByText("Panorama · 54 containers");
  expect(screen.getAllByRole("group", { name: "Policy container" })).toHaveLength(54);
  expect(screen.getByText("1 policies · 54 access · 0 NAT rules")).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Search containers, policies"), { target: { value: "OBJ-POLICY-53" } });
  expect(screen.getAllByRole("group", { name: "Policy container" })).toHaveLength(1);
  expect(screen.getByRole("button", { name: "Policy OBJ-POLICY-53" })).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Selection actions" }));
  expect(screen.queryByRole("menuitem", { name: "Collect selected" })).toBeNull();
});

it("shows the latest source job after refresh without leaking previous totals", async () => {
  let latest = { jobId: "job-old", state: "FAILED", reason: "TIMEOUT", step: 221, total: 60 };
  const fetch = mockFetch();
  fetch.mockImplementation(async (input: string) => new Response(JSON.stringify(input.endsWith("/sources")
    ? { sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName, vendor: "PAN", collection: latest }], canCollect: false }
    : treeBody(input) ?? page), { status: 200 }));
  mount(); await openPicker();
  expect(await screen.findByText(/failed at collection step 60 of 60/)).toBeInTheDocument();
  latest = { jobId: "job-new", state: "COMPLETED", reason: "COLLECTION_FAILED", step: 4, total: 0 };
  fireEvent.click(screen.getByRole("button", { name: "Refresh snapshots" }));
  await openPicker();
  expect(await screen.findByText("Collected · UNKNOWN")).toBeInTheDocument();
  expect(screen.queryByText(/failed at collection/)).toBeNull();
  latest = { jobId: "job-next", state: "EXECUTING", reason: "", step: 1, total: 0 };
  fireEvent.click(screen.getByRole("button", { name: "Refresh snapshots" }));
  await openPicker();
  expect(await screen.findByText("Collecting · 1 steps")).toBeInTheDocument();
  expect(screen.queryByText(/60 of 60/)).toBeNull();
});

const readBlob = (blob: Blob) => typeof blob.text === "function" ? blob.text() : new Promise<string>(resolve => { const reader = new FileReader(); reader.onload = () => resolve(String(reader.result)); reader.readAsText(blob); });
const RULES_HEADER = "Policy,Rule number,Rule,RuleLabel,Hit count\r\n";
const csvOf = (policy: string, ...rows: string[]) => RULES_HEADER + rows.map(row => `"${policy}",${row}\r\n`).join("");
const secondPolicy = { ...metadata, id: "policy-2", name: "OBJ-POLICY-02" };
/** Two policies in one container; each rules.csv answer comes from `answers` by policy id (a Response or a function making one). */
function mockTwoPolicies(answers: Record<string, () => Response>) {
  const fetch = vi.fn(async (input: string, _init?: RequestInit) => {
    const csv = /\/policies\/([^/]+)\/rules\.csv/.exec(input);
    if (csv) return answers[csv[1]]();
    const body = input === "/api/v2/policy/devices" ? { policies: [metadata, secondPolicy], devices: metadata.targets }
      : input.startsWith("/api/v2/policy/tree") && new URL(input, "https://example.invalid").searchParams.get("container") ? { policies: [metadata, secondPolicy] }
      : treeBody(input) ?? (input === "/api/v2/policy/sources" ? { sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName, vendor: metadata.vendor }], canCollect: false } : page);
    return new Response(JSON.stringify(body), { status: 200, headers: { "X-Nexus-Masked": "true" } });
  });
  vi.stubGlobal("fetch", fetch);
  return fetch;
}
async function selectContainerAndExport() {
  await openPicker();
  const menu = await screen.findByRole("button", { name: "Selection actions" });
  await waitFor(() => expect(screen.getByRole("checkbox", { name: `Select ${metadata.containerName}` })).toBeEnabled());
  fireEvent.click(screen.getByRole("checkbox", { name: `Select ${metadata.containerName}` }));
  await pickItem(menu, "Export selected rules (CSV)");
}
it("selects containers and policies and exports the server rules file without collection permission", async () => {
  const fetch = mockFetchWithRulesCsv(new Response(csvOf("OBJ-POLICY-01", '1,"OBJ-RULE-01","1 · OBJ-RULE-01",42'), { status: 200, headers: { "Content-Type": "text/csv" } }));
  const download = stubDownload();
  mount(); await navigate();
  await screen.findByRole("region", { name: "Policy rulebase" });
  await openPicker();
  const menu = screen.getByRole("button", { name: "Selection actions" });
  fireEvent.click(menu);
  expect(await screen.findByRole("menuitem", { name: "Export selected rules (CSV)" })).toHaveAttribute("aria-disabled", "true");
  fireEvent.keyDown(screen.getByRole("menu"), { key: "Escape" });
  await waitFor(() => expect(screen.getByRole("checkbox", { name: `Select ${metadata.containerName}` })).toBeEnabled());
  fireEvent.click(screen.getByRole("checkbox", { name: `Select ${metadata.containerName}` }));
  expect(screen.getByRole("checkbox", { name: `Select ${metadata.name}` })).toBeChecked();
  await pickItem(menu, "Export selected rules (CSV)");
  await screen.findByText("Exported 1 rules.");
  // The server's file, unfiltered, and no client-built row: no page read of the policy for the export.
  expect(fetch.mock.calls.filter(([url]) => String(url).includes("/rules.csv")).map(([url]) => String(url))).toEqual([`/api/v2/policy/policies/${metadata.id}/rules.csv?q=`]);
  expect(download.created).toHaveLength(1);
  expect(await readBlob(download.created[0])).toBe(csvOf("OBJ-POLICY-01", '1,"OBJ-RULE-01","1 · OBJ-RULE-01",42'));
  expect(download.click).toHaveBeenCalledOnce();
  expect(fetch.mock.calls.some(([url]) => String(url).endsWith("/collect"))).toBe(false);
  await waitFor(() => expect(screen.getByRole("checkbox", { name: `Select ${metadata.name}` })).toBeEnabled());
  fireEvent.click(screen.getByRole("checkbox", { name: `Select ${metadata.name}` }));
  fireEvent.click(menu);
  expect(await screen.findByRole("menuitem", { name: "Export selected rules (CSV)" })).toHaveAttribute("aria-disabled", "true");
});
it("joins the server files of several selected policies under the first header and counts rows, not lines", async () => {
  const first = csvOf("OBJ-POLICY-01", '1,"OBJ-RULE-01","1 · OBJ-RULE-01",42');
  // A quoted cell holds a line break: that is one row, not two.
  const next = csvOf("OBJ-POLICY-02", '1,"OBJ-RULE-02","1 · line one\r\nline two",7', '2,"OBJ-RULE-03","2",UNKNOWN');
  mockTwoPolicies({ "policy-1": () => new Response(first, { status: 200 }), "policy-2": () => new Response("\ufeff" + next, { status: 200 }) });
  const download = stubDownload();
  mount(); await selectContainerAndExport();
  await screen.findByText("Exported 3 rules.");
  expect(download.created).toHaveLength(1);
  const text = await readBlob(download.created[0]);
  expect(text).toBe(first + next.slice(RULES_HEADER.length));
  expect(text.split(RULES_HEADER)).toHaveLength(2);
  expect(text).not.toContain("\ufeff");
});
it("writes no file when the selected policies' files have different columns", async () => {
  mockTwoPolicies({ "policy-1": () => new Response(csvOf("OBJ-POLICY-01", '1,"OBJ-RULE-01","1 · OBJ-RULE-01",42'), { status: 200 }),
    "policy-2": () => new Response('Policy,Rule number,Rule,RuleLabel\r\n"OBJ-POLICY-02",1,"OBJ-RULE-02","1"\r\n', { status: 200 }) });
  const download = stubDownload();
  mount(); await selectContainerAndExport();
  await screen.findByText("The files of the selected policies have different columns and were not merged.");
  expect(download.created).toHaveLength(0);
  expect(download.click).not.toHaveBeenCalled();
});
it("says when a policy's file holds only the first 20000 rules, and keeps the cap line at the end of the joined file", async () => {
  const cap = '"capped at 20000 rules; narrow the query"\r\n';
  mockTwoPolicies({ "policy-1": () => new Response(csvOf("OBJ-POLICY-01", '1,"OBJ-RULE-01","1",42') + cap, { status: 200, headers: { "X-Rows-Capped": "true" } }),
    "policy-2": () => new Response(csvOf("OBJ-POLICY-02", '1,"OBJ-RULE-02","1",7'), { status: 200 }) });
  const download = stubDownload();
  mount(); await selectContainerAndExport();
  await screen.findByText("Exported 2 rules. A file holds only the first 20000 rules of a policy.");
  const text = await readBlob(download.created[0]);
  expect(text).toBe(RULES_HEADER + '"OBJ-POLICY-01",1,"OBJ-RULE-01","1",42\r\n"OBJ-POLICY-02",1,"OBJ-RULE-02","1",7\r\n' + cap);
});
it("shows the failure sentence and writes no file when one selected policy's export fails", async () => {
  mockTwoPolicies({ "policy-1": () => new Response(csvOf("OBJ-POLICY-01", '1,"OBJ-RULE-01","1",42'), { status: 200 }),
    "policy-2": () => new Response(JSON.stringify({ error: "POLICY_BUSY" }), { status: 503 }) });
  const download = stubDownload();
  mount(); await selectContainerAndExport();
  await screen.findByText("Rule export is temporarily unavailable. No file was created.");
  expect(download.created).toHaveLength(0);
  expect(download.click).not.toHaveBeenCalled();
  expect(screen.queryByText(/^Exported/)).toBeNull();
});

it("deduplicates selected PAN policies into one authorized source collection", async () => {
  const fetch = vi.fn(async (input: string, init?: RequestInit) => new Response(JSON.stringify(
    input.endsWith("/sources") ? { sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName, vendor: "PAN" }], canCollect: true }
    : input.endsWith("/devices") ? { policies: [metadata, { ...metadata, id: "policy-2", name: "OBJ-POLICY-02" }], devices: metadata.targets }
    : input === "/session/status" ? { csrf_token: "synthetic-csrf" }
    : init?.method === "POST" ? { jobId: "job-selected" } : page), { status: init?.method === "POST" ? 202 : 200 }));
  vi.stubGlobal("fetch", fetch); mount(); await openPicker();
  const menu = await screen.findByRole("button", { name: "Selection actions" });
  fireEvent.click(menu);
  expect(await screen.findByRole("menuitem", { name: "Collect selected" })).toHaveAttribute("aria-disabled", "true");
  fireEvent.keyDown(screen.getByRole("menu"), { key: "Escape" });
  await waitFor(() => expect(screen.getByRole("checkbox", { name: `Select ${metadata.containerName}` })).toBeEnabled());
  fireEvent.click(await screen.findByRole("checkbox", { name: `Select ${metadata.containerName}` }));
  await pickItem(menu, "Collect selected");
  await screen.findByText("Collecting · 0 steps");
  const posts = fetch.mock.calls.filter(([, init]) => init?.method === "POST");
  expect(posts).toHaveLength(1);
  expect(JSON.parse(posts[0][1]?.body as string)).toEqual({ domainRef: "", mode: "CHANGED_ONLY" });
});

it("collects selected CP domains sequentially and refreshes after each completion", async () => {
  const second = { ...metadata, id: "policy-2", vendor: "CP", containerId: "container-2", containerName: "DOM-ROMEO-02", name: "OBJ-POLICY-02" };
  const posts: string[] = [];
  let latest: { jobId: string; state: string; reason: string; step: number; total: number } | undefined;
  const fetch = vi.fn(async (input: string, init?: RequestInit) => {
    let body: unknown;
    if (init?.method === "POST") {
      posts.push(JSON.parse(init.body as string).domainRef);
      latest = { jobId: `job-${posts.length}`, state: "EXECUTING", reason: "", step: 1, total: 0 };
      body = { jobId: latest.jobId };
    } else if (input.endsWith("/sources")) body = { sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName, vendor: "CP", collection: latest }], canCollect: true };
    else if (input.endsWith("/devices")) body = { policies: [{ ...metadata, vendor: "CP" }, second], devices: metadata.targets };
    else if (input.includes("/collections/")) { latest = { ...latest!, state: "COMPLETED" }; body = latest; }
    else body = { csrf_token: "synthetic-csrf" };
    return new Response(JSON.stringify(body), { status: init?.method === "POST" ? 202 : 200 });
  });
  vi.stubGlobal("fetch", fetch); mount(); await openPicker();
  await waitFor(() => expect(screen.getByRole("checkbox", { name: `Select ${metadata.containerName}` })).toBeEnabled());
  fireEvent.click(await screen.findByRole("checkbox", { name: `Select ${metadata.containerName}` }));
  fireEvent.click(screen.getByRole("checkbox", { name: "Select DOM-ROMEO-02" }));
  fireEvent.click(screen.getByRole("button", { name: "Selection actions" }));
  const collectSelected = await screen.findByRole("menuitem", { name: "Collect selected" });
  vi.useFakeTimers();
  expect(collectSelected).toBeEnabled();   // fake timers are active: a synchronous check, waitFor would never poll
  await act(async () => { fireEvent.click(collectSelected); });
  expect(posts).toEqual([metadata.containerId]);
  await act(async () => { await vi.advanceTimersByTimeAsync(5000); });
  expect(posts).toEqual([metadata.containerId, second.containerId]);
  await act(async () => { await vi.advanceTimersByTimeAsync(5000); });
  expect(screen.getByText("Collected · UNKNOWN")).toBeInTheDocument();
  expect(screen.queryByText(/collection scopes waiting/)).toBeNull();
  expect(fetch.mock.calls.filter(([url]) => url.endsWith("/devices"))).toHaveLength(3);
});

it("selects single rules from table rows without expanding them and keeps Select all in the table header", async () => {
  const second: PolicyRule = { ...rule, id: "rule-2", number: 2, name: "OBJ-RULE-02", enabled: true };
  mockFetch({ ...page, total: 2, sections: [{ ...page.sections[0], total: 2, rules: [rule, second] }] }); mount(); await navigate();
  const rulebase = await screen.findByRole("region", { name: "Policy rulebase" });
  const table = within(rulebase).getByRole("table", { name: "Policy rules" });
  expect(within(within(table).getAllByRole("columnheader")[0]).getByRole("checkbox", { name: "Select all" })).toBeInTheDocument();
  fireEvent.click(within(table).getByRole("checkbox", { name: "Select rule 2" }));
  expect(screen.getByText("1 selected")).toBeInTheDocument();
  expect(within(table).getByRole("row", { name: "Rule 2: OBJ-RULE-02" })).toHaveAttribute("aria-expanded", "false");
  expect(within(table).getByRole("checkbox", { name: "Select all" })).toHaveAttribute("data-indeterminate", "true");
  fireEvent.click(within(table).getByRole("checkbox", { name: "Select rule 2" }));
  expect(screen.queryByText("1 selected")).toBeNull();
});
it("selects all matching rules across API pages and clears the active query chips", async () => {
  const fetch = vi.fn(async (input: string) => {
    const body = treeBody(input) ?? (input === "/api/v2/policy/sources" ? { sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName, vendor: metadata.vendor }], canCollect: false }
      : { ...page, page: input.includes("page=1") ? 1 : 0, total: 201, sections: [{ ...page.sections[0], rules: input.includes("page=1") ? [{ ...rule, id: "last-rule", number: 201 }] : Array.from({ length: 200 }, (_, i) => ({ ...rule, id: `rule-${i}`, number: i + 1 })) }] });
    return new Response(JSON.stringify(body), { status: 200 });
  });
  vi.stubGlobal("fetch", fetch); mount(); await navigate();
  const all = await findByAria("Select all"); fireEvent.click(all);
  expect(await screen.findByText("201 selected")).toBeInTheDocument();
  expect(fetch.mock.calls.some(([url]) => url.includes("page=1"))).toBe(true);
  fireEvent.change(getFieldByLabel("Rule query"), { target: { value: "action='accept' AND enabled=true" } });
  expect(await screen.findByText("action='accept'")).toBeInTheDocument(); expect(screen.getByText("enabled=true")).toBeInTheDocument();
  fireEvent.click(screen.getByText("Clear", { selector: "button" }));
  await waitFor(() => expect(getFieldByLabel("Rule query")).toHaveValue(""));
});

it("maps each source job and formats collection time in the display timezone", () => {
  const now = new Date("2026-10-02T08:06:00Z");
  const job = { jobId: "job-latest", state: "COMPLETED", reason: "", step: 8, total: 8, collectedAt: "2026-10-02T06:06:00Z" };
  expect(collectedLabel(job.collectedAt, now)).toBe("Collected 2 h ago (2 Oct 2026, 09:06 GMT+3)");
  expect(collectedLabel("not-a-time", now)).toBe("Collection time unknown");
  expect(sourceStatusLabel(job, now)).toBe("Collected · 2 h ago");
  expect(collectionOutcome({ ...job, state: "RUNNING" })).toBe("RUNNING");
  expect(sourceStatusLabel({ ...job, outcome: "PARTIAL", reason: "PARTIAL_SNAPSHOT access: TIMEOUT" }, now)).toMatch(/^Completed with gaps \(unit count unknown\) · 2 h ago/);
  expect(sourceStatusLabel({ ...job, state: "CANCELLED", reason: "Collection cancelled" }, now)).toBe("Cancelled · Collection cancelled");
  expect(sourceStatusLabel({ ...job, state: "FAILED", reason: "TIMEOUT" }, now)).toContain("time limit was reached");
});


it.each(["running", "stalled", "completed", "gaps", "failed"])("renders the %s collection card", async state => {
  const now = new Date();
  const job: PolicyCollectionStatus = { jobId: "job-progress", state: "EXECUTING", reason: "", step: 765, total: 0,
    packagesDone: 14, packagesTotal: 43, domainsDone: 3, domainsTotal: 3, layer: 2, layers: 2, rulesFetched: 2701,
    startedAt: new Date(now.getTime() - 23 * 60000).toISOString(),
    lastActivityAt: new Date(now.getTime() - (state === "stalled" ? 121 : 12) * 1000).toISOString(), readTimeoutSeconds: 60 };
  if (state === "completed" || state === "gaps") job.state = "COMPLETED";
  if (state === "gaps") { job.outcome = "PARTIAL"; job.gapUnits = 2; job.unitFailureCodes = ["TIMEOUT", "HTTP_403"]; }
  if (state === "failed") { job.state = "FAILED"; job.reason = "TIMEOUT"; }
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ canCollect: false,
    sources: [{ sourceId: "source-progress", sourceName: "MGR-BRAVO-01", vendor: "CP", collection: job }] }), { status: 200 })));
  mount();
  await openPicker();
  await screen.findByRole("button", { name: "MGR-BRAVO-01" });
  if (state === "running" || state === "stalled") {
    expect(within(screen.getByRole("group", { name: "Policy source" })).getByRole("status")).toHaveTextContent(/Running for 23 min · 14\/43 packages · 2,701 rules · last activity/);
    expect(screen.getByText("Current package layer 2/2")).toBeInTheDocument();
    expect(screen.queryByText("No activity for more than twice the read timeout.") !== null).toBe(state === "stalled");
  } else if (state === "gaps") {
    expect(screen.getByText(/Completed with gaps \(2 units\)/)).toBeInTheDocument();
    expect(screen.getByText("2 unit failures")).toBeInTheDocument();
    // Codes stay readable for every role, behind one Details disclosure instead of inline text.
    const disclosure = screen.getByText("Details").closest("details")!;
    expect(disclosure.open).toBe(false);
    fireEvent.click(screen.getByText("Details"));
    expect(within(disclosure).getByText("1 unit: A read reached its time limit. A later collection may succeed. (TIMEOUT)")).toBeInTheDocument();
    expect(within(disclosure).getByText("1 unit: The management API answered HTTP 403. (HTTP_403)")).toBeInTheDocument();
    expect(screen.queryByText(/COLLECTION_FAILED/)).toBeNull();
    expect(within(disclosure).queryByRole("button", { name: "Transcript" })).toBeNull();
  } else if (state === "completed") expect(screen.getByText("Collected · UNKNOWN")).toBeInTheDocument();
  else expect(screen.getByText(/Last collection failed.*time limit was reached/)).toBeInTheDocument();
});

it("folds an MDS card's domains and failure codes into one status line plus Details", async () => {
  const job: PolicyCollectionStatus = { jobId: "job-mds", state: "COMPLETED", outcome: "PARTIAL", reason: "", step: 3, total: 3, gapUnits: 2,
    unitFailureCodes: ["INVALID_OR_INCOMPLETE_RESPONSE", "TIMEOUT"], domainsReused: 1, domainsCollected: 2, rulesReused: 10, rulesFetched: 20, hasTranscript: true,
    domains: [{ containerId: "dom-1", status: "REUSED", rules: 10, publishTime: "2026-10-03T00:00:00Z" },
      { containerId: "dom-2", status: "COLLECTED", rules: 12 }, { containerId: "dom-3", status: "COLLECTED", rules: 8 }] };
  expect(collectionSummaryLine(job, true)).toBe("3 domains: 1 reused, 2 collected · 2 unit failures");
  expect(collectionSummaryLine({ ...job, domains: undefined, unitFailureCodes: [] }, true)).toBe("unit failures not itemised");
  expect(collectionSummaryLine({ ...job, domains: [{ containerId: "dom-1", status: "COLLECTING", rules: 0 }] }, false)).toBe("1 domain: 1 collecting");
  const unknown: PolicyCollectionStatus = { ...job, outcome: "COMPLETED", gapUnits: 1, unitFailureCodes: ["VENDOR_NAME_NOT_UNIQUE"],
    unknownParts: [{ part: "NAT", reasonCode: "VENDOR_NAME_NOT_UNIQUE", units: 1 }],
    domains: [{ containerId: "dom-2", status: "COLLECTED", complete: true, rules: 12 }, { containerId: "dom-3", status: "COLLECTED", complete: false, rules: 8 }] };
  expect(collectionSummaryLine(unknown, false)).toBe("2 domains: 2 collected (1 incomplete) · NAT: unknown — vendor reported a name that is not unique (1 package)");
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ canCollect: true,
    sources: [{ sourceId: "source-mds", sourceName: "MGR-BRAVO-01", vendor: "CP", collection: job }] }), { status: 200 })));
  mount(); await openPicker();
  const card = await screen.findByRole("group", { name: "Policy source" });
  await within(card).findByText(/Completed with gaps \(2 units\)/);
  expect(within(card).getByText("3 domains: 1 reused, 2 collected · 2 unit failures")).toBeInTheDocument();
  expect(within(card).getAllByText("Details")).toHaveLength(1);
  const disclosure = within(card).getByText("Details").closest("details")!;
  fireEvent.click(within(card).getByText("Details"));
  // Nothing dropped: rule counts, every domain, every code, progress and the transcript are one click away.
  expect(within(disclosure).getByText(/Rules: 10 reused · 20 fetched/)).toBeInTheDocument();
  expect(within(within(disclosure).getByRole("list", { name: "Collection domains" })).getAllByRole("listitem")).toHaveLength(3);
  expect(within(within(disclosure).getByRole("list", { name: "Unit failures" })).getAllByRole("listitem")).toHaveLength(2);
  expect(within(disclosure).getByText("1 unit: The reply was invalid or incomplete. (INVALID_OR_INCOMPLETE_RESPONSE)")).toBeInTheDocument();
  expect(within(disclosure).getByText(/^Collection progress:/)).toBeInTheDocument();
  expect(within(disclosure).getByRole("button", { name: "Transcript" })).toBeInTheDocument();
  expect(within(disclosure).getByRole("button", { name: "Download" })).toBeInTheDocument();
});

it("uses successful activity and a strict twice-timeout boundary, never elapsed runtime, to warn", () => {
  const now = new Date("2026-10-05T06:23:00Z");
  const job: PolicyCollectionStatus = { jobId: "job-progress", state: "EXECUTING", reason: "", step: 765, total: 0,
    packagesDone: 14, packagesTotal: 43, rulesFetched: 2701, startedAt: "2026-10-05T06:00:00Z",
    lastActivityAt: "2026-10-05T06:22:48Z", readTimeoutSeconds: 60 };
  expect(runningLabel(job, now)).toBe("Running for 23 min · 14/43 packages · 2,701 rules · last activity 12 s ago");
  expect(collectionStalled(job, now)).toBe(false);
  expect(collectionStalled({ ...job, lastActivityAt: "2026-10-05T06:21:00Z" }, now)).toBe(false);
  expect(collectionStalled({ ...job, lastActivityAt: "2026-10-05T06:20:59Z" }, now)).toBe(true);
  expect(collectionStalled({ ...job, lastActivityAt: undefined }, now)).toBe(false);
  expect(collectionStalled({ ...job, lastActivityAt: "invalid" }, now)).toBe(false);
  expect(collectionStalled({ ...job, readTimeoutSeconds: 0 }, now)).toBe(false);
  expect(collectionStalled({ ...job, state: "COMPLETED", lastActivityAt: "2026-10-05T06:00:00Z" }, now)).toBe(false);
  expect(runningLabel({ ...job, domainsDone: 1, domainsTotal: 3 }, now)).toContain("14/at least 43 packages");
});

it("full refresh submits FULL and reused-domain progress retains the original hit time", async () => {
  const fetch = vi.fn(async (input: string, init?: RequestInit) => {
    const body = input.endsWith("/collect") ? { jobId: "job-full" }
      : input === "/api/v2/policy/sources" ? { sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName, vendor: "CP", collection: {
        jobId: "job-old", state: "COMPLETED", reason: "", step: 1, total: 1, domainsReused: 1, domainsCollected: 0, rulesReused: 1, rulesFetched: 0,
        domains: [{ containerId: metadata.containerId, status: "REUSED", rules: 1, publishTime: "2026-10-03T00:00:00Z", hitsCollectedAt: "2026-10-04T00:00:00Z" }],
      } }], canCollect: true } : treeBody(input) ?? page;
    return new Response(JSON.stringify(body), { status: 200, headers: { "X-Nexus-Masked": "true" } });
  });
  vi.stubGlobal("fetch", fetch); mount(); await openPicker();
  // The card shows one compact line; the per-domain list sits behind Details with GMT+3 times and the raw ISO on hover.
  expect(await screen.findByText("1 domain: 1 reused")).toBeInTheDocument();
  const card = screen.getByRole("group", { name: "Policy source" });
  const disclosure = within(card).getByText("Details").closest("details")!;
  expect(disclosure.open).toBe(false);
  fireEvent.click(within(card).getByText("Details"));
  expect(within(disclosure).getByText(/Domains: 1 reused · 0 collected · Rules: 1 reused · 0 fetched/)).toBeInTheDocument();
  const domain = within(within(disclosure).getByRole("list", { name: "Collection domains" })).getByRole("listitem");
  expect(domain).toHaveTextContent(/reused · unchanged since 2026-10-03 03:00 GMT\+3· .+ ago · hits collected at 2026-10-04 03:00 GMT\+3· .+ ago/);
  expect(within(domain).getByLabelText("2026-10-03T00:00:00Z (UTC reference)")).toBeInTheDocument();
  expect(within(domain).getByLabelText("2026-10-04T00:00:00Z (UTC reference)")).toBeInTheDocument();
  expect(within(card).queryByText(/2026-10-03T00:00:00Z/)).toBeNull();
  await pickItem(await collectTrigger("MGR-BRAVO-01"), "Full refresh (incl. hit counts)");
  await waitFor(() => expect(fetch.mock.calls.some(([url]) => url.endsWith("/collect"))).toBe(true));
  const call = fetch.mock.calls.find(([url]) => url.endsWith("/collect"));
  expect(JSON.parse(call?.[1]?.body as string)).toEqual({ domainRef: "", mode: "FULL" });
});

it("opens the Policy Objects tab from a global search link", async () => {
  window.history.replaceState(null, "", `/?screen=policy&tab=objects&policy_id=${metadata.id}&source_id=${metadata.sourceId}&container_id=${metadata.containerId}`);
  const fetch = vi.fn(async (input: string) => new Response(JSON.stringify(
    input.includes(`/domains/${metadata.containerId}/objects`) ? { objects: [], total: 0, page: 0, pageSize: 200, types: [] }
      : treeBody(input) ?? (input === "/api/v2/policy/sources" ? { sources: [], canCollect: false } : page)),
    { headers: { "X-Nexus-Masked": "true" } }));
  vi.stubGlobal("fetch", fetch);
  mount();
  await waitFor(() => expect(screen.getByRole("tab", { name: "Objects" })).toHaveAttribute("aria-selected", "true"));
  await waitFor(() => expect(fetch.mock.calls.some(([path]) => path.includes(`/domains/${metadata.containerId}/objects`))).toBe(true));
});

it("maps usage presets onto the server hit filter and the query grammar without inventing a third path", () => {
  expect(usageRequest("", 30, "name='x'")).toEqual({ hitFilter: "", days: 30, q: "name='x'" });
  expect(usageRequest("unused90", 30, "")).toEqual({ hitFilter: "inactive", days: 90, q: "" });
  expect(usageRequest("inactive", 30, "")).toEqual({ hitFilter: "inactive", days: 30, q: "" });
  expect(usageRequest("never", 30, "name='x'")).toEqual({ hitFilter: "never", days: 30, q: "name='x'" });
  expect(usageRequest("recent30", 30, "")).toEqual({ hitFilter: "", days: 30, q: "lasthit.days<30" });
  expect(usageRequest("recent30", 30, " action='Accept' ")).toEqual({ hitFilter: "", days: 30, q: "(action='Accept') AND lasthit.days<30" });
});

it("sends sort and order to the policy rules API, resets to page 1, and shows non-evaluation order notice", async () => {
  const fetch = mockFetch({ ...page, total: 400 });
  mount();
  await navigate();
  const table = await screen.findByRole("table", { name: "Policy rules" });
  expect(screen.queryByText(/not evaluation order/)).toBeNull();

  await waitFor(() => expect(screen.getByRole("button", { name: "Go to next page" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Go to next page" }));
  await waitFor(() => expect(fetch.mock.calls.some(([url]) => url.includes("page=1"))).toBe(true));

  const actionHeader = () => within(within(screen.getByRole("table", { name: "Policy rules" })).getByRole("columnheader", { name: "Action" })).getByRole("button");
  fireEvent.click(actionHeader());
  await waitFor(() => expect(fetch.mock.calls.some(([url]) => url.includes("page=0") && url.includes("sort=action&order=asc"))).toBe(true));
  expect(screen.getByText("sorted by Action, not evaluation order")).toBeInTheDocument();

  fireEvent.click(actionHeader());
  await waitFor(() => expect(fetch.mock.calls.some(([url]) => url.includes("page=0") && url.includes("sort=action&order=desc"))).toBe(true));
  expect(screen.getByText("sorted by Action, not evaluation order")).toBeInTheDocument();

  fireEvent.click(actionHeader());
  await waitFor(() => expect(screen.queryByText(/not evaluation order/)).toBeNull());
});
it("shows one top scope bar: Policy heading, the picker label of the open policy, and the not-runtime chip; the tree is not a permanent column", async () => {
  mockFetch(); mount();
  expect(screen.queryByRole("navigation", { name: "Management policies" })).toBeNull();
  await navigate();
  await screen.findByRole("region", { name: "Policy rulebase" });
  const bar = screen.getByTestId("scope-bar");
  expect(within(bar).getByRole("heading", { name: "Policy" })).toBeInTheDocument();
  expect(within(bar).getByRole("button", { name: new RegExp(`${metadata.sourceName} › .*${metadata.name}`) })).toBeInTheDocument();
  expect(within(bar).getByText("Management intent · not runtime")).toBeInTheDocument();
  expect(screen.queryByRole("navigation", { name: "Management policies" })).toBeNull();
});

// ---- rule table: log evidence of the visible page is read after the page renders and never blocks the table
function ledgerFetch(answer: (url: string) => Response) {
  const base = mockFetch();
  const ledgerUrls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: string, init?: RequestInit) => {
    if (input.includes("/rule-usage-ledger/rules")) { ledgerUrls.push(input); return answer(input); }
    return (base as unknown as (input: string, init?: RequestInit) => Promise<Response>)(input, init);
  }));
  return ledgerUrls;
}
it("reads the ledger for the rule ids of the visible page and shows Seen in logs beside the counters", async () => {
  const urls = ledgerFetch(() => new Response(JSON.stringify({ countedWords: ["COVERED"], rules: [{ ruleId: "rule-1", state: "SEEN", reason: null, lastSeen: "2026-10-02T09:15:00Z", firstSeen: "2026-09-20T01:00:00Z",
    flowCount: 12, daysSeen: 2, coveredDays: 3, calendarSpanDays: 4, latestCoverageWord: "COVERED", latestCoverageDay: "2026-11-30", missingGateways: 0, identityFallback: false }] }), { status: 200, headers: { "X-Nexus-Masked": "true" } }));
  mount(); await navigate();
  const table = await screen.findByRole("region", { name: "Policy rulebase" });
  expect(await within(table).findByText("Last seen 2026-10-02")).toBeInTheDocument();
  expect(within(table).getByText("3 covered days", { exact: false })).toBeInTheDocument();
  expect(within(table).getByRole("columnheader", { name: "Hits and last hit (counter)" })).toBeInTheDocument();
  expect(urls.length).toBeGreaterThan(0);
  expect(new URL(urls[0], "https://example.invalid").searchParams.getAll("rule")).toEqual(["rule-1"]);
  expect(urls[0]).toContain("/api/v2/policy/policies/policy-1/rule-usage-ledger/rules?");
});
it("a failed ledger call leaves the rule table intact and says Log evidence unavailable", async () => {
  ledgerFetch(() => new Response(JSON.stringify({ error: "BOOM" }), { status: 500 }));
  mount(); await navigate();
  const table = await screen.findByRole("region", { name: "Policy rulebase" });
  expect(await within(table).findByText("Log evidence unavailable")).toBeInTheDocument();
  expect(within(table).getByRole("row", { name: /Rule 1:/ })).toBeInTheDocument();
});

it("states the distinct rules per management server beside the stored counts, and the shared-rules sentence when they are fewer", async () => {
  const counted = new Date(Date.now() - 3 * 3_600_000).toISOString();
  const fetch = vi.fn(async (input: string) => {
    const body = input === "/api/v2/policy/devices"
      ? { policies: [{ ...metadata, vendor: "CP", ruleCount: 300, accessRuleCount: 300 }], devices: metadata.targets,
        distinctRules: { state: "COUNTED", reason: null, countedAt: counted, stale: false, lastPassFailed: false,
          sources: [{ sourceId: "source-1", vendor: "CP", rulebase: "ACCESS", state: "COUNTED", reason: null, distinct: 120, stored: 300, withoutRuleId: 0 }] } }
      : treeBody(input, "CP") ?? { sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName, vendor: "CP" }], canCollect: false };
    return new Response(JSON.stringify(body), { status: 200, headers: { "X-Nexus-Masked": "true" } });
  });
  vi.stubGlobal("fetch", fetch);
  mount();
  const region = await screen.findByRole("region", { name: "Distinct rules per management server" });
  await waitFor(() => expect(region.textContent).toContain("Check Point: 120 distinct access rules · 0 distinct NAT rules on 1 management server (counted 3 h ago)"));
  expect(region.textContent).toContain("stored once per package, so the stored total is higher than the number of distinct rules.");
  expect(screen.getAllByText(/300 access rules/).length).toBeGreaterThan(0);
});

// The one-time Panorama config-log re-read has no button (PO 2026-12-16): a one-time run gets no permanent control.
it("offers no one-time config-log re-read button or dialog, for any source or role", async () => {
  const answer = (vendor: string) => vi.fn(async (input: string) => {
    const body = input === "/api/v2/policy/sources"
      ? { sources: [{ sourceId: metadata.sourceId, sourceName: "MGR-BRAVO-01", vendor }], canCollect: true, canCancel: true, canConfigLogBackfill: true }
      : (input.startsWith("/api/v2/policy/tree") || input === "/api/v2/policy/devices") ? treeBody(input, vendor) : page;
    return new Response(JSON.stringify(body), { status: 200 });
  });
  vi.stubGlobal("fetch", answer("PAN")); const first = mount(); await openPicker();
  await screen.findByRole("group", { name: "Policy source" });
  expect(screen.queryByRole("button", { name: /Re-read Panorama change log/ })).toBeNull();
  expect(screen.queryByRole("dialog", { name: /Panorama change log/ })).toBeNull();
  first.unmount();
  vi.stubGlobal("fetch", answer("CP")); mount(); await openPicker();
  await screen.findByRole("group", { name: "Policy source" });
  expect(screen.queryByRole("button", { name: /Re-read Panorama change log/ })).toBeNull();
});

it("says that object contents are missing when the object inventory was too old at the read", async () => {
  const provenance = { resolvedObjects: 0, oldestCollectedAt: null, tooOldMissing: 3, tooOldCollectedAt: "2026-09-28T06:00:00Z" };
  mockFetch({ ...page, metadata: { ...metadata, vendor: "CP", inventoryProvenance: provenance } }); mount(); await navigate();
  const note = await screen.findByRole("status", { name: "Object inventory note" });
  expect(note).toHaveTextContent("Contents of 3 objects are missing, probably because the object inventory was older than 48 hours when this policy was read (inventory of ");
  expect(note).toHaveTextContent("2026-09-28");
  expect(note).toHaveTextContent("Checks by address do not see the members of these objects.");
  expect(note).toHaveTextContent("run Full refresh on the management server");
});
it.each([
  ["a snapshot without the fields", { resolvedObjects: 4, oldestCollectedAt: "2026-09-30T06:00:00Z" }],
  ["a count of zero", { resolvedObjects: 4, oldestCollectedAt: null, tooOldMissing: 0, tooOldCollectedAt: null }],
  ["no provenance", undefined],
])("has no object inventory note for %s", async (_name, inventoryProvenance) => {
  mockFetch({ ...page, metadata: { ...metadata, inventoryProvenance } }); mount(); await navigate();
  await screen.findByRole("region", { name: "Policy rulebase" });
  expect(screen.queryByRole("status", { name: "Object inventory note" })).toBeNull();
});
