import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyDomainTab, installedUnknownReason, whereUsedLabel } from "../src/product-modules/policy/PolicyDomainTabs";
import type { PolicyInventoryObject, PolicyMetadata, PolicyObjectPage } from "../src/auth/adminApi";

const metadata: PolicyMetadata = { id: "p1", name: "POL-ALPHA-01", sourceId: "src1", sourceName: "MGR-BRAVO-01", vendor: "PAN",
  containerId: "c1", containerName: "DG-TANGO-04", collectedAt: "2026-10-15T00:00:00Z", artefactRef: "a1", targets: [] };
const base = { type: "address", values: ["ip-netmask: 192.0.2.10"], members: [], emptyGroup: false, singleMember: false, duplicateId: null };
const NAT = "NAT, decryption and other non-security rulebases are not collected.";
const REPORT = "Management unused-object report is not collected.";
const rows: PolicyInventoryObject[] = [
  { ...base, id: "o1", uid: "o1", name: "ADDR-PROVEN-01", unused: true, ruleCount: 0, groupCount: 0, usageComplete: true, usageReasons: [], unusedReasons: [] },
  { ...base, id: "o2", uid: "o2", name: "ADDR-UNKNOWN-02", unused: null, ruleCount: 0, groupCount: 0, usageComplete: false, usageReasons: [REPORT, NAT], unusedReasons: [REPORT] },
  { ...base, id: "o3", uid: "o3", name: "ADDR-PARTIAL-03", unused: null, ruleCount: 3, groupCount: 1, usageComplete: false, usageReasons: [NAT], unusedReasons: [REPORT] },
  { ...base, id: "o4", uid: "o4", name: "ADDR-LEGACY-04", unused: null, ruleCount: 0, groupCount: 0 },
] as PolicyInventoryObject[];
const page: PolicyObjectPage = { objects: rows, total: rows.length, page: 0, pageSize: 200, types: [], usageGaps: [NAT] };
function response(value: unknown) { return new Response(JSON.stringify(value), { status: 200 }); }
function mount() { return render(<ThemeProvider theme={m3Theme}><PolicyDomainTab tab="Objects" metadata={metadata} policies={[metadata]} /></ThemeProvider>); }
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

it("labels a count exact only when the server proved it", () => {
  expect(whereUsedLabel({ ruleCount: 0, groupCount: 0, usageComplete: true })).toBe("0 rules · 0 groups");
  expect(whereUsedLabel({ ruleCount: 0, groupCount: 0, usageComplete: false })).toBe("Not in collected rules");
  expect(whereUsedLabel({ ruleCount: 0, groupCount: 0 })).toBe("Not in collected rules");
  expect(whereUsedLabel({ ruleCount: 2, groupCount: 0, usageComplete: false })).toBe("at least 2 rules · 0 groups");
  // Management lists it as in use although no collected rule or group shows it: a fact, not an unknown.
  expect(whereUsedLabel({ ruleCount: 0, groupCount: 0, usageComplete: false, managementInUse: true })).toBe("In use elsewhere");
  expect(whereUsedLabel({ ruleCount: 1, groupCount: 0, usageComplete: false, managementInUse: true })).toBe("at least 1 rules · 0 groups");
});

it("reads the bulkhead's 503 POLICY_BUSY as a wait, not as a failed inventory read", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ error: "POLICY_BUSY" }), { status: 503, headers: { "Retry-After": "5" } })));
  mount();
  expect(await screen.findByRole("alert")).toHaveTextContent("Policy analysis is busy; retry in a few seconds.");
  expect(screen.getByRole("alert")).not.toHaveTextContent("could not be loaded");
});
it("explains an installed UNKNOWN on hover instead of a bare word, by vendor", async () => {
  expect(installedUnknownReason("CP")).toMatch(/not reported by Check Point/); expect(installedUnknownReason("PAN")).toMatch(/did not report/);
  const installations = { installations: [{ id: "g1", policyId: "p1", policyName: "POL-ALPHA-01", name: "FW-TANGO-04", deviceId: "d1", allTargets: false, targeted: true, installed: null }], types: [], total: 1, page: 0, pageSize: 200 };
  vi.stubGlobal("fetch", vi.fn(async () => response(installations)));
  render(<ThemeProvider theme={m3Theme}><PolicyDomainTab tab="Installation" metadata={{ ...metadata, vendor: "CP" }} policies={[metadata]} /></ThemeProvider>);
  const table = await screen.findByRole("table", { name: "Policy installation" });
  const unknown = within(table).getByText("UNKNOWN");
  fireEvent.mouseOver(unknown);
  expect(await screen.findByRole("tooltip")).toHaveTextContent("Installation state not reported by Check Point");
});
it("never shows an unproven zero and keeps hygiene and where-used consistent", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => response(page)));
  mount();
  expect(screen.getByText("Loading objects…")).toBeInTheDocument();
  const table = await screen.findByRole("table", { name: "Policy objects" });
  const row = (name: string) => within(table).getByText(name).closest("tr") as HTMLElement;
  expect(within(row("ADDR-PROVEN-01")).getByRole("button", { name: "Where used: ADDR-PROVEN-01" })).toHaveTextContent("0 rules · 0 groups");
  expect(within(row("ADDR-PROVEN-01")).getByText("Unused")).toBeInTheDocument();
  expect(within(row("ADDR-UNKNOWN-02")).getByRole("button", { name: "Where used: ADDR-UNKNOWN-02" })).toHaveTextContent("Not in collected rules");
  expect(within(row("ADDR-UNKNOWN-02")).getByText("Unused: not proven")).toBeInTheDocument();
  expect(within(row("ADDR-PARTIAL-03")).getByRole("button", { name: "Where used: ADDR-PARTIAL-03" })).toHaveTextContent("at least 3 rules · 1 groups");
  expect(within(row("ADDR-LEGACY-04")).getByRole("button", { name: "Where used: ADDR-LEGACY-04" })).toHaveTextContent("Not in collected rules");
  expect(within(table).queryAllByText("0 rules · 0 groups")).toHaveLength(1);
  expect(within(screen.getByRole("note", { name: "Where-used evidence gaps" })).getByText(`• ${NAT}`)).toBeInTheDocument();
  expect(screen.getByText(/Objects are listed from the stored policy/)).toBeInTheDocument();
  fireEvent.mouseOver(within(row("ADDR-UNKNOWN-02")).getByRole("button", { name: "Where used: ADDR-UNKNOWN-02" }));
  expect(await screen.findByRole("tooltip")).toHaveTextContent(`${REPORT} ${NAT}`);
});

it("explains an unknown zero in the usage drawer instead of claiming no references", async () => {
  const fetcher = vi.fn(async (url: string) => url.includes("/object-usage") ? response({ object: rows[1], rules: [], groups: [], ruleCount: 0, groupCount: 0,
    page: 0, pageSize: 200, usageComplete: false, usageReasons: [REPORT, NAT] }) : response(page));
  vi.stubGlobal("fetch", fetcher);
  mount();
  fireEvent.click(await screen.findByRole("button", { name: "Where used: ADDR-UNKNOWN-02" }));
  const drawer = await screen.findByRole("dialog", { name: "Object usage" });
  expect(await within(drawer).findByText("No references in collected rules and groups; other uses are not checked.")).toBeInTheDocument();
  expect(within(drawer).getByText("Where used: Not in collected rules")).toBeInTheDocument();
  expect(within(within(drawer).getByLabelText("Usage evidence gaps")).getByText(`• ${NAT}`)).toBeInTheDocument();
  await waitFor(() => expect(fetcher).toHaveBeenCalledWith(expect.stringContaining("uid=o2"), expect.anything()));
});

it("confirms a proven zero in the usage drawer", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: string) => url.includes("/object-usage") ? response({ object: rows[0], rules: [], groups: [], ruleCount: 0, groupCount: 0,
    page: 0, pageSize: 200, usageComplete: true, usageReasons: [] }) : response(page)));
  mount();
  fireEvent.click(await screen.findByRole("button", { name: "Where used: ADDR-PROVEN-01" }));
  const drawer = await screen.findByRole("dialog", { name: "Object usage" });
  expect(await within(drawer).findByText("No references; confirmed by the management unused-object report.")).toBeInTheDocument();
  expect(within(drawer).queryByLabelText("Usage evidence gaps")).toBeNull();
});

it("sorts Policy objects and Installation tables on the server with asc -> desc -> default", async () => {
  const calls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string) => { calls.push(url); return response({ ...page, total: 450 }); }));
  const view = mount();
  await screen.findByRole("table", { name: "Policy objects" });
  await waitFor(() => expect(screen.getByRole("button", { name: "Next" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Next" }));
  await waitFor(() => expect(calls.some(u => u.includes("page=1"))).toBe(true));

  const clickNameHeader = async () => {
    const tbl = await screen.findByRole("table", { name: "Policy objects" });
    fireEvent.click(within(within(tbl).getByRole("columnheader", { name: "Name" })).getByRole("button"));
  };
  await clickNameHeader();
  await waitFor(() => expect(calls.some(u => u.includes("page=0") && u.includes("sort=name&order=asc"))).toBe(true));
  await clickNameHeader();
  await waitFor(() => expect(calls.some(u => u.includes("page=0") && u.includes("sort=name&order=desc"))).toBe(true));
  calls.length = 0;
  await clickNameHeader();
  await waitFor(() => expect(calls.some(u => u.includes("page=0") && !u.includes("sort="))).toBe(true));
  view.unmount();
});

const schedule = (end: string | null, known = true) => ({ kind: "one-time" as const, start: null, end, windows: [], timezone: "UTC", timezoneKnown: known });
const timeRow = (id: string, name: string, status: string, more: Record<string, unknown> = {}, sched = schedule("2026-11-28T12:00")) => ({
  ...base, id, uid: id, name, type: "time", values: [], schedule: sched, unused: null, ruleCount: 0, groupCount: 0,
  scheduleState: { status, expiring: false, daysLeft: null, timezoneKnown: true, asOf: "2026-12-01T12:00:00Z", ...more } }) as unknown as PolicyInventoryObject;
function timePage(objects: PolicyInventoryObject[]): PolicyObjectPage { return { objects, total: objects.length, page: 0, pageSize: 200, types: [], usageGaps: [] }; }

it("shows each schedule object's evaluated state, as-of time and the 26 h sentence; objects without a schedule show none", async () => {
  vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date("2026-12-01T12:00:30Z"));
  try {
    const objects = [
      timeRow("t1", "TIME-EXPIRED-01", "expired"),
      timeRow("t2", "TIME-SOON-02", "active", { expiring: true, daysLeft: 10 }, schedule("2026-12-11T12:00")),
      timeRow("t3", "TIME-ZONE-03", "unknown", { timezoneKnown: false }, schedule("2026-11-30T11:00", false)),
      timeRow("t4", "TIME-ALWAYS-04", "always", {}, schedule(null)),
      { ...rows[0], id: "h1", uid: "h1", name: "ADDR-PLAIN-01" } as PolicyInventoryObject,
    ];
    vi.stubGlobal("fetch", vi.fn(async () => response(timePage(objects))));
    mount();
    const table = await screen.findByRole("table", { name: "Policy objects" });
    const row = (name: string) => within(table).getByText(name).closest("tr") as HTMLElement;
    expect(row("TIME-EXPIRED-01")).toHaveTextContent("Expired 28 Nov 2026 · as of 1 Dec 2026 12:00 UTC");
    expect(row("TIME-SOON-02")).toHaveTextContent("Active now · Expires in 10 days");
    expect(row("TIME-ZONE-03")).toHaveTextContent("Unknown schedule");
    expect(row("TIME-ZONE-03")).not.toHaveTextContent("Expired");
    expect(row("TIME-ZONE-03")).toHaveTextContent("time zone unknown: expiry is shown only 26 h after the end");
    expect(row("TIME-ALWAYS-04")).toHaveTextContent("Always");
    expect(row("TIME-SOON-02")).not.toHaveTextContent("time zone unknown");
    expect(row("ADDR-PLAIN-01").querySelector("[data-schedule-state]")).toBeNull();
  } finally { vi.useRealTimers(); }
});

it("sends the Schedule state filter, resets the page and says what the count counts", async () => {
  const fetcher = vi.fn(async (url: string) => response(url.includes("scheduleState=expired")
    ? { ...timePage([timeRow("t1", "TIME-EXPIRED-01", "expired"), timeRow("t5", "TIME-EXPIRED-05", "expired")]), total: 3 } : timePage([timeRow("t1", "TIME-EXPIRED-01", "expired")])));
  vi.stubGlobal("fetch", fetcher);
  mount();
  await screen.findByRole("table", { name: "Policy objects" });
  expect(fetcher.mock.calls.every(([url]) => !String(url).includes("scheduleState"))).toBe(true);
  fireEvent.mouseDown(screen.getByRole("combobox", { name: "Schedule state" }));
  const options = within(await screen.findByRole("listbox")).getAllByRole("option").map(o => o.textContent);
  expect(options).toEqual(["All", "Active now", "Not yet active", "Expired", "Expiring within 14 days", "Unknown", "Recurring"]);
  fireEvent.click(screen.getByRole("option", { name: "Expired" }));
  expect(await screen.findByRole("status", { name: "Schedule state count" })).toHaveTextContent("3 expired time objects in this container");
  expect(fetcher.mock.calls.some(([url]) => String(url).includes("scheduleState=expired"))).toBe(true);
});

it("offers Recurring, sends scheduleState=recurring and says each recurring object is recurring", async () => {
  const recurringSchedule = { kind: "recurring" as const, start: null, end: null, windows: [{ days: [1], monthDays: [], start: "01:00", end: "02:00" }], timezone: "UTC", timezoneKnown: true };
  const fetcher = vi.fn(async (url: string) => response(url.includes("scheduleState=recurring")
    ? timePage([timeRow("t6", "TIME-NIGHTLY-06", "upcoming", { recurring: true }, recurringSchedule as never)])
    : timePage([timeRow("t1", "TIME-EXPIRED-01", "expired", { recurring: false })])));
  vi.stubGlobal("fetch", fetcher);
  mount();
  await screen.findByRole("table", { name: "Policy objects" });
  fireEvent.mouseDown(screen.getByRole("combobox", { name: "Schedule state" }));
  fireEvent.click(await screen.findByRole("option", { name: "Recurring" }));
  expect(await screen.findByRole("status", { name: "Schedule state count" })).toHaveTextContent("1 recurring time object in this container");
  expect(fetcher.mock.calls.some(([url]) => String(url).includes("scheduleState=recurring"))).toBe(true);
  const row = within(screen.getByRole("table", { name: "Policy objects" })).getByText("TIME-NIGHTLY-06").closest("tr") as HTMLElement;
  expect(row).toHaveTextContent("Not active now (outside its window) · recurring");
});

it("names the horizon the page was answered with in the Schedule state menu and the count sentence; 14 for an answer without one", async () => {
  const withHorizon = (days?: number) => ({ ...timePage([timeRow("t1", "TIME-SOON-02", "active", { expiring: true, daysLeft: null, expiringHorizonDays: days })]), ...(days === undefined ? {} : { expiringHorizonDays: days }) });
  const fetcher = vi.fn(async (url: string) => response(url.includes("scheduleState=expiring") ? { ...withHorizon(30), total: 4 } : withHorizon(30)));
  vi.stubGlobal("fetch", fetcher);
  mount();
  const table = await screen.findByRole("table", { name: "Policy objects" });
  expect(within(table).getByText("TIME-SOON-02").closest("tr")).toHaveTextContent("Expires within 30 days");
  fireEvent.mouseDown(screen.getByRole("combobox", { name: "Schedule state" }));
  const options = within(await screen.findByRole("listbox")).getAllByRole("option").map(o => o.textContent);
  expect(options).toEqual(["All", "Active now", "Not yet active", "Expired", "Expiring within 30 days", "Unknown", "Recurring"]);
  fireEvent.click(screen.getByRole("option", { name: "Expiring within 30 days" }));
  expect(await screen.findByRole("status", { name: "Schedule state count" })).toHaveTextContent("4 time objects expiring within 30 days in this container");
});

function stubObjectsDownload() {
  const created: Blob[] = [];
  vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: (blob: Blob) => { created.push(blob); return "blob:objects"; }, revokeObjectURL: () => undefined }));
  const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
  return { created, click };
}
function objectsFetch(csv: () => Response) {
  const fetcher = vi.fn(async (url: string) => String(url).includes("/objects.csv") ? csv() : response(timePage([timeRow("t1", "TIME-EXPIRED-01", "expired")])));
  vi.stubGlobal("fetch", fetcher);
  return fetcher;
}
it("exports the filtered Objects list as a CSV file for the filters applied now", async () => {
  const fetcher = objectsFetch(() => new Response("Container,Object name\r\n", { status: 200, headers: { "Content-Type": "text/csv" } }));
  const download = stubObjectsDownload();
  mount();
  const button = await screen.findByRole("button", { name: "Export CSV (1 objects)" });
  fireEvent.change(screen.getByLabelText("Search objects"), { target: { value: "TIME" } });
  fireEvent.mouseDown(screen.getByRole("combobox", { name: "Schedule state" }));
  fireEvent.click(await screen.findByRole("option", { name: "Expired" }));
  await waitFor(() => expect(fetcher.mock.calls.some(([url]) => String(url).includes("/objects?") && String(url).includes("q=TIME") && String(url).includes("scheduleState=expired"))).toBe(true));
  fireEvent.click(await screen.findByRole("button", { name: "Export CSV (1 objects)" }));
  await waitFor(() => expect(download.click).toHaveBeenCalledTimes(1));
  const call = fetcher.mock.calls.map(([url]) => String(url)).find(url => url.includes("/objects.csv"))!;
  expect(call).toBe("/api/v2/policy/domains/c1/objects.csv?source=src1&q=TIME&type=&hygiene=&scheduleState=expired");
  expect(download.created).toHaveLength(1);
  expect(button).toBeInTheDocument();
  expect(screen.queryByLabelText("Objects export note")).toBeNull();
});
it("says the file is capped and asks to narrow the filters when the response carries the cap header", async () => {
  objectsFetch(() => new Response("Container,Object name\r\n", { status: 200, headers: { "X-Rows-Capped": "true" } }));
  stubObjectsDownload();
  mount();
  fireEvent.click(await screen.findByRole("button", { name: "Export CSV (1 objects)" }));
  expect(await screen.findByLabelText("Objects export note")).toHaveTextContent("capped at 20 000, narrow the filters");
});
it("shows the failure text when the export fails, a busy answer reading as a wait", async () => {
  objectsFetch(() => new Response(JSON.stringify({ error: "POLICY_BUSY" }), { status: 503, headers: { "Retry-After": "5" } }));
  const download = stubObjectsDownload();
  mount();
  fireEvent.click(await screen.findByRole("button", { name: "Export CSV (1 objects)" }));
  expect(await screen.findByLabelText("Objects export note")).toHaveTextContent("Policy analysis is busy; retry in a few seconds.");
  expect(download.click).not.toHaveBeenCalled();
});
it("offers the export on the Objects tab only", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => response({ installations: [], types: [], total: 0, page: 0, pageSize: 200 })));
  render(<ThemeProvider theme={m3Theme}><PolicyDomainTab tab="Installation" metadata={metadata} policies={[metadata]} /></ThemeProvider>);
  await screen.findByRole("table", { name: "Policy installation" });
  expect(screen.queryByRole("button", { name: /Export CSV/ })).toBeNull();
});

// ---- The Object usage drawer carries the schedule state line of the opened time object (backlog policy_collection_gaps__where_used_schedule_state) ----
async function openUsage(listed: PolicyInventoryObject, usageObject: PolicyInventoryObject) {
  vi.stubGlobal("fetch", vi.fn(async (url: string) => url.includes("/object-usage")
    ? response({ object: usageObject, rules: [], groups: [], ruleCount: 0, groupCount: 0, page: 0, pageSize: 200, usageComplete: true, usageReasons: [] })
    : response(timePage([listed]))));
  mount();
  fireEvent.click(await screen.findByRole("button", { name: `Where used: ${listed.name}` }));
  return screen.findByRole("dialog", { name: "Object usage" });
}
const recurringSchedule = (known: boolean) => ({ kind: "recurring" as const, start: null, end: null, windows: [{ days: [], monthDays: [], start: "08:00", end: "18:00" }], timezone: "UTC", timezoneKnown: known });
const pinClock = () => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date("2026-12-01T12:00:30Z")); };

it("shows the schedule state line and its as-of time in the usage drawer of an expired time object, directly under the name", async () => {
  pinClock();
  try {
    const expired = timeRow("t1", "TIME-EXPIRED-01", "expired");
    const drawer = await openUsage(expired, expired);
    const line = await waitFor(() => { const found = drawer.querySelector("[data-schedule-state]"); expect(found).not.toBeNull(); return found as HTMLElement; });
    expect(line).toHaveAttribute("data-schedule-state", "expired");
    expect(line).toHaveTextContent("Expired 28 Nov 2026 · as of 1 Dec 2026 12:00 UTC");
    expect(line).not.toHaveTextContent("time zone unknown");
    expect(within(drawer).getByRole("heading", { name: "TIME-EXPIRED-01" }).nextElementSibling).toBe(line);
  } finally { vi.useRealTimers(); }
});

it("says in the usage drawer why a one-time schedule with no stored zone is not shown as expired", async () => {
  pinClock();
  try {
    const unknownZone = timeRow("t3", "TIME-ZONE-03", "unknown", { timezoneKnown: false }, schedule("2026-11-30T11:00", false));
    const drawer = await openUsage(unknownZone, unknownZone);
    await waitFor(() => expect(within(drawer).getByText("Unknown schedule")).toBeInTheDocument());
    expect(drawer).toHaveTextContent("time zone unknown: expiry is shown only 26 h after the end");
    expect(drawer).toHaveTextContent("as of 1 Dec 2026 12:00 UTC");
    expect(drawer).not.toHaveTextContent("Expired");
  } finally { vi.useRealTimers(); }
});

it("says recurring in the usage drawer of a recurring time object", async () => {
  pinClock();
  try {
    const nightly = timeRow("t6", "TIME-NIGHTLY-06", "upcoming", { recurring: true }, recurringSchedule(true) as never);
    const drawer = await openUsage(nightly, nightly);
    await waitFor(() => expect(drawer).toHaveTextContent("Not active now (outside its window) · recurring"));
    expect(drawer).toHaveTextContent("as of 1 Dec 2026 12:00 UTC");
  } finally { vi.useRealTimers(); }
});

it("reads 'Unknown (time zone unknown)' in the usage drawer when only the device zone is missing", async () => {
  pinClock();
  try {
    const zone = timeRow("t7", "TIME-DAILY-07", "unknown", { recurring: true, timezoneKnown: false, statusBasis: "ZONE_UNKNOWN" }, recurringSchedule(false) as never);
    const drawer = await openUsage(zone, zone);
    await waitFor(() => expect(drawer).toHaveTextContent("Unknown (time zone unknown) · recurring"));
    expect(drawer).not.toHaveTextContent("Active now");
    expect(drawer).not.toHaveTextContent("Expired");
  } finally { vi.useRealTimers(); }
});

it("shows no state line in the usage drawer of an object without a schedule", async () => {
  const plain = { ...rows[0], id: "h1", uid: "h1", name: "ADDR-PLAIN-01" } as PolicyInventoryObject;
  const drawer = await openUsage(plain, plain);
  expect(await within(drawer).findByText("Where used: 0 rules · 0 groups")).toBeInTheDocument();
  expect(drawer.querySelector("[data-schedule-state]")).toBeNull();
});

it("shows no state line in the usage drawer when the answer carries no state for a time object: nothing is invented", async () => {
  const stateless = { ...timeRow("t8", "TIME-NOSTATE-08", "expired"), scheduleState: undefined } as unknown as PolicyInventoryObject;
  const drawer = await openUsage(stateless, stateless);
  expect(await within(drawer).findByText("Where used: 0 rules · 0 groups")).toBeInTheDocument();
  expect(drawer.querySelector("[data-schedule-state]")).toBeNull();
});
