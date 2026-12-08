import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { PRODUCT_NAME } from "../src/brand/product";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyDomainTab } from "../src/product-modules/policy/PolicyDomainTabs";
import { DUPLICATE_SET_SENTENCE } from "../src/product-modules/policy/PolicyDuplicateSets";
import type { PolicyInventoryObject, PolicyMetadata, PolicyObjectPage, PolicyTypeState } from "../src/auth/adminApi";
import type { PolicyDuplicateSet, PolicyDuplicateSetPage } from "../src/auth/adminApiPolicyDuplicates";

const metadata: PolicyMetadata = { id: "p1", name: "POL-ALPHA-01", sourceId: "src1", sourceName: "MGR-BRAVO-01", vendor: "CP",
  containerId: "c1", containerName: "DOM-TANGO-01", collectedAt: "2026-10-15T00:00:00Z", artefactRef: "a1", targets: [] };
const base = { type: "host", members: [], emptyGroup: false, singleMember: false, unused: false, ruleCount: 0, groupCount: 0, usageComplete: true };
const object = (id: string, name: string, duplicateId: string | null): PolicyInventoryObject =>
  ({ ...base, id, uid: id, name, values: ["ip-netmask: 192.0.2.10"], duplicateId }) as PolicyInventoryObject;
const member = (id: string, name: string, type = "host") => ({ id, uid: id, name, type });
const set = (id: string, names: string[], total = names.length): PolicyDuplicateSet => ({ id, total, objects: names.map((n, i) => member(`${id}-${i}`, n)) });
const setPage = (duplicates: PolicyDuplicateSet[], page: number, total: number, pageSize = 200): PolicyDuplicateSetPage => ({ duplicates, total, page, pageSize });
const objectPage = (objects: PolicyInventoryObject[], types: PolicyTypeState[] = []): PolicyObjectPage => ({ objects, total: objects.length, page: 0, pageSize: 200, types });
const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status });

/** Routes the objects and the duplicates reads; `duplicates` answers a set-page number. */
function stub(objects: PolicyObjectPage, duplicates: (page: number) => Response | Promise<Response>) {
  const fetch = vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes("/objects/duplicates")) return duplicates(Number(new URL(url, "http://x").searchParams.get("page")));
    return json(objects);
  });
  vi.stubGlobal("fetch", fetch);
  return { reads: () => fetch.mock.calls.filter(([u]) => String(u).includes("/objects/duplicates")).length };
}
function mount(meta: PolicyMetadata = metadata) { return render(<ThemeProvider theme={m3Theme}><PolicyDomainTab tab="Objects" metadata={meta} policies={[meta]} /></ThemeProvider>); }
const UNKNOWN_READ = "Duplicate set members: UNKNOWN (cannot be read)";
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

it("opens a duplicate set with one read, lists exactly its members, and reads once", async () => {
  const { reads } = stub(objectPage([object("o1", "HOST-ALPHA-01", "d1"), object("o2", "HOST-BRAVO-02", "d2")]),
    () => json(setPage([set("d1", ["HOST-ALPHA-01", "HOST-ALPHA-ALIAS"]), set("d2", ["HOST-BRAVO-02", "HOST-BRAVO-ALIAS"])], 0, 2)));
  mount();
  const open = await screen.findByRole("button", { name: "Duplicate set: HOST-ALPHA-01" });
  expect(reads()).toBe(0);
  fireEvent.click(open);
  const dialog = await screen.findByRole("dialog", { name: "Duplicate set" });
  const list = await within(dialog).findByRole("list", { name: "Duplicate set members" });
  expect(list).toHaveTextContent("HOST-ALPHA-01"); expect(list).toHaveTextContent("HOST-ALPHA-ALIAS");
  expect(list).toHaveTextContent("host");
  expect(list).not.toHaveTextContent("HOST-BRAVO");
  expect(dialog).toHaveTextContent(`These objects resolve to the same value under different names. Merging them is a change you make on the firewall or in the system that manages it; ${PRODUCT_NAME} changes nothing.`);
  expect(reads()).toBe(1);
  fireEvent.click(within(dialog).getByRole("button", { name: "Close" }));
  await waitFor(() => expect(screen.queryByRole("dialog", { name: "Duplicate set" })).toBeNull());
  fireEvent.click(screen.getByRole("button", { name: "Duplicate set: HOST-ALPHA-01" }));
  expect(await screen.findByRole("list", { name: "Duplicate set members" })).toHaveTextContent("HOST-ALPHA-ALIAS");
  expect(reads()).toBe(1);
});

it("opens different member lists for different sets and has no page-relative number", async () => {
  stub(objectPage([object("o1", "HOST-ALPHA-01", "d1"), object("o2", "HOST-BRAVO-02", "d2")]),
    () => json(setPage([set("d1", ["HOST-ALPHA-01", "HOST-ALPHA-ALIAS"]), set("d2", ["HOST-BRAVO-02", "HOST-BRAVO-ALIAS"])], 0, 2)));
  mount();
  const table = await screen.findByRole("table", { name: "Policy objects" });
  expect(within(table).queryByText(/Duplicate set \d/)).toBeNull();
  expect(within(table).getAllByText("Duplicate set")).toHaveLength(2);
  fireEvent.click(screen.getByRole("button", { name: "Duplicate set: HOST-BRAVO-02" }));
  expect(await screen.findByRole("list", { name: "Duplicate set members" })).toHaveTextContent("HOST-BRAVO-ALIAS");
  expect(screen.getByRole("list", { name: "Duplicate set members" })).not.toHaveTextContent("HOST-ALPHA");
});

it("reads the next page of sets when the set is not on the first one", async () => {
  const { reads } = stub(objectPage([object("o9", "HOST-TANGO-09", "d9")]), page => page === 0
    ? json(setPage([set("d1", ["HOST-ALPHA-01", "HOST-ALPHA-ALIAS"])], 0, 201))
    : json(setPage([set("d9", ["HOST-TANGO-09", "HOST-TANGO-ALIAS"])], 1, 201)));
  mount();
  fireEvent.click(await screen.findByRole("button", { name: "Duplicate set: HOST-TANGO-09" }));
  expect(await screen.findByRole("list", { name: "Duplicate set members" })).toHaveTextContent("HOST-TANGO-ALIAS");
  expect(reads()).toBe(2);
});

it("says UNKNOWN, not an empty list, when the set is absent after 5 pages", async () => {
  const { reads } = stub(objectPage([object("o9", "HOST-TANGO-09", "d9")]),
    page => json(setPage([set(`x${page}`, ["HOST-A", "HOST-B"])], page, 100000, 1)));
  mount();
  fireEvent.click(await screen.findByRole("button", { name: "Duplicate set: HOST-TANGO-09" }));
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent("UNKNOWN: this duplicate set was not found in the first 5 pages of sets");
  expect(reads()).toBe(5);
  expect(screen.queryByRole("list", { name: "Duplicate set members" })).toBeNull();
});

it.each([["404", () => json({ error: "NOT_FOUND" }, 404)], ["a rejected read", () => Promise.reject(new TypeError("network"))],
  ["an unreadable body", () => json({ nothing: true })]])("says UNKNOWN on %s and Retry reads again", async (_label, answer) => {
  let ok = false;
  const { reads } = stub(objectPage([object("o1", "HOST-ALPHA-01", "d1")]),
    () => ok ? json(setPage([set("d1", ["HOST-ALPHA-01", "HOST-ALPHA-ALIAS"])], 0, 1)) : answer());
  mount();
  fireEvent.click(await screen.findByRole("button", { name: "Duplicate set: HOST-ALPHA-01" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(UNKNOWN_READ);
  expect(screen.queryByRole("list", { name: "Duplicate set members" })).toBeNull();
  expect(reads()).toBe(1);
  ok = true;
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(await screen.findByRole("list", { name: "Duplicate set members" })).toHaveTextContent("HOST-ALPHA-ALIAS");
  expect(reads()).toBe(2);
});

it("prints +N more when the set has more members than were listed, and keeps names as sent", async () => {
  stub(objectPage([object("o1", "HOST-ALPHA-01", "d1")]),
    () => json(setPage([set("d1", ["HOST-MASKED-XXXX", "HOST-MASKED-YYYY"], 7)], 0, 1)));
  mount();
  fireEvent.click(await screen.findByRole("button", { name: "Duplicate set: HOST-ALPHA-01" }));
  const list = await screen.findByRole("list", { name: "Duplicate set members" });
  expect(list).toHaveTextContent("HOST-MASKED-XXXX"); expect(list).toHaveTextContent("HOST-MASKED-YYYY");
  expect(within(list).getAllByRole("listitem")).toHaveLength(2);
  expect(screen.getByRole("dialog", { name: "Duplicate set" })).toHaveTextContent("+5 more");
});

it("shows the age of the object evidence from the oldest to the newest type time, with the freshness chip of the oldest", async () => {
  const newest = new Date(Date.now() - 3_600_000).toISOString();
  stub(objectPage([object("o1", "HOST-ALPHA-01", null)], [
    { type: "host", status: "RESOLVED", collectedAt: "2026-09-01T00:00:00Z", objects: 4 },
    { type: "network", status: "RESOLVED", collectedAt: newest, objects: 2 },
    { type: "group", status: "RESOLVED", collectedAt: "", objects: 1 }]), () => json(setPage([], 0, 0)));
  mount();
  const line = await screen.findByRole("note", { name: "Object evidence age" });
  expect(line).toHaveTextContent("Inventory collected");
  expect(line).toHaveTextContent(" to ");
  expect(line).toHaveTextContent("2 object types with a collection time, 1 without");
  expect(line.querySelector("[data-freshness]")).toHaveAttribute("data-freshness", "old");
});

it("prints no evidence-age line when no type state carries a time", async () => {
  stub(objectPage([object("o1", "HOST-ALPHA-01", null)], []), () => json(setPage([], 0, 0)));
  mount();
  await screen.findByRole("table", { name: "Policy objects" });
  expect(screen.queryByRole("note", { name: "Object evidence age" })).toBeNull();
  expect(screen.getByText(/Object inventory not collected/)).toBeInTheDocument();
});

const NEUTRAL_SENTENCE = `These objects resolve to the same value under different names. Merging them is a change you make on the firewall or in the system that manages it; ${PRODUCT_NAME} changes nothing.`;

it("says one neutral sentence with the product name once, naming no management server", () => {
  expect(DUPLICATE_SET_SENTENCE).toBe(NEUTRAL_SENTENCE);
  expect(DUPLICATE_SET_SENTENCE.split(PRODUCT_NAME)).toHaveLength(2);
  expect(DUPLICATE_SET_SENTENCE).toContain(`${PRODUCT_NAME} changes nothing.`);
  expect(DUPLICATE_SET_SENTENCE.toLowerCase()).not.toContain("management server");
});

it.each([["CP", "DOM-TANGO-01"], ["PAN", "DG-TANGO-01"], ["ASA", "single"], ["FGT", "root"]])(
  "opens the same neutral duplicate-set sentence for a %s object, with no management server in the drawer", async (vendor, container) => {
    stub(objectPage([object("o1", "HOST-ALPHA-01", "d1")]), () => json(setPage([set("d1", ["HOST-ALPHA-01", "HOST-ALPHA-ALIAS"])], 0, 1)));
    mount({ ...metadata, vendor, containerName: container });
    fireEvent.click(await screen.findByRole("button", { name: "Duplicate set: HOST-ALPHA-01" }));
    const dialog = await screen.findByRole("dialog", { name: "Duplicate set" });
    await within(dialog).findByRole("list", { name: "Duplicate set members" });
    expect(dialog).toHaveTextContent(NEUTRAL_SENTENCE);
    expect(dialog.textContent?.toLowerCase()).not.toContain("management server");
  });

it("states what a Palo Alto object list counts, each scope's evidence age and a failed read, never a clean state for one that is not", async () => {
  // Pin the clock to the fixture day: past 24 h the stale-snapshot status would join the inventory status (test expired 2026-12-01).
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date("2026-11-30T13:00:00Z"));
  const inventory = { inventoryStatus: "COLLECTION_FAILED", inventoryReason: "PAN_SCOPE_READ_FAILED", oldestCollectedAt: "2026-11-30T09:00:00Z",
    inventoryNote: "Objects counted: the definitions this device group can see from Shared, its ancestors and itself, one row per name.",
    scopes: [
      { scopeRef: "s1", scopeKind: "SHARED", scopeName: "Shared", depth: 0, collectedAt: "2026-11-30T09:00:00Z", attemptedAt: "2026-11-30T09:00:00Z", attemptStatus: "RESOLVED", objectCount: 12 },
      { scopeRef: "s2", scopeKind: "DEVICE_GROUP", scopeName: "DG-ALPHA", depth: 1, collectedAt: "2026-11-30T10:00:00Z", attemptedAt: "2026-11-30T12:00:00Z", attemptStatus: "COLLECTION_FAILED", objectCount: 3 },
    ] };
  stub({ ...objectPage([object("o1", "HOST-ALPHA-01", null)]), inventory } as PolicyObjectPage, () => json(setPage([], 0, 0)));
  mount({ ...metadata, vendor: "PAN" });
  const note = await screen.findByRole("note", { name: "Palo Alto object inventory" });
  expect(within(note).getByText(/Objects counted: the definitions this device group can see/)).toBeTruthy();
  expect(within(note).getByRole("status").textContent).toContain("COLLECTION_FAILED");
  expect(within(note).getByRole("status").textContent).toContain("retained evidence is shown with its own age");
  const rows = within(within(note).getByRole("list", { name: "Inventory scopes" })).getAllByRole("listitem");
  expect(rows).toHaveLength(2);
  expect(rows[0].textContent).toContain("Shared · 12 objects");
  expect(rows[1].textContent).toContain("DG-ALPHA · 3 objects");
  expect(rows[1].textContent).toContain("latest read failed");
  expect(within(note).getByText(/Oldest scope evidence collected/)).toBeTruthy();
});

it("shows no inventory block for a list that has none", async () => {
  stub(objectPage([object("o1", "HOST-ALPHA-01", null)]), () => json(setPage([], 0, 0)));
  mount();
  await screen.findByText("HOST-ALPHA-01");
  expect(screen.queryByRole("note", { name: "Palo Alto object inventory" })).toBeNull();
});
