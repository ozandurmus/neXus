import { cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { MAX_SCOPE_ROWS, PolicyInsightsTab, scopeWord } from "../src/product-modules/policy/PolicyInsightsTab";
import type { PolicyInsight, PolicyInsightCounts, PolicyInsightsPage, PolicyPanObjects, PolicyPanObjectsScope } from "../src/auth/adminApi";

/**
 * Palo Alto I11 and I12 from the stored object inventory (PANINV-22): the tab says what each count counts, names the scope
 * (the service already masked it in AIView), prints "+N more" for a capped scope list and shows the age of the evidence.
 * Synthetic pseudonyms only.
 */
const NOTE = "Objects counted: the definitions made in Shared, in each ancestor device group and in this device group, one row per scope, type and name. I11 counts references from every device group that can use the object; tag objects are not evaluated. I12 compares objects of one scope only.";
const counts: PolicyInsightCounts = {
  rules: 4, decided: 3, upToWithLogs: 3, logResolvable: 0, collectionResolvable: 0, notResolvable: 1,
  notReadable: 1, waiting: 0, notDecidable: [], waitingRules: [], hitsCollected: 4, hitsMissing: 0, disabledRules: 0, outsideSecurityRules: 0,
};
const scope = (n: number, over: Partial<PolicyPanObjectsScope> = {}): PolicyPanObjectsScope => ({
  scopeRef: `scope-${n}`, scopeKind: n === 0 ? "SHARED" : "DEVICE_GROUP", scopeName: n === 0 ? "Shared" : `DG-ROMEO-0${n}`, depth: n,
  collectedAt: "2026-11-30T10:00:00Z", objects: 10 + n, referenced: 6, indicated: 2, notEvaluable: 1, duplicateSets: 1, ...over,
});
const panObjects = (scopes: PolicyPanObjectsScope[], oldest: string | null = "2026-11-29T10:00:00Z"): PolicyPanObjects => ({ countsNote: NOTE, scopes, oldestCollectedAt: oldest });
const i11: PolicyInsight = {
  insightId: "11111111-1111-1111-1111-111111111101", insightType: "I11", evidenceGrade: "INDICATED", insightScope: "domain", rules: [], objectIds: ["o1"],
  raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "VENDOR_REPORT" }, insightCaveats: [], evidence: ["No reference to this object was found."],
  counter: { scopeRef: "scope-1", scopeKind: "DEVICE_GROUP", scopeName: "DG-ROMEO-01", depth: 1, type: "address", usageReasons: [] },
};
const i12: PolicyInsight = {
  insightId: "12121212-1212-1212-1212-121212121201", insightType: "I12", evidenceGrade: "PROVEN", insightScope: "domain", rules: [], objectIds: ["o2", "o3"],
  raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NONE" }, insightCaveats: [], evidence: [],
  counter: { scopeRef: "scope-0", scopeKind: "SHARED", scopeName: "Shared", depth: 0, type: "address", objects: 2 },
};
const page = (over: Partial<PolicyInsightsPage> = {}): PolicyInsightsPage => ({
  vendor: "PAN", supported: true, insights: [i11, i12], counts, total: 2, page: 0, pageSize: 200, days: 90, complete: true, collectedAt: "2026-11-30T10:00:00Z",
  byType: { I1: 0, I2: 0, I3: 0, I4: 0, I5: 0, I6: 0, I7: 0, I8: 0, I9: 0, I10: 0, I11: 1, I12: 1 },
  byGrade: { PROVEN: 1, SUPPORTED: 0, INDICATED: 1, NOT_ESTABLISHED: 0, NOT_EVALUABLE: 0 },
  notEvaluable: [], panObjects: panObjects([scope(0), scope(1)]), ...over,
});
function mount(body: PolicyInsightsPage, masked = false) {
  const headers = masked ? { "X-Nexus-Masked": "true" } : undefined;
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(body), { status: 200, headers })));
  render(<ThemeProvider theme={m3Theme}><PolicyInsightsTab policy="p1" policyName="PKG-ALPHA-01" openRule={vi.fn()} /></ThemeProvider>);
}
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); window.localStorage.clear(); });

it("says what the object counts count, per scope, with the scope name the service sent", async () => {
  mount(page(), true);
  const block = await screen.findByRole("region", { name: "What the object counts count" });
  expect(block.querySelector("[data-pan-objects-note]")).toHaveTextContent(NOTE);
  expect(block.querySelector("[data-pan-objects-totals]")).toHaveTextContent("21 objects defined in 2 scopes · 4 unreferenced (I11, INDICATED) · 2 could not be judged (I11, NOT_EVALUABLE) · 2 duplicate sets (I12)");
  const rows = block.querySelectorAll("[data-pan-scope]");
  expect(rows).toHaveLength(2);
  expect(rows[0]).toHaveTextContent("Shared · 10 objects defined · 6 referenced · 2 unreferenced · 1 not evaluable · 1 duplicate set");
  expect(rows[1]).toHaveTextContent("DG-ROMEO-01 · 11 objects defined");
  expect(block).not.toHaveTextContent("+0 more");
  expect(block.querySelector("[data-pan-scope-more]")).toBeNull();
});

it("prints +N more for a capped scope list and keeps the totals over every scope", async () => {
  const scopes = Array.from({ length: MAX_SCOPE_ROWS + 3 }, (_, i) => scope(i));
  mount(page({ panObjects: panObjects(scopes) }));
  const block = await screen.findByRole("region", { name: "What the object counts count" });
  expect(block.querySelectorAll("[data-pan-scope]")).toHaveLength(MAX_SCOPE_ROWS);
  expect(block.querySelector("[data-pan-scope-more]")).toHaveTextContent("+3 more scopes");
  expect(block.querySelector("[data-pan-objects-totals]")).toHaveTextContent(`${scopes.reduce((sum, s) => sum + s.objects, 0)} objects defined in ${scopes.length} scopes`);
});

it("shows the age of the oldest evidence used, and says UNKNOWN when the service sent none", async () => {
  mount(page());
  const age = (await screen.findByRole("region", { name: "What the object counts count" })).querySelector("[data-pan-objects-age]")!;
  expect(age).toHaveTextContent(/Oldest evidence used was collected .*2026/);
  expect(age.querySelector("[data-freshness]")).not.toBeNull();
  cleanup();
  mount(page({ panObjects: panObjects([scope(0)], null) }));
  expect(await screen.findByText("Evidence age: UNKNOWN")).toBeInTheDocument();
});

it("names the scope in each I11 and I12 row and never draws a zero for objects it could not judge", async () => {
  mount(page({ notEvaluable: [{ insightType: "I11", evidenceGrade: "NOT_EVALUABLE", rules: null, objects: 3,
    evidence: ["A scope that can reference this object failed its latest collection, so whether the object is unused is not established."],
    raiseTo: { evidenceGrade: "INDICATED", insightNeeds: "NEW_COLLECTION" } }] }));
  const table = await screen.findByRole("table", { name: "Policy insights" });
  expect(table).toHaveTextContent("1 object defined in DG-ROMEO-01");
  expect(table).toHaveTextContent("2 objects defined in Shared");
  // The reason covers three objects, not the whole package: the I11 chip keeps its count and the block says how many.
  const chips = screen.getByLabelText("Insights by type");
  expect(chips).toHaveTextContent("I11 Unused object: 1");
  expect(chips).not.toHaveTextContent("I11 Unused object: not evaluated");
  const row = screen.getByRole("region", { name: "Not evaluated for this package" }).querySelector('[data-not-evaluable-type="I11"]')!;
  expect(row).toHaveTextContent("3 objects");
  expect(row).not.toHaveTextContent("the whole package");
  expect(row).toHaveTextContent("failed its latest collection");
});

it("keeps the package-level rows and draws no counts block when the chain inventory is not resolved", async () => {
  const { panObjects: _omitted, ...rest } = page();
  mount({ ...rest, insights: [], total: 0, byType: { ...page().byType!, I11: 0, I12: 0 }, notEvaluable: [
    { insightType: "I11", evidenceGrade: "NOT_EVALUABLE", rules: null, evidence: ["The Palo Alto object inventory is not collected."], raiseTo: { evidenceGrade: "INDICATED", insightNeeds: "NEW_COLLECTION" } },
    { insightType: "I12", evidenceGrade: "NOT_EVALUABLE", rules: null, evidence: ["The Palo Alto object inventory is not collected."], raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NEW_COLLECTION" } },
  ] });
  const chips = await screen.findByLabelText("Insights by type");
  expect(chips).toHaveTextContent("I11 Unused object: not evaluated");
  expect(chips).toHaveTextContent("I12 Duplicate objects: not evaluated");
  expect(screen.queryByRole("region", { name: "What the object counts count" })).toBeNull();
  expect(screen.getByRole("region", { name: "Not evaluated for this package" })).toHaveTextContent("the whole package");
});

it("words a scope by its fixed word or its masked name, never a guessed name", () => {
  expect(scopeWord({ scopeKind: "SHARED", scopeName: "Shared" })).toBe("Shared");
  expect(scopeWord({ scopeKind: "DEVICE_GROUP", scopeName: "DG-ROMEO-02" })).toBe("DG-ROMEO-02");
  expect(scopeWord({ scopeKind: "DEVICE_GROUP", scopeName: null })).toBe("an unnamed device group");
});

const GAPS = ["Other rulebases are not read.", "Object tags and dynamic address group filters are not read.", "Templates, template stacks and local firewall rules are not read."];
const rowOf = (id: string) => document.querySelector(`[data-insight-id="${id}"]`) as HTMLElement;

it("lists the where-used evidence gaps under an I11 row and none under other rows", async () => {
  mount(page({ insights: [{ ...i11, counter: { ...i11.counter, usageReasons: GAPS } }, i12] }));
  await screen.findByRole("table", { name: "Policy insights" });
  const note = within(rowOf(i11.insightId)).getByRole("note", { name: "Where-used evidence gaps" });
  const items = Array.from(note.querySelectorAll("span, p")).map(e => e.textContent);
  expect(items).toEqual(GAPS.map(g => `• ${g}`));
  expect(within(rowOf(i11.insightId)).queryByText("Where-used evidence is incomplete.")).toBeNull();
  // No gap text on the duplicate-object row.
  expect(within(rowOf(i12.insightId)).queryByRole("note")).toBeNull();
  for (const g of GAPS) expect(rowOf(i12.insightId)).not.toHaveTextContent(g);
});

it("says the where-used evidence is incomplete when an I11 row carries no reasons, never silence", async () => {
  const { usageReasons: _dropped, ...bare } = i11.counter;
  mount(page({ insights: [{ ...i11, counter: bare }, i12] }));
  await screen.findByRole("table", { name: "Policy insights" });
  expect(within(rowOf(i11.insightId)).getByRole("note", { name: "Where-used evidence gaps" })).toHaveTextContent("• Where-used evidence is incomplete.");
  cleanup();
  // An empty list is the same silence and gets the same sentence (the Objects tab does likewise).
  mount(page());
  await screen.findByRole("table", { name: "Policy insights" });
  expect(within(rowOf(i11.insightId)).getByRole("note", { name: "Where-used evidence gaps" })).toHaveTextContent("• Where-used evidence is incomplete.");
});
