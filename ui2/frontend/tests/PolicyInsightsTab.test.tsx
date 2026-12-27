import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { COVER_ACTION_WORDS, INSIGHT_TYPES, INSTALL_CAVEAT, PolicyInsightsTab, packageNumbers, raiseText } from "../src/product-modules/policy/PolicyInsightsTab";
import { I7_INSPECTION_SUGGESTION, TYPE_SUGGESTION } from "../src/product-modules/policy/policyInsightActions";
import { POLICY_TAB_GROUPS, policyTabFromSlug } from "../src/product-modules/policy/PolicyScreen";
import type { PolicyInsight, PolicyInsightCounts, PolicyInsightDetail, PolicyInsightsPage, RuleLedgerEntry } from "../src/auth/adminApi";

const counts: PolicyInsightCounts = {
  rules: 10, decided: 4, upToWithLogs: 7, logResolvable: 3, collectionResolvable: 1, notResolvable: 2,
  notReadable: 4, waiting: 2,
  notDecidable: [{ shadowReason: "user or category constraint", reasonClass: "LOGS", rules: 1 }, { shadowReason: "snapshot collection incomplete", reasonClass: "COLLECTION", rules: 1 },
    { shadowReason: "unresolved object", reasonClass: "NOT_RESOLVABLE", rules: 2 }],
  waitingRules: [{ blockingRuleId: "r2", blockingRuleNumber: 2, shadowReason: "access-role or identity constraint", reasonClass: "LOGS", rules: 2 }],
  hitsCollected: 6, hitsMissing: 4, disabledRules: 1, outsideSecurityRules: 2,
};
const shadow: PolicyInsight = { insightId: "11111111-1111-1111-1111-111111111111", insightType: "I1", evidenceGrade: "PROVEN", insightScope: "package",
  rules: [{ ruleId: "r2", number: 2, name: "RULE-ALPHA-02", insightRole: "subject" }, { ruleId: "r1", number: 1, name: "RULE-ALPHA-01", insightRole: "covering" }], objectIds: [],
  raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NONE" }, insightCaveats: ["INSTALL_STATE_NOT_VERIFIED"],
  evidence: ["Earlier enabled rule fully covers this match with the same action."], counter: {} };
const zero: PolicyInsight = { insightId: "22222222-2222-2222-2222-222222222222", insightType: "I10", evidenceGrade: "SUPPORTED", insightScope: "package",
  rules: [{ ruleId: "r3", number: 3, name: "RULE-ALPHA-03", insightRole: "subject" }], objectIds: [],
  raiseTo: { evidenceGrade: "SUPPORTED", insightNeeds: "NONE" }, insightCaveats: [],
  evidence: ["The manager reports zero hits and no last-hit date."],
  counter: { hits: 0, firstHit: null, lastHit: null, hitSource: "mds", hitsCollectedAt: "2026-11-23T08:00:00Z", level: "zero", thresholdDays: 90 } };
const page: PolicyInsightsPage = { vendor: "CP", supported: true, insights: [shadow, zero], counts, total: 2, page: 0, pageSize: 200, days: 90, complete: true,
  collectedAt: "2026-11-23T08:00:00Z", byType: { I1: 1, I2: 0, I3: 0, I8: 0, I9: 0, I10: 1, I11: 0, I12: 0 }, byGrade: { PROVEN: 1, SUPPORTED: 1, INDICATED: 0, NOT_ESTABLISHED: 0, NOT_EVALUABLE: 0 } };
const rule = (id: string, number: number, name: string) => ({ id, uuid: id, number, name, enabled: true, action: "Accept", log: "Log", comment: "", extras: {}, source: { refs: [], negated: false },
  destination: { refs: [], negated: false }, service: { refs: [], negated: false }, application: { refs: [], negated: false } });
const detail: PolicyInsightDetail = { insight: shadow, rules: [rule("r2", 2, "RULE-ALPHA-02"), rule("r1", 1, "RULE-ALPHA-01")] as never, objects: [], days: 90 };

function mount(responses: { list?: unknown; detail?: unknown } = {}, openRule = vi.fn()) {
  const fetchMock = vi.fn(async (url: string) => new Response(JSON.stringify(String(url).includes("/insight?") ? responses.detail ?? detail : responses.list ?? page), { status: 200 }));
  vi.stubGlobal("fetch", fetchMock);
  render(<ThemeProvider theme={m3Theme}><PolicyInsightsTab policy="p1" openRule={openRule} /></ThemeProvider>);
  return { fetchMock, openRule };
}
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); window.localStorage.clear(); });

it("states the three package numbers as counts first and a share second, with up to as a ceiling", async () => {
  mount();
  const region = await screen.findByLabelText("Package counts");
  expect(region).toHaveTextContent("4 of 10 rules decided from the policy alone (40 %) · up to 7 with traffic logs (70 %) · 3 not decidable by logs");
  expect(region.querySelector("[data-count=decided]")).toHaveTextContent("4");
  expect(region.querySelector("[data-count=logs]")).toHaveTextContent("3");
  expect(region.querySelector("[data-count=collection]")).toHaveTextContent("1");
  expect(region.querySelector("[data-count=none]")).toHaveTextContent("2");
  expect(region.querySelectorAll("[data-segment]").length).toBe(4);
  const reasons = within(region).getByLabelText("Not decidable by reason");
  expect(reasons).toHaveTextContent("1 rule not readable · user or category constraint (traffic logs could decide)");
  expect(reasons).toHaveTextContent("2 rules not readable · unresolved object (nothing in this design can decide)");
  const waiting = within(region).getByLabelText("Readable rules waiting behind an earlier rule");
  expect(waiting).toHaveTextContent("2 rules readable, wait behind rule #2 · access-role or identity constraint (traffic logs could decide)");
  expect(region.querySelector("[data-undecided-split]")).toHaveTextContent("4 rules not readable · 2 rules readable, wait behind an earlier rule");
  expect(region).toHaveTextContent("Over 10 enabled security rules. 1 disabled and 2 NAT rules are left out");
  expect(region).toHaveTextContent("Hit counters from the manager: 6 returned · 4 no counter returned");
  expect(region).toHaveTextContent("known before any log exists");
});
it("lists each insight with its type, rules, grade and what raises the grade", async () => {
  mount();
  const table = await screen.findByRole("table", { name: "Policy insights" });
  const rows = within(table).getAllByRole("row");
  expect(rows).toHaveLength(3);
  expect(rows[1]).toHaveTextContent("I1 · Fully shadowed, same action");
  expect(rows[1]).toHaveTextContent("#2 RULE-ALPHA-02 · #1 RULE-ALPHA-01");
  expect(rows[1]).toHaveTextContent("PROVEN");
  expect(rows[1]).toHaveTextContent("Nothing raises this");
  expect(rows[2]).toHaveTextContent("SUPPORTED");
  expect(rows[2]).toHaveTextContent("Nothing raises this");
  expect(screen.getByLabelText("Insights by type")).toHaveTextContent("I10 No recent hit: 1");
});
it("opens the detail view with the rules, the evidence and the install-state caveat for a PROVEN insight", async () => {
  const { fetchMock, openRule } = mount();
  fireEvent.click(await screen.findByRole("button", { name: "Open I1 detail" }));
  const region = await screen.findByRole("dialog", { name: "Insight detail" });
  expect(fetchMock.mock.calls.some(call => String(call[0]).includes("/insight?insightId=11111111-1111-1111-1111-111111111111"))).toBe(true);
  expect(await within(region).findByRole("table", { name: "Rule comparison" })).toHaveTextContent("Decides first");
  expect(within(region).getByLabelText("Insight evidence")).toHaveTextContent("Earlier enabled rule fully covers this match with the same action.");
  expect(within(region).getByRole("note")).toHaveTextContent(INSTALL_CAVEAT);
  expect(INSTALL_CAVEAT).toContain("INSTALL_STATE_NOT_VERIFIED");
  fireEvent.click(within(region).getByRole("button", { name: /#1 · RULE-ALPHA-01/ }));
  expect(openRule).toHaveBeenCalledWith("r1", 180);
});
it("shows the counter evidence of a zero-hit insight as the manager returned it and no install-state caveat", async () => {
  mount({ detail: { ...detail, insight: zero, rules: [rule("r3", 3, "RULE-ALPHA-03")] } });
  fireEvent.click(await screen.findByRole("button", { name: "Open I10 detail" }));
  const region = await screen.findByRole("dialog", { name: "Insight detail" });
  const counter = await within(region).findByLabelText("Counter evidence");
  expect(counter).toHaveTextContent("Hits: 0");
  expect(counter).toHaveTextContent("Values and dates are exactly as the management server returned them. A rule is unused when its last hit is older than 90 days, or when no hit is recorded and a date or Overwatch's watch days show the rule is that old.");
  expect(counter).not.toHaveTextContent(/window unknown|window start/i);
  // The one note of a Check Point I10 detail is the zero-hit notice, never the install-state caveat.
  expect(within(region).getByRole("note")).toHaveAttribute("data-cp-unused-caveat");
  expect(region).not.toHaveTextContent(INSTALL_CAVEAT);
  expect(region).toHaveTextContent("Nothing raises this");
});
it("asks the service for the chosen type and grade and starts again from the first page", async () => {
  const { fetchMock } = mount();
  await screen.findByRole("table", { name: "Policy insights" });
  fireEvent.click(screen.getByText(/I10 No recent hit: 1/));
  await waitFor(() => expect(fetchMock.mock.calls.some(call => String(call[0]).includes("type=I10") && String(call[0]).includes("page=0"))).toBe(true));
});
it("says a package whose vendor is not covered is unsupported, not that nothing was found", async () => {
  mount({ list: { vendor: "ASA", supported: false } });
  expect(await screen.findByText(/vendor is not covered/)).toHaveAttribute("data-insights-supported", "false");
  expect(screen.queryByLabelText("Package counts")).toBeNull();
  expect(screen.queryByRole("table", { name: "Policy insights" })).toBeNull();
});
it("reports a failed read and a malformed answer instead of an empty list", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ unexpected: true }), { status: 200 })));
  render(<ThemeProvider theme={m3Theme}><PolicyInsightsTab policy="p1" openRule={vi.fn()} /></ThemeProvider>);
  expect(await screen.findByRole("alert")).toHaveTextContent("Insights could not be loaded.");
});
it("computes the package sentence and the raise-to words from the service numbers only", () => {
  expect(packageNumbers({ ...counts, rules: 0, decided: 0, upToWithLogs: 0 }).decidedShare).toBeNull();
  expect(packageNumbers(counts)).toMatchObject({ decided: 4, upToWithLogs: 7, notDecidable: 3, decidedShare: 40, upToShare: 70 });
  expect(raiseText({ ...zero, evidenceGrade: "SUPPORTED", raiseTo: { evidenceGrade: "SUPPORTED", insightNeeds: "NONE" } })).toBe("Nothing raises this");
  expect(raiseText({ ...shadow, evidenceGrade: "INDICATED", raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "VENDOR_REPORT" } })).toBe("PROVEN with the management's unused-object report");
});
it("is first in the Judge group, before Rule improvements; each old and new address lands", () => {
  expect(POLICY_TAB_GROUPS.find(g => g.group === "Judge")?.tabs).toEqual(["Policy Insights", "Rule improvements"]);
  for (const slug of ["insights", "findings", "hygiene"]) expect(policyTabFromSlug(slug)).toBe("Policy Insights");
  expect(policyTabFromSlug("insights", "unused")).toBe("Policy Insights");
  for (const slug of ["improvements", "plan"]) expect(policyTabFromSlug(slug)).toBe("Rule improvements");
  expect(policyTabFromSlug("insights", "decisions")).toBe("Rule improvements");
});

const union: PolicyInsight = { insightId: "33333333-3333-3333-3333-333333333333", insightType: "I3", evidenceGrade: "PROVEN", insightScope: "package",
  rules: [{ ruleId: "r5", number: 5, name: "RULE-ALPHA-05", insightRole: "subject" }, { ruleId: "r1", number: 1, name: "RULE-ALPHA-01", insightRole: "covering" },
    { ruleId: "r4", number: 4, name: "RULE-ALPHA-04", insightRole: "covering" }], objectIds: [],
  raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NONE" }, insightCaveats: ["INSTALL_STATE_NOT_VERIFIED"],
  evidence: ["Earlier enabled rules together cover this match; at least one has a different action."], counter: { coveringRules: 2, coverAction: "DIFFERENT" } };
const unionPage: PolicyInsightsPage = { ...page, insights: [union], total: 1, byType: { ...page.byType, I3: 1 },
  unionCover: { evaluated: 9, covered: 1, notProven: 0, notEvaluable: [{ unionReason: "rule not resolved", rules: 2 }] } };
it("lists I3 with its covering set, offers it as a type filter and states the union-cover numbers", async () => {
  expect(INSIGHT_TYPES).toContain("I3");
  mount({ list: unionPage });
  const table = await screen.findByRole("table", { name: "Policy insights" });
  const row = within(table).getAllByRole("row")[1];
  expect(row).toHaveTextContent("I3 · Shadowed by several rules together");
  expect(row).toHaveTextContent("#5 RULE-ALPHA-05 · #1 RULE-ALPHA-01 · #4 RULE-ALPHA-04");
  expect(row).toHaveTextContent("the covering set is listed");
  expect(screen.getByLabelText("Insights by type")).toHaveTextContent("I3 Shadowed by several rules together: 1");
  expect(screen.getByLabelText("Union cover analysis")).toHaveTextContent("9 rules checked against the earlier rules of their layer · 1 covered · 0 not proven (work budget) · not evaluated: 2 rule not resolved");
});
it("shows the I3 detail with every covering rule and the action relation", async () => {
  mount({ list: unionPage, detail: { insight: union, rules: [rule("r5", 5, "RULE-ALPHA-05"), rule("r1", 1, "RULE-ALPHA-01"), rule("r4", 4, "RULE-ALPHA-04")] as never, objects: [], days: 90 } });
  fireEvent.click(await screen.findByRole("button", { name: "Open I3 detail" }));
  const region = await screen.findByRole("dialog", { name: "Insight detail" });
  expect(await within(region).findAllByText("Decides first")).toHaveLength(2);
  expect(within(region).getByLabelText("Union cover evidence")).toHaveTextContent(`Covered together by 2 earlier rules of the same layer. ${COVER_ACTION_WORDS.DIFFERENT}`);
  expect(within(region).getByRole("note")).toHaveTextContent(INSTALL_CAVEAT);
});
it("says an I3 whose budget ran out is not proven and claims nothing", async () => {
  const budget: PolicyInsight = { ...union, evidenceGrade: "NOT_EVALUABLE", rules: [union.rules[0]], insightCaveats: [],
    raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NOT_RESOLVABLE" }, evidence: ["Union cover analysis ran out of its work budget; whether earlier rules together cover this match is not proven."],
    counter: { unionReason: "analysis budget" } };
  mount({ list: { ...unionPage, insights: [budget] }, detail: { insight: budget, rules: [rule("r5", 5, "RULE-ALPHA-05")] as never, objects: [], days: 90 } });
  fireEvent.click(await screen.findByRole("button", { name: "Open I3 detail" }));
  const region = await screen.findByRole("dialog", { name: "Insight detail" });
  expect(await within(region).findByLabelText("Union cover evidence")).toHaveTextContent("Not proven: analysis budget. The rule may or may not be covered; nothing is claimed.");
  expect(within(region).queryByRole("note")).toBeNull();
});

const partialRule: PolicyInsight = { insightId: "44444444-4444-4444-4444-444444444444", insightType: "I4", evidenceGrade: "PROVEN", insightScope: "package",
  rules: [{ ruleId: "r5", number: 5, name: "RULE-ALPHA-05", insightRole: "subject" }, { ruleId: "r1", number: 1, name: "RULE-ALPHA-01", insightRole: "overlapping" },
    { ruleId: "r4", number: 4, name: "RULE-ALPHA-04", insightRole: "overlapping" }], objectIds: [],
  raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NONE" }, insightCaveats: ["INSTALL_STATE_NOT_VERIFIED"],
  evidence: ["Part of this match is proven to overlap earlier enabled rules of the same layer; every overlapping earlier rule has the same action."],
  counter: { overlappingRules: 12, moreOverlapping: 2 } };
const partialPage: PolicyInsightsPage = { ...page, insights: [partialRule], total: 1, byType: { ...page.byType, I4: 1 },
  partialShadow: { evaluated: 9, partial: 1, differentAction: 3, notProven: 1, notEvaluable: [{ partialReason: "rule not resolved", rules: 2 }] } };
it("lists I4 with its overlapping rules, offers it as a type filter and states the partial-shadow numbers", async () => {
  expect(INSIGHT_TYPES).toContain("I4");
  mount({ list: partialPage });
  const table = await screen.findByRole("table", { name: "Policy insights" });
  const row = within(table).getAllByRole("row")[1];
  expect(row).toHaveTextContent("I4 · Partly shadowed");
  expect(row).toHaveTextContent("#5 RULE-ALPHA-05 · #1 RULE-ALPHA-01 · #4 RULE-ALPHA-04");
  expect(screen.getByLabelText("Insights by type")).toHaveTextContent("I4 Partly shadowed: 1");
  expect(screen.getByLabelText("Partial shadow analysis")).toHaveTextContent(
    "9 rules checked against the earlier rules of their layer · 1 partly shadowed, same action · 3 overlap an earlier rule with another action (counted, no insight) · 1 not proven (work budget) · not evaluated: 2 rule not resolved");
});
it("shows the I4 detail with the overlapping earlier rules, the fixed sentence and the number not listed", async () => {
  mount({ list: partialPage, detail: { insight: partialRule, rules: [rule("r5", 5, "RULE-ALPHA-05"), rule("r1", 1, "RULE-ALPHA-01"), rule("r4", 4, "RULE-ALPHA-04")] as never, objects: [], days: 90 } });
  fireEvent.click(await screen.findByRole("button", { name: "Open I4 detail" }));
  const region = await screen.findByRole("dialog", { name: "Insight detail" });
  expect(await within(region).findAllByText("Overlapping earlier rule")).toHaveLength(2);
  const evidence = within(region).getByLabelText("Partial shadow evidence");
  expect(evidence).toHaveTextContent("Part of this rule's match is decided by earlier rules with the same action; its zero or low counter can be explained by them.");
  expect(evidence).toHaveTextContent("Overlapping earlier rules: 12 (+2 more not listed).");
  expect(within(region).getByRole("note")).toHaveTextContent(INSTALL_CAVEAT);
});
it("filters the Insights list by the I4 type chip", async () => {
  const { fetchMock } = mount({ list: partialPage });
  fireEvent.click(await screen.findByText("I4 Partly shadowed: 1"));
  await waitFor(() => expect(fetchMock.mock.calls.some(call => String(call[0]).includes("type=I4") && String(call[0]).includes("page=0"))).toBe(true));
});
it("says an I4 whose budget ran out is not proven and claims nothing", async () => {
  const budget: PolicyInsight = { ...partialRule, evidenceGrade: "NOT_EVALUABLE", rules: [partialRule.rules[0]], insightCaveats: [],
    raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NOT_RESOLVABLE" }, evidence: ["Partial overlap analysis ran out of its work budget; whether earlier rules overlap part of this match is not proven."],
    counter: { partialReason: "analysis budget" } };
  mount({ list: { ...partialPage, insights: [budget] }, detail: { insight: budget, rules: [rule("r5", 5, "RULE-ALPHA-05")] as never, objects: [], days: 90 } });
  fireEvent.click(await screen.findByRole("button", { name: "Open I4 detail" }));
  const region = await screen.findByRole("dialog", { name: "Insight detail" });
  expect(await within(region).findByLabelText("Partial shadow evidence")).toHaveTextContent("Not proven: analysis budget. The rule may or may not overlap earlier rules; nothing is claimed.");
  expect(within(region).queryByRole("note")).toBeNull();
});

const promote: PolicyInsight = { insightId: "77777777-7777-7777-7777-777777777777", insightType: "I7", evidenceGrade: "PROVEN", insightScope: "package",
  rules: [{ ruleId: "r5", number: 5, name: "RULE-ALPHA-05", insightRole: "subject" }, { ruleId: "r1", number: 1, name: "RULE-ALPHA-01", insightRole: "promoteAbove" },
    { ruleId: "r3", number: 3, name: "RULE-ALPHA-03", insightRole: "crossed" }], objectIds: [],
  raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NONE" }, insightCaveats: ["INSTALL_STATE_NOT_VERIFIED"],
  evidence: ["Moving this rule above the broad rule it overlaps is proven to change no verdict or log setting: no behaviour change for the verdict and the log setting of stored management intent (profile settings are not collected for Check Point)."],
  counter: { reorderResult: "SAFE", equivalence: "EQUIVALENT", crossedRules: 1, moreCrossed: 0, decidingRules: 1, changedRules: 0, changedBoxes: 0 } };
const promoteInspection: PolicyInsight = { ...promote, insightId: "77777777-7777-7777-7777-777777777778",
  counter: { ...promote.counter, reorderResult: "SAFE_INSPECTION_CHANGES", equivalence: "CHANGES", changedRules: 1, changedBoxes: 2 } };
const reorderPage: PolicyInsightsPage = { ...page, insights: [promote, promoteInspection], total: 2, byType: { ...page.byType, I7: 2 },
  safeReorder: { evaluated: 9, safe: 1, safeInspectionChanges: 1, unsafeDifferentEffect: 2, anchorBlocked: 3, crossesSection: 1, notProven: 1,
    notEvaluable: [{ reorderReason: "rule not resolved", rules: 2 }] } };
it("lists I7 after I4 with both wordings, offers it as a type filter, states the reorder numbers and shows no green chip", async () => {
  expect(INSIGHT_TYPES.indexOf("I5")).toBe(INSIGHT_TYPES.indexOf("I4") + 1);
  expect(INSIGHT_TYPES.indexOf("I7")).toBe(INSIGHT_TYPES.indexOf("I6") + 1);
  expect(TYPE_SUGGESTION.I7).toBe("Promote this rule above the broad rule it overlaps. Stage 1 of the reorganisation; no command is generated.");
  expect(I7_INSPECTION_SUGGESTION).toContain("verdict-safe, inspection changes: review the profile and log differences first".replace("verdict", "Verdict"));
  const { fetchMock } = mount({ list: reorderPage });
  const table = await screen.findByRole("table", { name: "Policy insights" });
  const [, safeRow, inspectionRow] = within(table).getAllByRole("row");
  expect(safeRow).toHaveTextContent("I7 · Promote (proven reorder)");
  expect(safeRow).toHaveTextContent("#5 RULE-ALPHA-05 · #1 RULE-ALPHA-01 · #3 RULE-ALPHA-03");
  expect(safeRow).toHaveTextContent(TYPE_SUGGESTION.I7);
  expect(inspectionRow).toHaveTextContent("Verdict-safe, inspection changes: review the profile and log differences first.");
  for (const row of [safeRow, inspectionRow]) expect(row.querySelector(".MuiChip-colorSuccess")).toBeNull();
  expect(screen.getByLabelText("Reorder analysis")).toHaveTextContent(
    "I7 reorder (promote): 9 promote moves checked (one per I4 rule) · 1 no behaviour change · 1 verdict-safe, inspection changes · 2 cross a rule with another verdict · 3 blocked by an anchor · 1 would leave their section (counted, no insight) · 1 not proven (work budget) · not evaluated: 2 rule not resolved");
  expect(screen.getByLabelText("Insights by type")).toHaveTextContent("I7 Promote (proven reorder): 2");
  fireEvent.click(screen.getByText("I7 Promote (proven reorder): 2"));
  await waitFor(() => expect(fetchMock.mock.calls.some(call => String(call[0]).includes("type=I7") && String(call[0]).includes("page=0"))).toBe(true));
});

// ---- CSV export of the insight list (design section 8 item 2) ----
function stubDownload() {
  const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  Object.defineProperty(URL, "createObjectURL", { configurable: true, value: vi.fn(() => "blob:synthetic") });
  Object.defineProperty(URL, "revokeObjectURL", { configurable: true, value: vi.fn() });
  return click;
}
it("exports the whole filtered list as policy-insights.csv for the current type, grade and days", async () => {
  const click = stubDownload();
  const { fetchMock } = mount();
  await screen.findByLabelText("Package counts");
  const anchorClick = click.mock.contexts;
  await waitFor(() => expect(screen.getByRole("button", { name: "Export CSV" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Export CSV" }));
  await waitFor(() => expect(click).toHaveBeenCalledTimes(1));
  expect(fetchMock).toHaveBeenCalledWith(expect.stringContaining("/api/v2/policy/policies/p1/insights.csv?type=&grade=&days=180"), { credentials: "include" });
  expect((anchorClick[0] as unknown as HTMLAnchorElement).download).toBe("policy-insights.csv");
  // A chip filter and a grade filter travel with the export; there is no page parameter.
  fireEvent.click(screen.getByText(/^I1 .*: 1$/));
  await waitFor(() => expect(fetchMock).toHaveBeenCalledWith(expect.stringContaining("/insights?page=0&type=I1&grade=&days=180"), expect.anything()));
  fireEvent.mouseDown(screen.getByLabelText("Grade"));
  fireEvent.click(await screen.findByRole("option", { name: /^PROVEN/ }));
  await waitFor(() => expect(fetchMock).toHaveBeenCalledWith(expect.stringContaining("type=I1&grade=PROVEN&days=180"), expect.anything()));
  await screen.findByRole("button", { name: "Export CSV" });
  await waitFor(() => expect(screen.getByRole("button", { name: "Export CSV" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Export CSV" }));
  await waitFor(() => expect(click).toHaveBeenCalledTimes(2));
  expect(fetchMock).toHaveBeenLastCalledWith("/api/v2/policy/policies/p1/insights.csv?type=I1&grade=PROVEN&days=180", { credentials: "include" });
  expect(String(fetchMock.mock.calls.at(-1)![0])).not.toContain("page=");
});
it("shows no export button for an unsupported package", async () => {
  mount({ list: { vendor: "ASA", supported: false } });
  await screen.findByText(/this package's vendor is not covered/);
  expect(screen.queryByRole("button", { name: "Export CSV" })).toBeNull();
});
it("shows an error line when the export request fails, and keeps the list", async () => {
  const click = stubDownload();
  const fetchMock = vi.fn(async (url: string) => String(url).includes(".csv") ? new Response(JSON.stringify({ error: "POLICY_BUSY" }), { status: 503, headers: { "Retry-After": "5" } }) : new Response(JSON.stringify(page), { status: 200 }));
  vi.stubGlobal("fetch", fetchMock);
  render(<ThemeProvider theme={m3Theme}><PolicyInsightsTab policy="p1" openRule={vi.fn()} /></ThemeProvider>);
  await screen.findByLabelText("Package counts");
  await waitFor(() => expect(screen.getByRole("button", { name: "Export CSV" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Export CSV" }));
  const alert = await screen.findByText(/busy|could not be exported/i);
  expect(alert).toBeInTheDocument();
  expect(click).not.toHaveBeenCalled();
  expect(screen.getByRole("table", { name: "Policy insights" })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Export CSV" })).toBeEnabled();
});

const broad: PolicyInsight = { insightId: "66666666-6666-6666-6666-666666666666", insightType: "I6", evidenceGrade: "PROVEN", insightScope: "package",
  rules: [{ ruleId: "r4", number: 4, name: "RULE-ALPHA-04", insightRole: "subject" }], objectIds: [],
  raiseTo: { evidenceGrade: "SUPPORTED", insightNeeds: "TRAFFIC_LOGS" }, insightCaveats: ["INSTALL_STATE_NOT_VERIFIED"],
  evidence: ["Any source", "Any destination", "Any service"], counter: { permissivenessLevel: "High", permissivenessScore: 9 } };
const broadPage: PolicyInsightsPage = { ...page, insights: [broad], total: 1, byType: { ...page.byType, I6: 1 },
  notEvaluable: [{ insightType: "I6", evidenceGrade: "NOT_EVALUABLE", evidence: ["Permissiveness cannot be established from resolved selectors."], rules: 2,
    raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NOT_RESOLVABLE" } }] };
it("lists I6 between I5 and I7 with its label, suggestion and raise-to words, offers the type filter and names the unassessable rules", async () => {
  expect(INSIGHT_TYPES.indexOf("I6")).toBe(INSIGHT_TYPES.indexOf("I5") + 1);
  expect(INSIGHT_TYPES.indexOf("I7")).toBe(INSIGHT_TYPES.indexOf("I6") + 1);
  expect(TYPE_SUGGESTION.I6).toBe("Review: this rule allows a very wide range. Narrowing it needs the traffic it really carries; nothing here proves it can be narrowed or removed. No command is generated.");
  const { fetchMock } = mount({ list: broadPage });
  const table = await screen.findByRole("table", { name: "Policy insights" });
  const row = within(table).getAllByRole("row")[1];
  expect(row).toHaveTextContent("I6 · Overly broad");
  expect(row).toHaveTextContent("#4 RULE-ALPHA-04");
  expect(row).toHaveTextContent("PROVEN");
  expect(row).toHaveTextContent("SUPPORTED with traffic logs");
  expect(row).toHaveTextContent(TYPE_SUGGESTION.I6);
  expect(screen.getByLabelText("Insights by type")).toHaveTextContent("I6 Overly broad: 1");
  const line = document.querySelector('[data-not-evaluable-type="I6"]')!;
  expect(line).toHaveTextContent("I6 Overly broad: Permissiveness cannot be established from resolved selectors. · 2 rules · Raise to: PROVEN with nothing in this design");
  fireEvent.click(screen.getByText("I6 Overly broad: 1"));
  await waitFor(() => expect(fetchMock.mock.calls.some(call => String(call[0]).includes("type=I6") && String(call[0]).includes("page=0"))).toBe(true));
});

// ---- The Unused queue's log evidence from the usage ledger (Part R section 2.2 row 4). Fixed fixture days; no clock is read.
const unusedRow = (id: string, ruleId: string, number: number): PolicyInsight => ({ ...zero, insightId: id, rules: [{ ruleId, number, name: `RULE-ALPHA-0${number}`, insightRole: "subject" }] });
const unusedRows = [unusedRow("33333333-3333-3333-3333-333333333333", "r3", 3), unusedRow("44444444-4444-4444-4444-444444444444", "r4", 4), unusedRow("55555555-5555-5555-5555-555555555555", "r5", 5)];
const ledgerEntry = (ruleId: string, state: RuleLedgerEntry["state"], lastSeen: string | null): RuleLedgerEntry => ({ ruleId, state, reason: null, lastSeen, firstSeen: lastSeen, flowCount: lastSeen ? 12 : 0,
  daysSeen: lastSeen ? 5 : 0, coveredDays: 41, calendarSpanDays: 60, latestCoverageWord: "COVERED", latestCoverageDay: "2026-11-30", missingGateways: 0, identityFallback: false, neverInExport: false });
const LEDGER = [ledgerEntry("r3", "SEEN", "2026-11-29T10:00:00Z"), ledgerEntry("r4", "NOT_SEEN_IN_COVERED_PERIOD", null), ledgerEntry("r5", "SEEN", "2026-11-20T10:00:00Z")];

function mountUnused(opts: { vendor?: string; ledger?: RuleLedgerEntry[] | "fail"; rows?: PolicyInsight[] } = {}) {
  const rows = opts.rows ?? unusedRows;
  const list: PolicyInsightsPage = { ...page, vendor: opts.vendor ?? "CP", insights: rows, total: rows.length, byType: { ...page.byType, I1: 0, I10: rows.length } };
  const fetchMock = vi.fn(async (url: string) => {
    if (String(url).includes("/rule-usage-ledger/rules")) {
      return opts.ledger === "fail" ? new Response(JSON.stringify({ message: "unavailable" }), { status: 500 }) : new Response(JSON.stringify({ rules: opts.ledger ?? LEDGER, countedWords: [] }), { status: 200 });
    }
    return new Response(JSON.stringify(list), { status: 200 });
  });
  vi.stubGlobal("fetch", fetchMock);
  render(<ThemeProvider theme={m3Theme}><PolicyInsightsTab policy="p1" openRule={vi.fn()} initialQueue="unused" /></ThemeProvider>);
  return { fetchMock };
}
const ledgerCalls = (fetchMock: ReturnType<typeof vi.fn>) => fetchMock.mock.calls.map(call => String(call[0])).filter(url => url.includes("/rule-usage-ledger/rules"));
const queueRows = async () => within(await screen.findByRole("table", { name: "Policy insights" })).getAllByRole("row").slice(1);

it("Unused queue: every I10 row shows the ledger's own words next to the counters, from one bulk read for the page", async () => {
  const { fetchMock } = mountUnused();
  const table = await screen.findByRole("table", { name: "Policy insights" });
  await waitFor(() => expect(table).toHaveTextContent("Last seen 2026-11-29"));
  const rows = within(table).getAllByRole("row").slice(1);
  expect(rows).toHaveLength(3);
  expect(rows[0]).toHaveTextContent("1 day before the newest log day (2026-11-30)");
  expect(rows[0]).toHaveTextContent("41 covered days");
  expect(rows[1]).toHaveTextContent("Not seen in the covered period");
  expect(rows[1]).not.toHaveTextContent("Seen in logs");
  expect(rows[2]).toHaveTextContent("Last seen 2026-11-20");
  expect(table).toHaveTextContent("Seen in logs (usage ledger)");
  const calls = ledgerCalls(fetchMock);
  expect(calls).toHaveLength(1);
  expect(calls[0]).toContain("/api/v2/policy/policies/p1/rule-usage-ledger/rules?rule=r3&rule=r4&rule=r5");
});

it("Unused queue: a counter-unused rule the logs saw carries the warn pill and the filter chip counts only the loaded rows, saying so", async () => {
  mountUnused();
  const chip = await screen.findByRole("button", { name: "Counter unused, seen in logs (2)" });
  expect(chip).toHaveAttribute("aria-pressed", "false");
  expect(document.querySelector("[data-seen-in-logs-count]")).toHaveTextContent("2 of the 3 rows loaded");
  const pills = Array.from(document.querySelectorAll("[data-fact=counter-unused-seen-in-logs]"));
  expect(pills).toHaveLength(2);
  expect(pills[0]).toHaveTextContent("Seen in logs");
  expect(pills[0]).toHaveTextContent("last seen 2026-11-29");
  expect(pills[0]).toHaveAttribute("data-pill", "warn");
  // The flag is information: the grade of every row is unchanged and the filter only narrows the loaded page.
  for (const row of await queueRows()) expect(row).toHaveTextContent("SUPPORTED");
  fireEvent.click(chip);
  expect(chip).toHaveAttribute("aria-pressed", "true");
  const narrowed = await queueRows();
  expect(narrowed).toHaveLength(2);
  expect(narrowed[0]).toHaveTextContent("RULE-ALPHA-03");
  expect(narrowed[1]).toHaveTextContent("RULE-ALPHA-05");
  for (const row of narrowed) expect(row).toHaveTextContent("SUPPORTED");
  fireEvent.click(chip);
  expect(await queueRows()).toHaveLength(3);
});

it("Unused queue: a ledger answer that misses a rule makes the count 'at least' and the missing row says Log evidence unavailable", async () => {
  mountUnused({ ledger: [LEDGER[0], LEDGER[1]] });
  await screen.findByRole("button", { name: "Counter unused, seen in logs (at least 1)" });
  expect(document.querySelector("[data-seen-in-logs-count]")).toHaveTextContent("at least 1 of the 2 rows loaded");
  expect((await queueRows())[2]).toHaveTextContent("Log evidence unavailable");
  expect((await queueRows())[2]).not.toHaveTextContent("Not seen");
});

it("Unused queue: a failed ledger read says Log evidence unavailable in every row, never an empty cell and never not seen", async () => {
  mountUnused({ ledger: "fail" });
  const chip = await screen.findByRole("button", { name: "Counter unused, seen in logs (unavailable)" });
  expect(chip).toBeDisabled();
  const rows = await queueRows();
  expect(rows).toHaveLength(3);
  for (const row of rows) {
    expect(row).toHaveTextContent("Log evidence unavailable");
    expect(row).not.toHaveTextContent("Not seen");
    expect(row.querySelector("[data-fact=counter-unused-seen-in-logs]")).toBeNull();
  }
});

it("Unused queue: a vendor without a ledger shows no ledger cell, no chip and makes no ledger request", async () => {
  const { fetchMock } = mountUnused({ vendor: "ASA" });
  const table = await screen.findByRole("table", { name: "Policy insights" });
  expect(await queueRows()).toHaveLength(3);
  expect(table).not.toHaveTextContent("Seen in logs");
  expect(table).not.toHaveTextContent("Log evidence");
  expect(screen.queryByRole("button", { name: /Counter unused, seen in logs/ })).toBeNull();
  expect(ledgerCalls(fetchMock)).toHaveLength(0);
});
