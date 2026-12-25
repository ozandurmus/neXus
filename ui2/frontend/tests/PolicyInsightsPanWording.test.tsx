import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyInsightsTab } from "../src/product-modules/policy/PolicyInsightsTab";
import { MERGE_CAVEAT, mergeCaveat, profileNote } from "../src/product-modules/policy/policyInsightActions";
import type { PolicyInsight, PolicyInsightCounts, PolicyInsightDetail, PolicyInsightsPage } from "../src/auth/adminApi";

/** Policy Insights, Palo Alto package (design 3.1 and 9): NOT_EVALUABLE is a named reason, never a zero; no Check Point word. Masked pseudonyms only. */
const counts: PolicyInsightCounts = {
  rules: 8, decided: 5, upToWithLogs: 6, logResolvable: 1, collectionResolvable: 0, notResolvable: 2,
  notReadable: 2, waiting: 0, notDecidable: [], waitingRules: [],
  hitsCollected: 5, hitsMissing: 3, disabledRules: 0, outsideSecurityRules: 0,
};
const I11_REASON = "No object inventory is collected for this package, so unused objects cannot be listed.";
const I12_REASON = "No object inventory is collected for this package, so duplicate objects cannot be compared.";
const I10_REASON = "Hit counters were not collected for some rules.";
const cell = (...refs: string[]) => ({ refs, negated: false });
const rule = (id: string, number: number, name: string, source: string) => ({
  id, uuid: id, number, name, enabled: true, action: "Accept", log: "Log", comment: "",
  extras: {}, source: cell(source), destination: cell("any"), service: cell("https"), application: cell(),
});
const i5Pan: PolicyInsight = {
  insightId: "55555555-5555-5555-5555-555555555501", insightType: "I5", evidenceGrade: "PROVEN", insightScope: "package",
  rules: [{ ruleId: "r1", number: 1, name: "RULE-ALPHA-01", insightRole: "subject" }, { ruleId: "r2", number: 2, name: "RULE-ALPHA-02", insightRole: "merged" }],
  objectIds: [], raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NONE" }, insightCaveats: [],
  evidence: ["Merging these two adjacent rules is proven to change no verdict, profile group or log setting."],
  counter: { mergeResult: "MERGE_CANDIDATE", differingCell: "source" },
};
const i7Pan: PolicyInsight = {
  insightId: "77777777-7777-7777-7777-777777777701", insightType: "I7", evidenceGrade: "PROVEN", insightScope: "package",
  rules: [{ ruleId: "r3", number: 3, name: "RULE-ALPHA-03", insightRole: "subject" }, { ruleId: "r1", number: 1, name: "RULE-ALPHA-01", insightRole: "promoteAbove" }],
  objectIds: [], raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NONE" }, insightCaveats: [],
  evidence: ["Moving this rule above the broad rule it overlaps is proven to change no verdict, profile group or log setting."],
  counter: { reorderResult: "SAFE", equivalence: "EQUIVALENT", decidingRules: 1, crossedRules: 0 },
};
const detailOf = (insight: PolicyInsight): PolicyInsightDetail => ({
  insight, rules: [rule("r1", 1, "RULE-ALPHA-01", "lo"), rule("r2", 2, "RULE-ALPHA-02", "hi"), rule("r3", 3, "RULE-ALPHA-03", "hi")] as never,
  objects: [], ruleObjects: [{ id: "any", name: "ANY", type: "any", status: "RESOLVED" }, { id: "lo", name: "OBJ-NET-01", type: "network", status: "RESOLVED" },
    { id: "hi", name: "OBJ-NET-02", type: "network", status: "RESOLVED" }, { id: "https", name: "OBJ-SVC-02", type: "service-tcp", status: "RESOLVED" }],
  days: 90, collectedAt: "2026-11-29T08:00:00Z",
});
const byType = { I1: 0, I2: 0, I3: 0, I4: 0, I5: 1, I7: 1, I8: 0, I9: 0, I10: 0, I11: 0, I12: 0 };
const panPage: PolicyInsightsPage = {
  vendor: "PAN", supported: true, insights: [i5Pan, i7Pan], counts, total: 2, page: 0, pageSize: 200, days: 90, complete: true,
  collectedAt: "2026-11-29T08:00:00Z", byType, byGrade: { PROVEN: 2, SUPPORTED: 0, INDICATED: 0, NOT_ESTABLISHED: 0, NOT_EVALUABLE: 0 },
  notEvaluable: [
    { insightType: "I10", evidenceGrade: "NOT_EVALUABLE", evidence: [I10_REASON], rules: 3, raiseTo: { evidenceGrade: "SUPPORTED", insightNeeds: "NEW_COLLECTION" } },
    { insightType: "I11", evidenceGrade: "NOT_EVALUABLE", evidence: [I11_REASON], rules: null, raiseTo: { evidenceGrade: "INDICATED", insightNeeds: "NEW_COLLECTION" } },
    { insightType: "I12", evidenceGrade: "NOT_EVALUABLE", evidence: [I12_REASON], rules: null, raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NEW_COLLECTION" } },
  ],
};

function mount(list: unknown, detail?: PolicyInsightDetail, masked = false) {
  const headers = masked ? { "X-Nexus-Masked": "true" } : undefined;
  vi.stubGlobal("fetch", vi.fn(async (url: string) => new Response(JSON.stringify(String(url).includes("/insight?") && detail ? detail : list), { status: 200, headers })));
  render(<ThemeProvider theme={m3Theme}><PolicyInsightsTab policy="p1" policyName="PKG-ALPHA-01" openRule={vi.fn()} /></ThemeProvider>);
}
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); window.localStorage.clear(); });

it("never draws a zero for a type the service could not evaluate: the chip says not evaluated and the block names the reason", async () => {
  mount(panPage);
  const chips = await screen.findByLabelText("Insights by type");
  expect(chips).toHaveTextContent("I11 Unused object: not evaluated");
  expect(chips).toHaveTextContent("I12 Duplicate objects: not evaluated");
  expect(chips).not.toHaveTextContent(/I11 Unused object: 0/);
  expect(chips).not.toHaveTextContent(/I12 Duplicate objects: 0/);
  // A type listed with a rule count keeps its number; the block explains the rest.
  expect(chips).toHaveTextContent("I10 No recent hit: 0");
  expect(chips).toHaveTextContent("I5 Merge candidate (adjacent rules): 1");

  const block = screen.getByRole("region", { name: "Not evaluated for this package" });
  expect(block).toHaveTextContent("Not evaluated for this package");
  const i11 = block.querySelector('[data-not-evaluable-type="I11"]')!, i12 = block.querySelector('[data-not-evaluable-type="I12"]')!, i10 = block.querySelector('[data-not-evaluable-type="I10"]')!;
  expect(i11).toHaveTextContent(I11_REASON);
  expect(i11).toHaveTextContent("the whole package");
  expect(i11).toHaveTextContent("Raise to: INDICATED with a new collection");
  expect(i12).toHaveTextContent(I12_REASON);
  expect(i12).toHaveTextContent("Raise to: PROVEN with a new collection");
  expect(i10).toHaveTextContent(I10_REASON);
  expect(i10).toHaveTextContent("3 rules");
  expect(i10).not.toHaveTextContent("the whole package");
});

it("leaves a Check Point page without the field exactly as before: no block, numeric chips", async () => {
  const { notEvaluable: _omitted, ...rest } = panPage;
  mount({ ...rest, vendor: "CP" });
  const chips = await screen.findByLabelText("Insights by type");
  expect(chips).toHaveTextContent("I11 Unused object: 0");
  expect(chips).not.toHaveTextContent("not evaluated");
  expect(screen.queryByRole("region", { name: "Not evaluated for this package" })).toBeNull();
  expect(document.querySelector("[data-not-evaluable]")).toBeNull();
});

it("an empty not-evaluated list draws no block", async () => {
  mount({ ...panPage, notEvaluable: [] });
  await screen.findByLabelText("Insights by type");
  expect(screen.queryByRole("region", { name: "Not evaluated for this package" })).toBeNull();
});

it("says an ASA package is not covered, not that nothing was found, and no longer calls the package not Check Point", async () => {
  mount({ vendor: "ASA", supported: false });
  const text = await screen.findByText(/Insights are available for Check Point and Palo Alto packages/);
  expect(text).toHaveAttribute("data-insights-supported", "false");
  expect(text).toHaveTextContent("this package's vendor is not covered, so the Insights catalogue shows nothing; this is not a result of \"nothing found\".");
  expect(text).not.toHaveTextContent("not Check Point");
  expect(screen.queryByLabelText("Package counts")).toBeNull();
  expect(screen.queryByRole("region", { name: "Not evaluated for this package" })).toBeNull();
});

it.each([["ASA", "Cisco ASA"], ["FGT", "FortiGate"], ["XYZ", "XYZ"]])("a %s package opens with its own not-evaluated sentence, not the hit-counter description", async (vendor, word) => {
  mount({ vendor, supported: false });
  const intro = await screen.findByText(`Insights are not evaluated for ${word} policies in this phase. Nothing below is a result of nothing found.`);
  expect(intro).toBeInTheDocument();
  expect(screen.getByText(/this package's vendor is not covered/)).toBeInTheDocument();
  expect(document.body.textContent).not.toContain("stored hit counters");
});

it("shows the hit-counter intro verbatim before the page loads and for supported Check Point and Palo Alto packages", async () => {
  const SHORT = "Findings read from the stored policy. Nothing is changed on a firewall.";
  const LONG = "Insights read the stored policy and the hit counters the management server returned, shown as it returned them (value, last-hit date, collection time). Each insight carries an evidence grade, never a percentage: PROVEN follows from the policy, SUPPORTED adds dated runtime evidence, INDICATED is a lower bound with no report behind it, NOT_EVALUABLE could not be read. One screen, one count per finding: every card of findings counts the rows it opens, and All insights is every finding. Risky rules is counted apart, list by list. No device is contacted.";
  const short = () => document.querySelector('[data-insights-intro="short"]');
  // The complete long wording: the paragraph directly under the summary of the closed section.
  const long = () => document.querySelector("[data-insights-explanations] > summary")?.nextElementSibling?.textContent;
  const supported = async () => {
    await screen.findByLabelText("Insights by type");
    expect(short()).toBeVisible();
    expect(short()?.textContent).toBe(SHORT);
    expect(long()).toBe(LONG);
    expect(document.body.textContent).not.toContain("Insights are not evaluated for");
  };
  mount({ vendor: "ASA", supported: false });
  expect(short()?.textContent).toBe(SHORT);
  await screen.findByText(/Insights are not evaluated for Cisco ASA/);
  cleanup();
  mount(panPage);
  await supported();
  cleanup();
  const { notEvaluable: _omitted, ...rest } = panPage;
  mount({ ...rest, vendor: "CP" });
  await supported();
});

it("a Palo Alto package is supported: counts and the table are drawn, not the unsupported text", async () => {
  mount(panPage);
  expect(await screen.findByRole("table", { name: "Policy insights" })).toBeInTheDocument();
  expect(screen.queryByText(/vendor is not covered/)).toBeNull();
});

it("Palo Alto I5 and I7 details say nothing about Check Point and name the compared profile group and log setting", async () => {
  for (const [insight, caption] of [[i5Pan, "Open I5 detail"], [i7Pan, "Open I7 detail"]] as const) {
    mount(panPage, detailOf(insight));
    fireEvent.click(await screen.findByRole("button", { name: caption }));
    const dialog = await screen.findByRole("dialog", { name: "Insight detail" });
    expect(await within(dialog).findByLabelText("Suggested actions")).toBeInTheDocument();
    expect(dialog.textContent).not.toMatch(/Check Point/);
    expect(dialog.querySelector("[data-insight-headline]")).toHaveTextContent("(the profile group and the log setting are compared)");
    // The server's own Palo Alto sentence is shown in the evidence list.
    expect(within(dialog).getByLabelText("Insight evidence")).toHaveTextContent(insight.evidence[0]);
    if (insight.insightType === "I5") {
      expect(within(dialog).getByLabelText("Merge evidence")).toHaveTextContent(mergeCaveat("PAN"));
      expect(dialog.querySelector('[data-action="MERGE_RULES"] [data-action-caveat]')).toHaveTextContent(mergeCaveat("PAN"));
    }
    cleanup();
    vi.unstubAllGlobals();
  }
});

it("a Check Point detail keeps the old sentence byte for byte", async () => {
  mount({ ...panPage, vendor: "CP", notEvaluable: undefined }, detailOf(i5Pan));
  fireEvent.click(await screen.findByRole("button", { name: "Open I5 detail" }));
  const dialog = await screen.findByRole("dialog", { name: "Insight detail" });
  expect(await within(dialog).findByLabelText("Suggested actions")).toBeInTheDocument();
  expect(dialog.querySelector("[data-insight-headline]")).toHaveTextContent("and can be merged into #1 with no verdict or log setting change (profile settings are not collected for Check Point).");
  expect(within(dialog).getByLabelText("Merge evidence")).toHaveTextContent(MERGE_CAVEAT);
  expect(profileNote()).toBe("profile settings are not collected for Check Point");
  expect(profileNote("CP")).toBe(profileNote("ASA"));
  expect(MERGE_CAVEAT).toBe("Proven for the verdict and the log setting of stored management intent (profile settings are not collected for Check Point). Applying it adds one new rule at the position of the top-most member and disables (never deletes) both members; name, comment and description are carried and shown in the proposal. No command is generated: apply it in your own change window.");
});

it("masked (aiview) mode: the not-evaluated block shows only server words and counts", async () => {
  mount(panPage, undefined, true);
  const block = await screen.findByRole("region", { name: "Not evaluated for this package" });
  const text = block.textContent ?? "";
  // The block text is exactly the labels, the server sentences, the counts and the raise-to words: no address, no name.
  expect(text).not.toMatch(/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/);
  expect(text).not.toMatch(/RULE-|OBJ-|FW-/);
  expect(text).toContain(I11_REASON);
  expect(text).toContain("3 rules");
});
