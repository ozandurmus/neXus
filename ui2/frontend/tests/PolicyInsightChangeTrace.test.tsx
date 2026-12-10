import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyInsightsTab } from "../src/product-modules/policy/PolicyInsightsTab";
import { CHANGE_TRACE_NOTE, CHANGE_TRACE_TITLE, InsightChangeTraceBlock, changeTraceWords } from "../src/product-modules/policy/PolicyInsightDetail";
import type { InsightChangeTrace, InsightRuleRef, PolicyInsight, PolicyInsightDetail, PolicyInsightsPage, PolicyRule } from "../src/auth/adminApi";

/**
 * Policy Insights S9: the detail names the newest recorded change of each involved rule, in words, and says in one fixed
 * sentence that this does not prove what caused the finding. Every stored time is passed in; nothing reads the clock.
 * Synthetic masked fixtures only.
 */
const REFS: InsightRuleRef[] = [
  { ruleId: "r1", number: 1, name: "RULE-ALPHA-01", insightRole: "covering" },
  { ruleId: "r2", number: 2, name: "", insightRole: "subject" },
  { ruleId: "r3", number: 3, name: "  ", insightRole: "overlapping" },
  { ruleId: "r4", number: 4, name: "RULE-DELTA-04", insightRole: "overlapping" },
  { ruleId: "r5", number: 5, name: "RULE-ECHO-05", insightRole: "overlapping" },
];
const rule = (id: string, number: number, name: string, comment: string) => ({ id, number, name, comment }) as unknown as PolicyRule;
const RULES = [rule("r1", 1, "RULE-ALPHA-01", ""), rule("r2", 2, "", "COMMENT-BRAVO-02"), rule("r3", 3, "  ", "")];
const TRACE: InsightChangeTrace = {
  traceState: "READ", moreRules: 0,
  rules: [
    { ruleId: "r1", ruleTraceState: "CHANGE_RECORDED", changeType: "modified", changedAt: "2026-11-20T08:30:00.000000Z", changedAtBasis: "VENDOR_STAMP",
      changedFields: ["action", "source"], actorName: "USR-TANGO-01", attributionState: "VENDOR_STAMPED", actorReason: null },
    { ruleId: "r2", ruleTraceState: "CHANGE_RECORDED", changeType: "added", changedAt: "2026-11-21T09:00:00.000000Z", changedAtBasis: "OBSERVED_AT_COLLECTION",
      changedFields: ["name"], actorName: null, attributionState: "UNKNOWN", actorReason: "NO_LINK_RECORDED" },
    { ruleId: "r3", ruleTraceState: "NO_CHANGE_SINCE_FIRST_COLLECTION", firstCollectionAt: "2026-10-01T06:00:00.000000Z" },
    { ruleId: "r4", ruleTraceState: "NO_HISTORY" },
    { ruleId: "r5", ruleTraceState: "ID_NOT_COMPARABLE" },
  ],
};
const mount = (trace: InsightChangeTrace | undefined, policy = "p1") => render(<ThemeProvider theme={m3Theme}>
  <InsightChangeTraceBlock trace={trace} refs={REFS} rules={RULES} policy={policy} /></ThemeProvider>);
afterEach(() => { vi.unstubAllGlobals(); vi.clearAllMocks(); window.localStorage.clear(); });

it("says each state in words, with the time and its basis, the field names and the actor", () => {
  mount(TRACE);
  const block = screen.getByLabelText(CHANGE_TRACE_TITLE);
  const text = (id: string) => block.querySelector(`[data-trace-rule="${id}"]`)!.textContent ?? "";
  expect(text("r1")).toContain("Modified at 2026-11-20 08:30 UTC (as recorded by the vendor); fields: action, source.");
  expect(text("r1")).toContain("USR-TANGO-01");
  expect(text("r2")).toContain("Added at 2026-11-21 09:00 UTC (first seen by a collection); fields: name.");
  expect(text("r2")).toContain("UNKNOWN");
  expect(text("r2")).toContain("No attribution was recorded for this revision.");
  expect(text("r3")).toContain("No change recorded since the first collection on 2026-10-01.");
  expect(text("r4")).toContain("No history stored.");
  expect(text("r5")).toContain("Cannot be compared for this vendor.");
  // The values before and after a change are not part of the list.
  expect(block.textContent).not.toMatch(/before|after/i);
});

it("labels each rule by number then name, else comment, else the number alone, and never says Unnamed rule", () => {
  mount(TRACE);
  const block = screen.getByLabelText(CHANGE_TRACE_TITLE);
  const heading = (id: string) => block.querySelector(`[data-trace-rule="${id}"] p`)!.textContent;
  expect(heading("r1")).toBe("#1 · RULE-ALPHA-01");
  expect(heading("r2")).toBe("#2 · COMMENT-BRAVO-02");
  expect(heading("r3")).toBe("#3");
  expect(heading("r4")).toBe("#4 · RULE-DELTA-04");
  expect(block.textContent).not.toMatch(/Unnamed rule/i);
});

it("says in one fixed sentence that the list does not prove what caused the finding, and links to the policy's rule revisions", () => {
  mount(TRACE, "p-1/x");
  const block = screen.getByLabelText(CHANGE_TRACE_TITLE);
  expect(block.querySelector("[data-change-trace-note]")!.textContent).toBe(CHANGE_TRACE_NOTE);
  expect(CHANGE_TRACE_NOTE).toBe("This is the newest recorded change to each rule. Changes to objects, to other rules and to rule order are not part of this list, so it does not prove what caused the finding.");
  const link = within(block).getByRole("link", { name: /rule revisions/ });
  expect(link.getAttribute("href")).toBe("/m/policy/changes?view=policy&policy_id=p-1%2Fx");
  expect(link.textContent).toContain("no rule filter");
  expect(block.textContent).not.toMatch(/caused by|brought about|introduced by/i);
});

it("counts the rules beyond the traced ones instead of dropping them", () => {
  mount({ ...TRACE, moreRules: 7 });
  expect(screen.getByLabelText(CHANGE_TRACE_TITLE).textContent).toContain("+7 more rules not listed.");
});

it("says the history could not be read, never an empty list or 'no changes', when the trace is UNKNOWN", () => {
  mount({ traceState: "UNKNOWN", rules: [], moreRules: 0 });
  const block = screen.getByLabelText(CHANGE_TRACE_TITLE);
  expect(block.textContent).toContain("The rule history could not be read, so nothing is said about earlier changes.");
  expect(block.querySelector("[data-trace-rule]")).toBeNull();
  expect(block.textContent).not.toMatch(/no change/i);
  expect(block.querySelector("[data-change-trace-note]")!.textContent).toBe(CHANGE_TRACE_NOTE);
});

it("renders nothing when the service did not send a trace", () => {
  const view = mount(undefined);
  expect(view.container.querySelector("[data-change-trace]")).toBeNull();
});

it("names an unknown or missing time as UNKNOWN, never as a date", () => {
  expect(changeTraceWords({ ruleId: "r1", ruleTraceState: "CHANGE_RECORDED", changeType: "removed", changedAt: null, changedAtBasis: "OBSERVED_AT_COLLECTION", changedFields: [] }))
    .toBe("Removed at UNKNOWN (first seen by a collection); no field names stored.");
  expect(changeTraceWords({ ruleId: "r1", ruleTraceState: "NO_CHANGE_SINCE_FIRST_COLLECTION", firstCollectionAt: null }))
    .toBe("No change recorded since the first collection on an unknown date.");
});

it("shows the trace inside the opened insight detail", async () => {
  const ID = "99999999-9999-9999-9999-999999999999";
  const insight: PolicyInsight = { insightId: ID, insightType: "I1", evidenceGrade: "PROVEN", insightScope: "package", rules: REFS.slice(0, 2), objectIds: [],
    raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NONE" }, insightCaveats: [], evidence: ["Shadowed."], counter: {} };
  const cell = (...refs: string[]) => ({ refs, negated: false });
  const full = (id: string, number: number, name: string) => ({ id, uuid: id, number, name, enabled: true, action: "Accept", log: "Log", comment: "", extras: {},
    source: cell("any"), destination: cell("any"), service: cell("any"), application: cell() });
  const detail = { insight, rules: [full("r1", 1, "RULE-ALPHA-01"), full("r2", 2, "")], objects: [], ruleObjects: [{ id: "any", name: "ANY", type: "any", status: "RESOLVED" }], days: 90, collectedAt: "2026-11-23T08:00:00Z", changeTrace: TRACE } as unknown as PolicyInsightDetail;
  const counts = { rules: 10, decided: 4, upToWithLogs: 7, logResolvable: 3, collectionResolvable: 1, notResolvable: 2, notReadable: 4, waiting: 2, notDecidable: [], waitingRules: [], hitsCollected: 6, hitsMissing: 4, disabledRules: 1, outsideSecurityRules: 2 };
  const page = { vendor: "CP", supported: true, insights: [insight], counts, total: 1, page: 0, pageSize: 200, days: 90, complete: true, collectedAt: "2026-11-23T08:00:00Z" } as PolicyInsightsPage;
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    const id = new URL(String(url), "http://localhost").searchParams.get("insightId");
    return new Response(JSON.stringify(id ? detail : page), { status: 200 });
  }));
  render(<ThemeProvider theme={m3Theme}><PolicyInsightsTab policy="p1" policyName="PKG-ALPHA-01" openRule={vi.fn()} openObject={vi.fn()} /></ThemeProvider>);
  await screen.findByRole("table", { name: "Policy insights" });
  fireEvent.click(document.querySelector<HTMLElement>(`tr[data-insight-id="${ID}"]`)!);
  const dialog = await screen.findByRole("dialog", { name: "Insight detail" });
  const block = await within(dialog).findByLabelText(CHANGE_TRACE_TITLE);
  expect(block.textContent).toContain("Modified at 2026-11-20 08:30 UTC");
  expect(block.textContent).toContain(CHANGE_TRACE_NOTE);
});
