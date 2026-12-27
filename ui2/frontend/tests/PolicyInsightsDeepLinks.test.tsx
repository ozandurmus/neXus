import { render, screen, waitFor, within, fireEvent } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyInsightsTab } from "../src/product-modules/policy/PolicyInsightsTab";
import { PolicyHygieneSummaryTable, type PolicyHygieneSummaryWithHa } from "../src/product-modules/policy/PolicyHygieneSummaryTable";
import { RuleUsageResult } from "../src/product-modules/policy/RuleUsageResult";
import { filterInsightsByRule, fleetCountCell, insightsLink, parseInsightRuleKey, parseInsightsQueue, ruleFilterEmptyWords }
  from "../src/product-modules/policy/policyInsightsDeepLink";
import type { InsightsViewSlug } from "../src/product-modules/policy/policyInsightActions";
import type { OfflineAnalysisResult, PolicyInsight, PolicyInsightCounts, PolicyInsightsPage } from "../src/auth/adminApi";

// Fixtures carry dates and the tab reads the clock: pin it (Date only, so the async fetch still resolves).
beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date("2026-11-24T10:00:00Z")); });
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); window.localStorage.clear(); });

it("parses the queue: valid values pass, unknown, empty and repeated-garbage values fall back to all", () => {
  for (const slug of ["expired", "disabled", "shadowed", "unused", "broad", "reorder", "proposals", "risky"]) expect(parseInsightsQueue(slug)).toBe(slug);
  // "decisions" opens Rule improvements, not a Policy Insights view.
  for (const bad of ["decisions", "EXPIRED", "expired,unused", "expired expired", "", "  ", "../x", "all", null, undefined]) expect(parseInsightsQueue(bad)).toBe("all");
  expect(new URLSearchParams("queue=unused&queue=bogus").get("queue")).toBe("unused");
  expect(parseInsightRuleKey("  r2 ")).toBe("r2");
  expect(parseInsightRuleKey("")).toBe("");
  expect(parseInsightRuleKey(null)).toBe("");
});
it("builds the Insights addresses with the policy id escaped", () => {
  expect(insightsLink("p 1", { queue: "expired" })).toBe("?screen=policy&tab=insights&policy_id=p%201&queue=expired");
  expect(insightsLink("p1", { ruleKey: "r/2" })).toBe("?screen=policy&tab=insights&policy_id=p1&insightRule=r%2F2");
});

const counts: PolicyInsightCounts = { rules: 10, decided: 4, upToWithLogs: 7, logResolvable: 3, collectionResolvable: 1, notResolvable: 2, notReadable: 4, waiting: 2,
  notDecidable: [], waitingRules: [], hitsCollected: 6, hitsMissing: 4, disabledRules: 1, outsideSecurityRules: 2 };
const shadow: PolicyInsight = { insightId: "11111111-1111-1111-1111-111111111111", insightType: "I1", evidenceGrade: "PROVEN", insightScope: "package",
  rules: [{ ruleId: "r2", number: 2, name: "RULE-ALPHA-02", insightRole: "subject" }, { ruleId: "r1", number: 1, name: "RULE-ALPHA-01", insightRole: "covering" }], objectIds: [],
  raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NONE" }, insightCaveats: [], evidence: ["Earlier enabled rule fully covers this match with the same action."], counter: {} };
const disabled: PolicyInsight = { insightId: "22222222-2222-2222-2222-222222222222", insightType: "I8", evidenceGrade: "PROVEN", insightScope: "package",
  rules: [{ ruleId: "r3", number: 3, name: "RULE-ALPHA-03", insightRole: "subject" }], objectIds: [],
  raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NONE" }, insightCaveats: [], evidence: ["Rule is disabled."], counter: {} };
const page = (complete: boolean): PolicyInsightsPage => ({ vendor: "CP", supported: true, insights: [shadow, disabled], counts, total: 2, page: 0, pageSize: 200, days: 90, complete,
  collectedAt: "2026-11-23T08:00:00Z", byType: { I1: 1, I8: 1 }, byGrade: { PROVEN: 2 } } as unknown as PolicyInsightsPage);
function mount(props: { initialQueue?: InsightsViewSlug; initialRuleKey?: string; complete?: boolean; onQueueChange?: (q: InsightsViewSlug) => void; onRuleKeyChange?: (k: string) => void }) {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(page(props.complete ?? true)), { status: 200 })));
  const { complete: _complete, ...rest } = props;
  return render(<ThemeProvider theme={m3Theme}><PolicyInsightsTab policy="p1" openRule={vi.fn()} {...rest} /></ThemeProvider>);
}

it("filters the loaded rows to one rule, shows one removable chip, and reports the removal", async () => {
  const onRuleKeyChange = vi.fn();
  mount({ initialRuleKey: "r3", onRuleKeyChange });
  const chip = await screen.findByText(/Rule 3 · RULE-ALPHA-03/);
  expect(document.querySelectorAll("[data-rule-filter]").length).toBe(1);
  const table = await screen.findByRole("table", { name: "Policy insights" });
  expect(within(table).getAllByText(/RULE-ALPHA-03/).length).toBeGreaterThan(0);
  expect(within(table).queryByText(/RULE-ALPHA-02/)).toBeNull();
  fireEvent.click(chip.closest(".MuiChip-root")!.querySelector(".MuiChip-deleteIcon")!);
  expect(onRuleKeyChange).toHaveBeenCalledWith("");
  await waitFor(() => expect(document.querySelector("[data-rule-filter]")).toBeNull());
  await waitFor(() => expect(within(screen.getByRole("table", { name: "Policy insights" })).getAllByText(/RULE-ALPHA-02/).length).toBeGreaterThan(0));
});
it("a rule with no insight says so and names the snapshot state, never healthy", async () => {
  mount({ initialRuleKey: "r9", complete: false });
  const note = await waitFor(() => { const el = document.querySelector("[data-rule-filter-empty]"); expect(el).not.toBeNull(); return el!; });
  expect(note).toHaveTextContent("No insights for this rule in this snapshot");
  expect(note).toHaveTextContent("snapshot is incomplete");
  expect(note).toHaveTextContent("not a statement that the rule is healthy");
  expect(ruleFilterEmptyWords(true)).toContain("snapshot is complete");
  expect(ruleFilterEmptyWords(undefined)).toContain("UNKNOWN");
  expect(filterInsightsByRule([shadow, disabled], "r1").map(i => i.insightType)).toEqual(["I1"]);
  expect(filterInsightsByRule([shadow, disabled], "").length).toBe(2);
  expect(filterInsightsByRule([shadow, disabled], "zz").length).toBe(0);
});
it("opens on the queue named by the address and reports a queue change", async () => {
  const onQueueChange = vi.fn();
  mount({ initialQueue: "disabled", onQueueChange });
  await waitFor(() => expect(document.querySelector("[data-queue-card=disabled]")).toHaveAttribute("aria-pressed", "true"));
  fireEvent.click(document.querySelector("[data-queue-card=all]")!);
  expect(onQueueChange).toHaveBeenCalledWith("all");
});

it("fleet counts: a known count links to its queue, an unknown count and a multi-package container stay plain text", () => {
  expect(fleetCountCell(12, "expired", "p1")).toEqual({ href: "?screen=policy&tab=insights&policy_id=p1&queue=expired", text: "12" });
  const unknown = fleetCountCell(undefined, "unused", "p1");
  expect(unknown.href).toBeNull(); expect(unknown.text).toBe("UNKNOWN"); expect(unknown.reason).toBeTruthy();
  expect(fleetCountCell(3, "shadowed", null).href).toBeNull();
  expect(fleetCountCell(0, "shadowed", "p1")).toEqual({ href: null, text: "0" });
  const counts = { shadowed: 2, conflict: 0, disabled: 1, unused: 0, expired: 12, broad: 0, unknown: 0 };
  const row = { sourceId: "s1", sourceName: "MGR-BRAVO-01", vendor: "ASA", containerId: "c1", containerName: "DOM-TANGO-01", snapshotAt: "2026-11-23T08:00:00Z", state: "READY" as const, rules: 9 };
  const summary: PolicyHygieneSummaryWithHa = { containers: [{ ...row, counts }, { ...row, containerId: "c2", counts: { ...counts, unused: undefined as never } }], totals: counts, rules: 18, pending: 0, days: 90 };
  render(<PolicyHygieneSummaryTable summary={summary} policyIdOf={(c) => c === "c1" ? "p1" : "p2"} />);
  const links = screen.getAllByRole("link");
  expect(links.map(a => a.getAttribute("href"))).toContain("?screen=policy&tab=insights&policy_id=p1&queue=expired");
  expect(links.map(a => a.getAttribute("href"))).toContain("?screen=policy&tab=insights&policy_id=p1&queue=shadowed");
  expect(links.map(a => a.getAttribute("href"))).not.toContain("?screen=policy&tab=insights&policy_id=p2&queue=unused");
  expect(screen.getAllByText("UNKNOWN").length).toBeGreaterThan(0);
  expect(links.some(a => a.getAttribute("aria-label") === "12 expired or expiring: Open in Insights")).toBe(true);
});

const result = (policyId: string, ruleId: string): OfflineAnalysisResult => ({
  id: "a2", policyId, fileName: "FILE-BRAVO", uploader: "ACTOR-ALPHA", createdAt: "2026-11-13T09:00:00Z", periodStart: "2026-11-01T00:00:00Z", periodEnd: "2026-11-08T00:00:00Z",
  mode: "ONE_RULE", ruleId, otherRuleRows: 0, rowCount: 1, invalidRows: 0, flowCount: 1, attributedFlows: 1, agreementCount: 0, disagreementCount: 0, comparisonUnknownCount: 0,
  comparisonEnabled: false, comparisonNote: "", attributionNote: "", limitations: "", caution: "", parseStats: [], unknownStats: [], verdictStats: [],
  rules: [{ ruleId, name: "RULE-ALPHA", number: 12, action: "allow", sectionName: "SECTION-ALPHA", flowCount: 1, firstTime: "", lastTime: "", distinctSources: 1, distinctDestinations: 1,
    distinctServices: 1, topObserved: [], zeroTraffic: "", severity: "LOW", memberStatus: "RESOLVED", unseenMembers: [], objectUsage: [] }],
} as unknown as OfflineAnalysisResult);
it("Rule object usage shows Insights for this rule only with a policy id and a rule key", () => {
  const { unmount } = render(<RuleUsageResult result={result("p1", "r1")} openRule={vi.fn()} onExport={vi.fn()} onDelete={vi.fn()} />);
  expect(screen.getByRole("link", { name: "Insights for this rule" })).toHaveAttribute("href", "?screen=policy&tab=insights&policy_id=p1&insightRule=r1");
  unmount();
  render(<RuleUsageResult result={result("", "r1")} openRule={vi.fn()} onExport={vi.fn()} onDelete={vi.fn()} />);
  expect(screen.queryByText("Insights for this rule")).toBeNull();
});
