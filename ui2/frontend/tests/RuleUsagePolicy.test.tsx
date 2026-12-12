import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { PolicyOfflineTab } from "../src/product-modules/policy/PolicyOfflineTab";
import { RuleUsagePolicyResult, cellSummary, cellText, policyRuleRow, policyRulesCsv } from "../src/product-modules/policy/RuleUsagePolicyResult";
import { NOT_SEEN_WORDING, treeOrder } from "../src/product-modules/policy/RuleUsageResult";
import { RuleUsageScreen } from "../src/product-modules/policy/RuleUsageScreen";
import { headerDigest, rememberMapping, rememberedMapping, suggestMapping } from "../src/product-modules/policy/offlineCsv";
import { flowReasonWords, objectReasonWords, shareText } from "../src/product-modules/policy/ruleUsageWords";
import { formatStamp } from "../src/ui-kit/time";
import { getOfflineAnalysis, listOfflineAnalyses, listPolicies, uploadBoundOfflineAnalysis, uploadOfflineAnalysis,
  type OfflineAnalysisResult, type OfflineBoundUpload, type OfflineRule, type RuleObjectUsage } from "../src/auth/adminApi";

vi.mock("../src/auth/adminApi", async (original) => ({
  ...(await original<typeof import("../src/auth/adminApi")>()),
  getOfflineAnalysis: vi.fn(), listOfflineAnalyses: vi.fn(), listPolicies: vi.fn(), uploadBoundOfflineAnalysis: vi.fn(), uploadOfflineAnalysis: vi.fn(),
}));

/**
 * The redesigned whole-policy view of Rule object usage (ledger amendment section 13, PO 2026-11-30). Every fixture is
 * the masked (aiview) projection: pseudonyms and documentation addresses only, as the service sends them to that role.
 */
const entry = (dimension: RuleObjectUsage["dimension"], objectId: string, name: string, parentId: string | null, depth: number, state: RuleObjectUsage["state"], flowCount = 0, more: Partial<RuleObjectUsage> = {}): RuleObjectUsage =>
  ({ dimension, objectId, name, parentId, depth, state, flowCount, reason: null, ...more });
const baseRule = (ruleId: string, number: number, name: string, flowCount: number, more: Partial<OfflineRule> = {}): OfflineRule => ({
  ruleId, name, number, action: "Accept", sectionName: "SECTION-ALPHA", flowCount, firstTime: flowCount ? "2026-11-01T06:00:00Z" : "", lastTime: flowCount ? "2026-11-07T18:00:00Z" : "",
  distinctSources: 1, distinctDestinations: 1, distinctServices: 1, topObserved: flowCount ? [{ observedSource: "192.0.2.8", count: flowCount }] : [],
  zeroTraffic: flowCount ? "" : "No traffic in this sample (period 2026-11-01T00:00:00Z–2026-11-08T00:00:00Z, 5000 rows).", severity: "LOW", memberStatus: "RESOLVED", unseenMembers: [], narrowing: {}, ...more });

// The capped list of a whole-policy rule is ordered by state (not seen first), not as a tree.
const alphaUsage: RuleObjectUsage[] = [
  entry("source", "MEMBER-M2", "OBJ-HOST-BRAVO", "MEMBER-G1", 1, "NOT_SEEN"),
  entry("service", "MEMBER-S2", "SVC-DELTA", null, 0, "NOT_SEEN"),
  entry("source", "MEMBER-G2", "OBJ-GROUP-ECHO", null, 0, "UNKNOWN", 0, { reason: "unresolved object" }),
  entry("destination", "MEMBER-D1", "ANY", null, 0, "NOT_AUDITABLE", 0, { reason: "any" }),
  entry("source", "MEMBER-G1", "OBJ-GROUP-ALPHA", null, 0, "USED", 1200, { firstSeen: "2026-11-01T06:00:00Z", lastSeen: "2026-11-07T18:00:00Z" }),
  entry("source", "MEMBER-M1", "OBJ-HOST-ALPHA", "MEMBER-G1", 1, "USED", 1200, { firstSeen: "2026-11-01T06:00:00Z", lastSeen: "2026-11-07T18:00:00Z" }),
  entry("service", "MEMBER-S1", "SVC-CHARLIE", null, 0, "USED", 1200),
];
const ruleAlpha = baseRule("r1", 12, "RULE-ALPHA", 1200, {
  attributionChangedRows: 40, objectUsage: alphaUsage, objectUsageTruncated: true,
  objectStates: { used: 3, notSeen: 30, notAuditable: 1, unknown: 1 },
  objectStatesByCell: [{ dimension: "source", used: 2, notSeen: 29, notAuditable: 0, unknown: 1 }, { dimension: "destination", used: 0, notSeen: 0, notAuditable: 1, unknown: 0 },
    { dimension: "service", used: 1, notSeen: 1, notAuditable: 0, unknown: 0 }],
  unknownStats: [{ statReason: "application constraint", count: 25 }],
  objectUnknownReasons: [{ objectReason: "member object not in snapshot", count: 7 }, { objectReason: "a member is not resolved", count: 2 }],
  unseenMembers: [{ memberId: "MEMBER-M2", name: "OBJ-HOST-BRAVO", dimension: "source" }],
  narrowing: { memberStatus: "RESOLVED", observedSource: ["192.0.2.8/32"], observedDestination: ["198.51.100.0/24"], observedService: ["tcp/443"], coveragePercent: 100, coveredFlows: 1200, caution: "Verify before applying." },
});
// A rule of an analysis stored before the per-cell counts existed: the counts come from its complete list.
const ruleBravo = baseRule("r2", 3, "RULE-BRAVO", 300, { objectUsageTruncated: false, objectStates: { used: 3, notSeen: 0, notAuditable: 0, unknown: 0 }, objectUsage: [
  entry("source", "MEMBER-B1", "OBJ-NET-BRAVO", null, 0, "USED", 300), entry("destination", "MEMBER-B2", "OBJ-NET-CHARLIE", null, 0, "USED", 300), entry("service", "MEMBER-B3", "SVC-ECHO", null, 0, "USED", 300)] });
const ruleCharlie = baseRule("r3", 7, "RULE-CHARLIE", 0, { sectionName: "SECTION-BRAVO", action: "Drop" });
const filler = Array.from({ length: 58 }, (_unused, i) => baseRule(`f${i}`, 100 + i, `RULE-FILL-${String(i).padStart(2, "0")}`, 200 - i));
const analysis: OfflineAnalysisResult = {
  id: "a1", policyId: "p1", fileName: "FILE-ALPHA", uploader: "ACTOR-ALPHA", createdAt: "2026-11-30T09:00:00Z", periodStart: "2026-11-01T00:00:00Z", periodEnd: "2026-11-08T00:00:00Z",
  mode: "WHOLE_POLICY", collectedAt: "2026-11-29T12:00:00Z", rowCount: 5000, invalidRows: 12, flowCount: 4000, attributedFlows: 3000, attributedByLogRule: 2400,
  agreementCount: 500, disagreementCount: 40, comparisonUnknownCount: 3460, comparisonEnabled: true, comparisonNote: "Disagreement may indicate a stale snapshot.", attributionNote: "Counts describe attributed sample flows.",
  limitations: "Policy intent only.", caution: "Verify before applying; sample may be incomplete. No changes are applied.",
  parseStats: [{ statReason: "invalid IP address", count: 12 }], unknownStats: [{ statReason: "protocol unsupported", count: 300 }, { statReason: "IPv6 unsupported", count: 700 }],
  verdictStats: [{ statReason: "UNKNOWN", count: 3300 }], policyLimitations: [{ statReason: "multiple ordered layers not evaluated" }], policyLimitedFlows: 3300,
  rules: [ruleAlpha, ruleBravo, ...filler, ruleCharlie],
};
const fact = (name: string) => document.querySelector(`[data-fact="${name}"] dd`)?.textContent ?? null;
const show = (result: OfflineAnalysisResult = analysis, openRule = vi.fn()) => render(<RuleUsagePolicyResult result={result} policyName="POLICY-ALPHA" openRule={openRule} />);
const bodyRows = (name: string) => within(screen.getByRole("table", { name })).getAllByRole("row").slice(1);

afterEach(() => { vi.clearAllMocks(); vi.restoreAllMocks(); window.localStorage.clear(); window.history.replaceState(null, "", "/"); });

describe("whole-policy result: the header", () => {
  it("says the period, the rows, the flows and how much of them reached a rule, by rule id and by the lookup engine", () => {
    show();
    expect(screen.getByRole("heading", { name: "POLICY-ALPHA · every rule" })).toBeInTheDocument();
    expect(document.querySelector('[data-fact="period"]')).toHaveTextContent(`${formatStamp("2026-11-01T00:00:00Z")} – ${formatStamp("2026-11-08T00:00:00Z")}`);
    expect([fact("rows-read"), fact("flows"), fact("attributed"), fact("by-log"), fact("by-engine"), fact("unattributed"), fact("invalid")])
      .toEqual(["5,000", "4,000", "3,000 (75%)", "2,400 (60%)", "600 (15%)", "1,000 (25%)", "12"]);
  });

  it("gives each reason once, most frequent first, in words, and a reason true for every flow once without a per-rule copy", () => {
    show();
    const reasons = [...document.querySelectorAll('[data-fact="unattributed-reasons"] [data-reason]')].map((e) => e.textContent);
    expect(reasons).toEqual(["IPv6 flows are not analysed. 700 flows.", "Protocols other than TCP and UDP are not analysed. 300 flows."]);
    const limits = document.querySelector<HTMLElement>('[data-fact="policy-limits"]')!;
    expect(limits).toHaveTextContent("True for all 3,300 flows the lookup engine evaluated");
    expect(limits).toHaveTextContent("The policy has several ordered layers that the lookup engine did not evaluate.");
    expect(limits).toHaveTextContent("Said once here, not repeated for every rule.");
    expect(document.querySelectorAll('[data-reason="multiple ordered layers not evaluated"]')).toHaveLength(1);
    // no internal code is on the screen
    expect(document.body).not.toHaveTextContent(/WHOLE_POLICY|NOT_SEEN|NOT_AUDITABLE|multiple ordered layers not evaluated|IPv6 unsupported/);
  });

  it("carries the plain caution and the snapshot the file was matched against", () => {
    show();
    expect(document.querySelector('[data-wording="not-seen"]')).toHaveTextContent(NOT_SEEN_WORDING);
    expect(document.querySelector("[data-evaluated-snapshot]")).toHaveTextContent(`Evaluated against snapshot collected ${formatStamp("2026-11-29T12:00:00Z")}`);
  });

  it("does not split the attribution of an analysis that does not carry the split, and says UNKNOWN for a file without times", () => {
    show({ ...analysis, attributedByLogRule: undefined, periodStart: "", periodEnd: "", policyLimitations: undefined, unknownStats: [] });
    expect(fact("attributed")).toBe("3,000 (75%)"); expect(fact("by-log")).toBeNull(); expect(fact("by-engine")).toBeNull();
    expect(document.querySelector('[data-fact="period"]')).toHaveTextContent("UNKNOWN, the file carries no time column");
    expect(document.querySelector('[data-fact="unattributed-reasons"]')).toBeNull(); expect(document.querySelector('[data-fact="policy-limits"]')).toBeNull();
  });

  it("writes a share only when there is something to take a share of", () => {
    expect(shareText(0, 0)).toBe(""); expect(shareText(0, 10)).toBe("0%"); expect(shareText(1, 100000)).toBe("under 0.1%");
    expect(shareText(99999, 100000)).toBe("over 99.9%"); expect(shareText(1, 3)).toBe("33.3%"); expect(shareText(10, 10)).toBe("100%");
  });
});

describe("whole-policy result: the rule table", () => {
  it("lists a rule with its number, name, flows, first and last seen and its object counts per cell", () => {
    show();
    const row = screen.getByRole("button", { name: "Objects of rule 12 RULE-ALPHA" }).closest("tr")!;
    const cells = within(row).getAllByRole("cell").map((c) => c.textContent);
    expect(cells.slice(0, 5)).toEqual(["12", "RULE-ALPHA", "1,200", formatStamp("2026-11-01T06:00:00Z"), formatStamp("2026-11-07T18:00:00Z")]);
    expect(cells[5]).toBe("2 used · 29 not seen · 1 unknown");
    expect(cells[6]).toBe("0 used · 0 not seen · 1 not auditable");
    expect(cells[7]).toBe("1 used · 1 not seen");
    expect(cells[8]).toBe("Review source (29 not seen), service (1 not seen)");
    // a rule whose every object was seen gets no hint
    expect(within(screen.getByRole("button", { name: "Objects of rule 3 RULE-BRAVO" }).closest("tr")!).getAllByRole("cell")[8]).toHaveTextContent("");
  });

  it("names its times as what the log says, never as a hit counter (D14)", () => {
    show();
    const heads = within(screen.getByRole("table", { name: "Rules with traffic" })).getAllByRole("columnheader").map((h) => h.textContent);
    expect(heads).toEqual(["No.", "Rule", "Flows", "First seen in logs", "Last seen in logs", "Source objects", "Destination objects", "Service objects", "Narrowing hint"]);
    expect(document.body).not.toHaveTextContent(/Last hit/i);
  });

  it("pages the rules with traffic, most traffic first, and lists the rules without traffic apart", async () => {
    show();
    expect(bodyRows("Rules with traffic")).toHaveLength(50);
    expect(bodyRows("Rules with traffic")[0]).toHaveTextContent("RULE-ALPHA");
    expect(document.querySelector('[data-testid="rule-usage-rules"] [data-page-range]')).toHaveTextContent("1–50 of 60 rules");
    expect(screen.getByRole("table", { name: "Rules with traffic" })).not.toHaveTextContent("RULE-CHARLIE");
    const idle = document.querySelector<HTMLElement>("[data-no-traffic]")!;
    expect(idle).toHaveTextContent("No traffic in this sample · 1 rule");
    expect(idle).toHaveTextContent("That does not establish an unused rule");
    expect(bodyRows("Rules with no traffic in this sample").map((r) => r.textContent)).toEqual(["7RULE-CHARLIESECTION-BRAVODrop"]);
    expect(document.querySelector('[data-fact="rule-counts"]')).toHaveTextContent("60 rules carried traffic in this period, 1 of them with objects that were never seen. 1 rule carried none.");
    await waitFor(() => expect(within(screen.getByTestId("rule-usage-rules")).getByRole("button", { name: "Go to next page" })).toBeEnabled());
    fireEvent.click(within(screen.getByTestId("rule-usage-rules")).getByRole("button", { name: "Go to next page" }));
    expect(bodyRows("Rules with traffic")).toHaveLength(10);
  });

  it("sorts the whole list by a column, not the page", () => {
    show();
    fireEvent.click(screen.getAllByRole("button", { name: "No." })[0]);
    expect(bodyRows("Rules with traffic")[0]).toHaveTextContent("RULE-BRAVO");
    fireEvent.click(screen.getByRole("button", { name: "Flows" }));
    expect(bodyRows("Rules with traffic")[0]).toHaveTextContent("RULE-ALPHA");
    fireEvent.click(screen.getByRole("button", { name: "Flows" }));
    expect(bodyRows("Rules with traffic")[0]).toHaveTextContent("RULE-FILL-57");
    fireEvent.click(screen.getByRole("button", { name: "Source objects" }));
    expect(bodyRows("Rules with traffic")[0]).toHaveTextContent("RULE-ALPHA");
  });

  const applySearch = (value: string) => { const box = screen.getByRole("textbox", { name: "Search rules" }); fireEvent.change(box, { target: { value } }); fireEvent.keyDown(box, { key: "Enter" }); };
  it("searches by number, name or section in both lists, and narrows to the rules with objects not seen", () => {
    show();
    applySearch("bravo");
    expect(bodyRows("Rules with traffic").map((r) => within(r).getAllByRole("cell")[1].textContent)).toEqual(["RULE-BRAVO"]);
    // RULE-CHARLIE sits in SECTION-BRAVO
    expect(bodyRows("Rules with no traffic in this sample")).toHaveLength(1);
    applySearch("");
    fireEvent.click(screen.getByRole("button", { name: "With objects not seen" }));
    expect(bodyRows("Rules with traffic").map((r) => within(r).getAllByRole("cell")[1].textContent)).toEqual(["RULE-ALPHA"]);
    applySearch("no such rule");
    expect(screen.getByRole("table", { name: "Rules with traffic" })).toHaveTextContent("No rule matches the search and the filter.");
  });

  it("never turns a count the analysis does not hold into a zero", () => {
    // no rule column: only the members never seen are known
    const engineOnly = baseRule("r9", 9, "RULE-INDIA", 5, { unseenMembers: [{ memberId: "MEMBER-X", name: "OBJ-HOST-INDIA", dimension: "source" }] });
    expect(cellSummary(engineOnly, "source")).toMatchObject({ used: null, notSeen: 1, unknown: null, atLeast: false });
    expect(cellText(cellSummary(engineOnly, "source"))).toBe("1 not seen");
    // the rule's members could not be resolved at all
    const unknown = baseRule("r8", 8, "RULE-HOTEL", 5, { memberStatus: "UNKNOWN", lookupReason: "unresolved object" });
    expect(cellText(cellSummary(unknown, "service"))).toBe("Not known");
    expect(cellSummary(unknown, "service").why).toContain("A rule uses an object that is not in the stored policy snapshot.");
    expect(policyRuleRow(unknown).notSeen).toBeNull(); expect(policyRuleRow(unknown).hint).toBe("");
    // a short list without the per-cell counts gives lower bounds, marked as such
    const capped = { ...ruleAlpha, objectStatesByCell: undefined };
    expect(cellText(cellSummary(capped, "source"))).toBe("2+ used · 1+ not seen · 1+ unknown");
    expect(policyRuleRow(capped).hint).toBe("Review source (1+ not seen), service (1+ not seen)");
    // complete list, no per-cell counts: exact
    expect(cellText(cellSummary(ruleBravo, "destination"))).toBe("1 used · 0 not seen");
  });
});

describe("whole-policy result: the rule's objects", () => {
  const openAlpha = async () => { fireEvent.click(screen.getByRole("button", { name: "Objects of rule 12 RULE-ALPHA" })); return screen.findByRole("dialog", { name: /Rule 12 · RULE-ALPHA/ }); };

  it("puts the capped list back into a tree: the group, then its members under it", () => {
    const source = treeOrder(alphaUsage.filter((e) => e.dimension === "source"));
    expect(source.map((e) => `${e.depth}:${e.name}`)).toEqual(["0:OBJ-GROUP-ECHO", "0:OBJ-GROUP-ALPHA", "1:OBJ-HOST-BRAVO", "1:OBJ-HOST-ALPHA"]);
    // a member whose group is not in the short list starts at the edge and keeps its link
    const orphan = treeOrder([entry("source", "MEMBER-M9", "OBJ-HOST-KILO", "MEMBER-G9", 1, "NOT_SEEN")]);
    expect(orphan).toEqual([expect.objectContaining({ depth: 0, parentId: "MEMBER-G9" })]);
    // the same group twice in a rule keeps one set of members under each
    const twice = treeOrder([entry("source", "G", "OBJ-GROUP-A", null, 0, "USED"), entry("source", "M", "OBJ-HOST-A", "G", 1, "USED"), entry("source", "G", "OBJ-GROUP-A", "P", 1, "USED"), entry("source", "M", "OBJ-HOST-A", "G", 2, "USED")]);
    expect(twice.map((e) => e.depth)).toEqual([0, 1, 0, 1]);
  });

  it("opens the rule beside the table with its flows, its times and what the log changed", async () => {
    const openRule = vi.fn(); show(analysis, openRule);
    const detail = await openAlpha();
    const value = (name: string) => detail.querySelector(`[data-fact="${name}"] dd`)!.textContent;
    expect(detail.querySelector('[data-fact="rule-header"]')).toHaveTextContent("Section SECTION-ALPHA · Action Accept");
    expect([value("rule-flows"), value("rule-first"), value("rule-last"), value("rule-changed")]).toEqual(["1,200", formatStamp("2026-11-01T06:00:00Z"), formatStamp("2026-11-07T18:00:00Z"), "40"]);
    expect(detail.querySelector('[data-fact="rule-reasons"]')).toHaveTextContent("A rule depends on an application, which an address and a port cannot prove. 25 flows.");
    // Every unknown object counted by reason, over all of them and not only the capped list.
    const objectReasons = detail.querySelector('[data-fact="object-unknown-reasons"]')!;
    expect(objectReasons.querySelector('[data-object-reason="member object not in snapshot"]')).toHaveTextContent("judged on their own. 7 objects.");
    expect(objectReasons.querySelector('[data-object-reason="a member is not resolved"]')).toHaveTextContent("2 objects.");
    fireEvent.click(within(detail).getByRole("button", { name: "Open rule in Policy" })); expect(openRule).toHaveBeenCalledWith("r1");
    fireEvent.click(within(detail).getByRole("button", { name: "Close" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: /Rule 12/ })).toBeNull());
  });

  it("shows each cell as a tree with a state, first and last seen and flows, and an unknown state with its reason in words", async () => {
    show();
    const detail = await openAlpha();
    const source = within(detail).getByRole("table", { name: "Source objects" });
    // a group carries its expand control before its name
    const names = within(source).getAllByRole("row").slice(1).map((r) => within(r).getAllByRole("cell")[0].textContent);
    expect(names).toEqual(["OBJ-GROUP-ECHO", "▾OBJ-GROUP-ALPHA", "OBJ-HOST-BRAVO", "OBJ-HOST-ALPHA"]);
    const row = (name: string) => within(detail).getByText(name).closest("tr")!;
    expect(row("OBJ-HOST-ALPHA")).toHaveAttribute("data-state", "USED"); expect(row("OBJ-HOST-ALPHA")).toHaveTextContent("Used"); expect(row("OBJ-HOST-ALPHA")).toHaveTextContent("1,200");
    expect(row("OBJ-HOST-ALPHA").querySelector('[data-cell="seen"]')).toHaveTextContent(`${formatStamp("2026-11-01T06:00:00Z")} -> ${formatStamp("2026-11-07T18:00:00Z")}`);
    expect(row("OBJ-HOST-BRAVO")).toHaveAttribute("data-state", "NOT_SEEN"); expect(row("OBJ-HOST-BRAVO")).toHaveTextContent("Not seen");
    expect(row("OBJ-GROUP-ECHO").querySelector('[data-cell="why"]')).toHaveTextContent("The object is not in the stored policy snapshot, so what it holds is not known.");
    expect(row("ANY").querySelector('[data-cell="why"]')).toHaveTextContent("The cell is Any");
    // the heading of a cell carries the counts over every object, not over the short list
    expect(detail.querySelector('[data-dimension="source"] summary')).toHaveTextContent("Source · 2 used · 29 not seen · 1 unknown");
    expect(detail.querySelector('[data-fact="truncated"]')).toHaveTextContent("This list holds 7 of the rule's 35 objects, the ones not seen first.");
    expect(within(detail).getByLabelText("What the states mean")).toHaveTextContent("It is never counted as not seen.");
    expect(within(detail).getByRole("table", { name: "Narrowing for rule 12" })).toHaveTextContent("192.0.2.8/32");
    // not seen only keeps the group that holds an unseen member
    fireEvent.click(within(detail).getByRole("button", { name: "Not seen only" }));
    expect(within(within(detail).getByRole("table", { name: "Source objects" })).getAllByRole("row").slice(1).map((r) => within(r).getAllByRole("cell")[0].textContent)).toEqual(["▾OBJ-GROUP-ALPHA", "OBJ-HOST-BRAVO"]);
  });

  it("says what is known when the analysis holds no object list for the rule", async () => {
    const engineOnly = baseRule("r9", 9, "RULE-INDIA", 5, { unseenMembers: [{ memberId: "MEMBER-X", name: "OBJ-HOST-INDIA", dimension: "source" }] });
    show({ ...analysis, rules: [engineOnly, ruleCharlie] });
    fireEvent.click(screen.getByRole("button", { name: "Objects of rule 9 RULE-INDIA" }));
    const detail = await screen.findByRole("dialog", { name: /Rule 9 · RULE-INDIA/ });
    expect(detail.querySelector('[data-fact="members-only"]')).toHaveTextContent("The log had no rule column, so only the members never seen are known for this rule.");
    expect(detail.querySelector('[data-fact="members-only"] [data-dimension="source"]')).toHaveTextContent("Source · 1 member not seen"); expect(detail).toHaveTextContent("OBJ-HOST-INDIA");
    expect(detail.querySelector('[data-fact="rule-changed"]')).toBeNull();
  });

  it("opens a rule without traffic too, and says that no traffic is not an unused rule", async () => {
    show();
    fireEvent.click(screen.getByRole("button", { name: "Objects of rule 7 RULE-CHARLIE" }));
    const detail = await screen.findByRole("dialog", { name: /Rule 7 · RULE-CHARLIE/ });
    expect(detail.querySelector('[data-fact="no-traffic"]')).toHaveTextContent("No traffic in this sample. That does not establish an unused rule");
    expect(detail.querySelector('[data-fact="rule-first"] dd')).toHaveTextContent("–");
  });
});

const alphaReasons = `${objectReasonWords("member object not in snapshot")}: 7; ${objectReasonWords("a member is not resolved")}: 2`;

describe("whole-policy result: export and masking", () => {
  it("exports the rule table: one line per rule, counts per cell, an unknown count as an empty cell, formula-safe", () => {
    const lines = policyRulesCsv({ ...analysis, rules: [ruleAlpha, { ...ruleCharlie, name: "=SYNTHETIC()" }, baseRule("r8", 8, "RULE-HOTEL", 5, { memberStatus: "UNKNOWN", lookupReason: "unresolved object" })] }, "POLICY-ALPHA").split("\r\n");
    expect(lines[0]).toBe('"Policy","Period start","Period end","Rule number","Rule name","Section","Action","Traffic","Flows","First seen in logs","Last seen in logs","Source used","Source not seen","Source unknown","Source not auditable",'
      + '"Destination used","Destination not seen","Destination unknown","Destination not auditable","Service used","Service not seen","Service unknown","Service not auditable",'
      + '"Counts are lower bounds","Rows attributed differently from the lookup engine","Narrowing hint","Unknown objects by reason","Snapshot collected","Note"');
    expect(lines[1]).toBe(`"POLICY-ALPHA","2026-11-01T00:00:00Z","2026-11-08T00:00:00Z","12","RULE-ALPHA","SECTION-ALPHA","Accept","Traffic seen","1200","2026-11-01T06:00:00Z","2026-11-07T18:00:00Z","2","29","1","0","0","0","0","1","1","1","0","0","","40","Review source (29 not seen), service (1 not seen)","${alphaReasons}","2026-11-29T12:00:00Z","${NOT_SEEN_WORDING}"`);
    expect(lines[2]).toContain(`"'=SYNTHETIC()"`); expect(lines[2]).toContain('"No traffic in this sample","0","",""');
    // a rule whose objects could not be evaluated: empty cells, never zeros; no unknown object, so no reason text; the snapshot time stays
    expect(lines[3]).toContain(`"Traffic seen","5","2026-11-01T06:00:00Z","2026-11-07T18:00:00Z",${Array(15).fill('""').join(",")},"","2026-11-29T12:00:00Z",""`);
    expect(lines).toHaveLength(4);
  });

  it("hands the table to the viewer as a CSV file built from what is on screen", async () => {
    const blobs: Blob[] = [];
    const original = { create: URL.createObjectURL, revoke: URL.revokeObjectURL };
    URL.createObjectURL = (blob: Blob | MediaSource) => { blobs.push(blob as Blob); return "blob:synthetic"; };
    URL.revokeObjectURL = () => undefined;
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
    try {
      show();
      await waitFor(() => expect(screen.getByRole("button", { name: "Export rule table CSV" })).toBeEnabled());
      fireEvent.click(screen.getByRole("button", { name: "Export rule table CSV" }));
      expect(click).toHaveBeenCalledTimes(1); expect(blobs).toHaveLength(1);
      expect(blobs[0].type).toBe("text/csv;charset=utf-8");
    } finally { URL.createObjectURL = original.create; URL.revokeObjectURL = original.revoke; }
  });

  it("shows and exports the masked projection as it arrived: pseudonyms and documentation addresses, never an object id", async () => {
    show();
    fireEvent.click(screen.getByRole("button", { name: "Objects of rule 12 RULE-ALPHA" }));
    const detail = await screen.findByRole("dialog", { name: /Rule 12 · RULE-ALPHA/ });
    const page = `${document.body.textContent} ${policyRulesCsv(analysis, "POLICY-ALPHA")}`;
    // identifiers of the projection (object, parent, member, analysis, policy ids) are links, not text
    for (const id of ["MEMBER-G1", "MEMBER-M1", "MEMBER-M2", "MEMBER-S1", "MEMBER-D1", "\"p1\"", "\"a1\""]) expect(page).not.toContain(id);
    // every address on the screen is one the projection sent
    const addresses = page.match(/\b\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?/g) ?? [];
    expect(addresses.length).toBeGreaterThan(0);
    for (const address of addresses) expect(["192.0.2.8", "192.0.2.8/32", "198.51.100.0/24"]).toContain(address);
    expect(detail).toHaveTextContent("Source 192.0.2.8: 1,200 flows");
  });

  it("says a reason it does not know as the server wrote it, never as a guess", () => {
    expect(flowReasonWords("ordered layer results")).toBe("Ordered layer results."); expect(flowReasonWords("")).toBe("No reason was given by the server.");
    expect(objectReasonWords("rule cannot be evaluated: application constraint")).toBe("The lookup engine could not evaluate this rule, so none of its objects is called not seen. A rule depends on an application, which an address and a port cannot prove.");
    expect(objectReasonWords("UNKNOWN")).toBe("The server gave no reason it could name."); expect(objectReasonWords(null)).toBe("No reason was given by the server.");
  });
});

describe("object reasons in words", () => {
  const GATEWAY = "gateway object address list not marked complete";
  const GATEWAY_SENTENCE = "A Check Point gateway or cluster object named in the rule has no member list, and its address list is not marked complete in the stored snapshot, so what it holds is not known. This is an evidence limit, not a rule fault; a collection that reads the object's full address list clears it. The object is never called not seen because of it.";
  const LEAD = "The lookup engine could not evaluate this rule, so none of its objects is called not seen. ";
  // Each phrase is a text of PolicyNormalization (normalize and its resolver) listed in PolicyHygiene.REASONS.
  const ADDED = ["unsupported rulebase", "negated selector", "missing selector", "enabled state is unknown", "non-terminal or unknown action", "time or content constraint",
    "user or category constraint", "access-role or identity constraint", "zone rule type constraint", "unresolved install-on selector", "time evidence not collected",
    "zone evidence not collected", "install-on evidence not collected", "zone membership not evaluated", "unsupported address representation", "unsupported object members",
    "ambiguous object values", "unsupported service constraint", "unsupported port expression", "invalid port range"];

  it("says a Check Point gateway object without a complete address list as an evidence limit, never as not seen", () => {
    expect(objectReasonWords(GATEWAY)).toBe(GATEWAY_SENTENCE);
    expect(objectReasonWords(`rule cannot be evaluated: ${GATEWAY}`)).toBe(`${LEAD}${GATEWAY_SENTENCE}`);
  });

  it.each(ADDED)("says %s in its own words, alone and after the rule-level lead", (phrase) => {
    const words = objectReasonWords(phrase);
    expect(words).not.toBe(`${phrase.charAt(0).toUpperCase()}${phrase.slice(1)}.`);
    expect(objectReasonWords(`rule cannot be evaluated: ${phrase}`)).toBe(`${LEAD}${words}`);
    expect(words).toMatch(/called not seen because of it\.$/);
    expect(words).toMatch(/evidence|shape the engine does not read/);
  });

  it("keeps the flow wording of a phrase both tables know, and the existing rule-level wording", () => {
    expect(objectReasonWords("rule cannot be evaluated: unresolved object")).toBe(`${LEAD}A rule uses an object that is not in the stored policy snapshot.`);
    expect(objectReasonWords("rule cannot be evaluated: empty or dynamic group")).toBe(`${LEAD}The group is empty, or its members are decided at run time.`);
  });

  it("never calls a reason used, unused, safe, ok or healthy", () => {
    for (const phrase of [GATEWAY, ...ADDED]) expect(objectReasonWords(phrase), phrase).not.toMatch(/\b(used|unused|safe|ok|healthy)\b/i);
  });

  it("still shows a phrase it cannot trace as the server wrote it", () => {
    expect(objectReasonWords("rule cannot be evaluated: some unlisted phrase")).toBe(`${LEAD}Some unlisted phrase.`);
    expect(objectReasonWords("some unlisted phrase")).toBe("Some unlisted phrase.");
  });

  it("shows the sentence in the object table and counts the gateway object as unknown, not as not seen", async () => {
    const gateway = baseRule("r5", 5, "RULE-FOXTROT", 40, { objectUsageTruncated: false, objectStates: { used: 1, notSeen: 0, notAuditable: 0, unknown: 1 },
      objectStatesByCell: [{ dimension: "source", used: 0, notSeen: 0, notAuditable: 0, unknown: 1 }, { dimension: "destination", used: 1, notSeen: 0, notAuditable: 0, unknown: 0 },
        { dimension: "service", used: 0, notSeen: 0, notAuditable: 0, unknown: 0 }],
      objectUsage: [entry("source", "MEMBER-GW", "FW-TANGO-04", null, 0, "UNKNOWN", 0, { reason: GATEWAY }), entry("destination", "MEMBER-H1", "HOST-BRAVO", null, 0, "USED", 40)] });
    show({ ...analysis, rules: [gateway, ruleCharlie] });
    fireEvent.click(screen.getByRole("button", { name: "Objects of rule 5 RULE-FOXTROT" }));
    const detail = await screen.findByRole("dialog", { name: /Rule 5 · RULE-FOXTROT/ });
    const row = within(detail).getByText("FW-TANGO-04").closest("tr")!;
    expect(row).toHaveAttribute("data-state", "UNKNOWN"); expect(row).not.toHaveTextContent("Not seen");
    expect(row.querySelector('[data-cell="why"]')).toHaveTextContent(GATEWAY_SENTENCE);
    expect(detail.querySelector('[data-dimension="source"] summary')).toHaveTextContent("Source · 0 used · 0 not seen · 1 unknown");
    expect(detail.querySelector('[data-fact="unseen"]')).toBeNull();
  });
});

describe("upload: file, columns, analyze", () => {
  const CP = "src,dst,service,proto,rule_action,rule_uid,count\n192.0.2.8,198.51.100.8,443,tcp,Accept,UID-SYNTH-1,5\n";
  const bound: OfflineBoundUpload = { id: "a1", uploadId: "u1", analyses: [{ id: "a1", policyId: "p1", rowCount: 1, flowCount: 5, attributedFlows: 5 }],
    binding: { totalRows: 1, totalFlows: 5, storedPolicies: 2, otherRuleRows: 0, rows: { RESOLVED: 1 }, flows: { RESOLVED: 5 } } };
  const csvFile = (text: string) => { const f = new File([text], "synthetic.csv", { type: "text/csv" }); vi.spyOn(f, "slice").mockReturnValue({ size: f.size, text: async () => text } as Blob); return f; };
  const choose = async (text: string) => { fireEvent.change(await screen.findByLabelText("SIEM CSV file"), { target: { files: [csvFile(text)] } }); await screen.findByText("synthetic.csv"); };
  beforeEach(() => {
    vi.mocked(listPolicies).mockResolvedValue({ policies: [{ id: "p1", name: "POLICY-ALPHA" }, { id: "p2", name: "POLICY-BRAVO" }], devices: [] } as never);
    vi.mocked(listOfflineAnalyses).mockResolvedValue({ analyses: [], canManage: true });
    vi.mocked(getOfflineAnalysis).mockResolvedValue(analysis);
    vi.mocked(uploadBoundOfflineAnalysis).mockResolvedValue(bound);
    vi.mocked(uploadOfflineAnalysis).mockResolvedValue({ id: "a1" });
  });

  const HEADERS = CP.split("\n")[0].split(",");
  const MAPPED = { source: "src", destination: "dst", port: "service", protocol: "proto", rule: "rule_uid", count: "count" };
  const pick = async (label: RegExp, option: string) => { fireEvent.mouseDown(screen.getByRole("combobox", { name: label })); fireEvent.click(await screen.findByRole("option", { name: option })); };

  it("suggests the columns its header aliases name and leaves the others to the operator: no export format is built in", () => {
    // `service` and `rule_action` are not aliases of any field: the operator maps the port column once (ROU-9: no vendor mapping without a measurement record)
    expect(suggestMapping(HEADERS)).toEqual({ source: "src", destination: "dst", protocol: "proto", rule: "rule_uid", count: "count" });
    expect(suggestMapping([...HEADERS, "time", "layer_uuid"])).toMatchObject({ time: "time", layer: "layer_uuid" });
  });

  it("takes a log with a rule column through file, columns, analyze with no policy and no device to choose, as a whole-policy analysis", async () => {
    window.history.replaceState(null, "", "/?screen=rule_usage");
    render(<RuleUsageScreen />);
    await choose(CP);
    const upload = screen.getByRole("group", { name: "New analysis" });
    expect(upload.querySelector("[data-columns-state]")).toHaveTextContent("map the required columns below");
    expect(upload.querySelector("[data-waiting-for]")).toHaveTextContent("Map the required columns.");
    expect(within(within(upload).getByRole("group", { name: "Analysis mode" })).getByRole("button", { name: "Whole policy" })).toHaveAttribute("aria-pressed", "true");
    expect(within(upload).queryByRole("combobox", { name: /Policy snapshot/ })).toBeNull();
    expect(within(upload).getByRole("button", { name: "Upload and analyze" })).toBeDisabled();
    await pick(/Destination port/, "service");
    fireEvent.click(within(upload).getByLabelText(/I confirm the mapping/));
    fireEvent.click(within(upload).getByRole("button", { name: "Upload and analyze" }));
    await waitFor(() => expect(uploadBoundOfflineAnalysis).toHaveBeenCalledTimes(1));
    expect(vi.mocked(uploadBoundOfflineAnalysis).mock.calls[0][1]).toEqual(MAPPED);
    expect(uploadOfflineAnalysis).not.toHaveBeenCalled();
    // the result is the whole-policy view of the policy the rows were bound to, named by the catalog
    expect(await screen.findByRole("heading", { name: "POLICY-ALPHA · every rule" })).toBeInTheDocument();
    expect(screen.getByRole("region", { name: "Where the uploaded rows went" })).toHaveTextContent("1 policy received rows");
  });

  it("remembers a confirmed mapping: the next file with the same header goes straight to analyze, and nothing of the file is kept", async () => {
    const { unmount } = render(<PolicyOfflineTab policy="" mode="auto" openRule={vi.fn()} />);
    await choose(CP);
    await pick(/Destination port/, "service");
    fireEvent.click(screen.getByLabelText(/I confirm the mapping/));
    await waitFor(() => expect(screen.getByRole("button", { name: "Upload and analyze" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Upload and analyze" }));
    await waitFor(() => expect(uploadBoundOfflineAnalysis).toHaveBeenCalledTimes(1));
    // one entry: a digest of the header line and column positions. No header text, no value, no file name.
    const digest = await headerDigest(HEADERS);
    expect(digest).toMatch(/^[0-9a-f]{64}$/);
    await waitFor(() => expect(Object.keys({ ...window.localStorage })).toEqual(["nx.ruleUsage.mappings"]));
    const kept = window.localStorage.getItem("nx.ruleUsage.mappings")!;
    expect(JSON.parse(kept)).toEqual({ [digest!]: { source: 0, destination: 1, port: 2, protocol: 3, rule: 5, count: 6 } });
    for (const text of ["src", "dst", "service", "rule_action", "rule_uid", "192.0.2.8", "198.51.100.8", "UID-SYNTH-1", "synthetic.csv", "Accept"]) expect(kept).not.toContain(text);
    unmount();
    render(<PolicyOfflineTab policy="" mode="auto" openRule={vi.fn()} />);
    await choose(CP);
    expect(document.querySelector("[data-columns-state]")).toHaveAttribute("data-columns-state", "confirmed");
    expect(document.querySelector("[data-columns-state]")).toHaveTextContent("same header as an earlier upload · mapping remembered");
    expect(document.querySelector("[data-mapping-editor]")).toBeNull();
    await waitFor(() => expect(screen.getByRole("button", { name: "Upload and analyze" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Upload and analyze" }));
    await waitFor(() => expect(uploadBoundOfflineAnalysis).toHaveBeenCalledTimes(2));
    expect(vi.mocked(uploadBoundOfflineAnalysis).mock.calls[1][1]).toEqual(MAPPED);
  });

  it("asks again when the header differs or the operator changes the remembered mapping", async () => {
    rememberMapping(await headerDigest(HEADERS), HEADERS, MAPPED);
    render(<PolicyOfflineTab policy="" mode="auto" openRule={vi.fn()} />);
    // the same columns in another order are another header
    await choose("dst,src,service,proto,rule_action,rule_uid,count\n198.51.100.8,192.0.2.8,443,tcp,Accept,UID-SYNTH-1,5\n");
    expect(document.querySelector("[data-columns-state]")).toHaveAttribute("data-columns-state", "open");
    expect(screen.getByRole("button", { name: "Upload and analyze" })).toBeDisabled();
    await choose(CP);
    expect(screen.getByRole("button", { name: "Upload and analyze" })).toBeEnabled();
    // the mapping can still be opened and changed; a changed mapping is confirmed again
    await waitFor(() => expect(screen.getByRole("button", { name: "Change mapping" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Change mapping" }));
    expect(screen.getByRole("table", { name: "CSV preview, first 20 rows" })).toBeInTheDocument();
    await pick(/Count/, "Not mapped");
    expect(screen.getByRole("button", { name: "Upload and analyze" })).toBeDisabled();
    expect(document.querySelector("[data-waiting-for]")).toHaveTextContent("Confirm the mapping.");
    expect(document.querySelector("[data-columns-state]")).toHaveTextContent("detected from the header · confirm below");
  });

  it("uses a remembered mapping only when it fits the file, and keeps a bounded number of them", async () => {
    const digest = await headerDigest(HEADERS);
    expect(rememberedMapping(digest, HEADERS)).toBeNull(); expect(rememberedMapping(null, HEADERS)).toBeNull(); expect(await headerDigest([])).toBeNull();
    rememberMapping(digest, HEADERS, MAPPED);
    expect(rememberedMapping(digest, HEADERS)).toEqual(MAPPED);
    // a stored position outside the file, a store that is not what this screen wrote, a mapping without a required column: nothing is used
    expect(rememberedMapping(digest, HEADERS.slice(0, 3))).toBeNull();
    window.localStorage.setItem("nx.ruleUsage.mappings", JSON.stringify({ [digest!]: { source: 0, destination: 1 } })); expect(rememberedMapping(digest, HEADERS)).toBeNull();
    window.localStorage.setItem("nx.ruleUsage.mappings", "not json"); expect(rememberedMapping(digest, HEADERS)).toBeNull();
    // a column name the file does not have is never remembered
    window.localStorage.clear(); rememberMapping(digest, HEADERS, { ...MAPPED, port: "no_such_column" }); expect(window.localStorage.length).toBe(0);
    for (let i = 0; i < 25; i++) rememberMapping(`digest-${i}`, HEADERS, MAPPED);
    const keys = Object.keys(JSON.parse(window.localStorage.getItem("nx.ruleUsage.mappings")!));
    expect(keys).toHaveLength(20); expect(keys[0]).toBe("digest-5"); expect(keys[19]).toBe("digest-24");
  });

  it("says when no row found a stored policy, and how to send the file to one policy instead", async () => {
    vi.mocked(uploadBoundOfflineAnalysis).mockResolvedValue({ ...bound, id: "", analyses: [], binding: { ...bound.binding, rows: { RULE_NOT_IN_ANY_SNAPSHOT: 1 }, flows: { RULE_NOT_IN_ANY_SNAPSHOT: 5 } } });
    render(<PolicyOfflineTab policy="" mode="auto" openRule={vi.fn()} />);
    await choose(CP);
    await pick(/Destination port/, "service");
    fireEvent.click(screen.getByLabelText(/I confirm the mapping/));
    await waitFor(() => expect(screen.getByRole("button", { name: "Upload and analyze" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Upload and analyze" }));
    const panel = await screen.findByRole("region", { name: "Where the uploaded rows went" });
    expect(panel).toHaveTextContent("no row was attributed to a stored policy");
    expect(within(panel).getByRole("note")).toHaveTextContent("send the file to one policy you choose");
    expect(screen.queryByRole("region", { name: "Whole policy result" })).toBeNull();
  });
});

describe("whole-policy result: shared toolbar and drawer (UI Design Language v2 pilots)", () => {
  it("filters through one toolbar with no Apply button, and shows the filter as a removable chip", () => {
    show();
    const toolbar = screen.getByRole("search", { name: "Rule filters" });
    expect(within(toolbar).queryByRole("button", { name: /apply/i })).toBeNull();
    fireEvent.click(within(toolbar).getByRole("button", { name: "With objects not seen" }));
    expect(bodyRows("Rules with traffic").map((r) => within(r).getAllByRole("cell")[1].textContent)).toEqual(["RULE-ALPHA"]);
    fireEvent.click(within(toolbar).getByRole("button", { name: "Remove filter Show: With objects not seen" }));
    expect(bodyRows("Rules with traffic").length).toBeGreaterThan(1);
  });

  it("opens a rule in a 720 px drawer addressed by the URL, and closing removes it from the URL", async () => {
    show();
    fireEvent.click(screen.getByRole("button", { name: "Objects of rule 12 RULE-ALPHA" }));
    const dialog = await screen.findByRole("dialog", { name: /Rule 12 · RULE-ALPHA/ });
    expect(dialog).toHaveAttribute("data-drawer-width", "720");
    expect(window.location.search).toContain("usage_rule=r1");
    fireEvent.keyDown(dialog, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: /Rule 12/ })).toBeNull());
    expect(window.location.search).not.toContain("usage_rule");
  });

  it("opens the rule named in the address on first render", async () => {
    window.history.replaceState(null, "", "/?usage_rule=r1");
    show();
    expect(await screen.findByRole("dialog", { name: /Rule 12 · RULE-ALPHA/ })).toBeInTheDocument();
  });
});
