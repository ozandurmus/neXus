import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { App, screenFromSearch } from "../src/App";
import { PolicyOfflineTab, ruleRefusalText } from "../src/product-modules/policy/PolicyOfflineTab";
import { formatStamp } from "../src/ui-kit/time";
import { NarrowingSuggestion, NOT_SEEN_WORDING, RuleUsageResult, UNOBSERVED_LISTS_WARNING, ruleUsageCsv } from "../src/product-modules/policy/RuleUsageResult";
import { RuleUsageScreen, ruleUsageModeFromUrl } from "../src/product-modules/policy/RuleUsageScreen";
import { activeLeafId, groupOfLeaf } from "../src/app-shell/navModel";
import { deleteOfflineAnalysis, getOfflineAnalysis, getPolicy, listOfflineAnalyses, listPolicies, uploadOfflineAnalysis,
  type OfflineAnalysisResult, type RuleObjectUsage } from "../src/auth/adminApi";

vi.mock("../src/auth/adminApi", async (original) => ({
  ...(await original<typeof import("../src/auth/adminApi")>()),
  deleteOfflineAnalysis: vi.fn(), getOfflineAnalysis: vi.fn(), listOfflineAnalyses: vi.fn(), uploadOfflineAnalysis: vi.fn(), getPolicy: vi.fn(), listPolicies: vi.fn(),
}));

/** Rule object usage (RULE_OBJECT_USAGE_CONTRACT.md, delivery step 1). Synthetic values only. */
const usage: RuleObjectUsage[] = [
  { dimension: "source", objectId: "g1", name: "GROUP-ALPHA", parentId: null, depth: 0, state: "USED", flowCount: 40, reason: null },
  { dimension: "source", objectId: "o1", name: "HOST-ALPHA", parentId: "g1", depth: 1, state: "USED", flowCount: 40, reason: null },
  { dimension: "source", objectId: "o2", name: "HOST-BRAVO", parentId: "g1", depth: 1, state: "NOT_SEEN", flowCount: 0, reason: null },
  { dimension: "source", objectId: "g2", name: "GROUP-BRAVO", parentId: null, depth: 0, state: "UNKNOWN", flowCount: 0, reason: "unresolved object" },
  { dimension: "destination", objectId: "o3", name: "NET-CHARLIE", parentId: null, depth: 0, state: "USED", flowCount: 40, reason: null },
  { dimension: "service", objectId: "s1", name: "any", parentId: null, depth: 0, state: "NOT_AUDITABLE", flowCount: 0, reason: "any" },
  { dimension: "service", objectId: "s2", name: "SVC-DELTA", parentId: null, depth: 0, state: "NOT_SEEN", flowCount: 0, reason: null },
];
const oneRule: OfflineAnalysisResult = {
  id: "a2", policyId: "p1", fileName: "FILE-BRAVO", uploader: "ACTOR-ALPHA", createdAt: "2026-11-13T09:00:00Z", periodStart: "2026-11-01T00:00:00Z", periodEnd: "2026-11-08T00:00:00Z",
  mode: "ONE_RULE", ruleId: "r1", otherRuleRows: 800, rowCount: 1200, invalidRows: 10, flowCount: 1190, attributedFlows: 40,
  agreementCount: 0, disagreementCount: 0, comparisonUnknownCount: 0, comparisonEnabled: false, comparisonNote: "", attributionNote: "Sample flows only.", limitations: "Policy intent only.",
  caution: "Verify before applying; sample may be incomplete.", parseStats: [{ statReason: "invalid IP address", count: 10 }], unknownStats: [{ statReason: "protocol unsupported", count: 50 }], verdictStats: [],
  rules: [{ ruleId: "r1", name: "RULE-ALPHA", number: 12, action: "allow", sectionName: "SECTION-ALPHA", flowCount: 40, firstTime: "", lastTime: "",
    distinctSources: 1, distinctDestinations: 1, distinctServices: 1, topObserved: [{ observedSource: "192.0.2.8", count: 40 }], zeroTraffic: "", severity: "LOW", memberStatus: "RESOLVED", unseenMembers: [],
    narrowing: { memberStatus: "RESOLVED", observedSource: ["192.0.2.8/32"], observedDestination: ["198.51.100.8/32"], observedService: ["tcp/443"], coveragePercent: 100, coveredFlows: 40, caution: "Verify before applying; sample may be incomplete." },
    objectUsage: usage }],
};
const wholePolicy: OfflineAnalysisResult = { ...oneRule, id: "a1", fileName: "FILE-ALPHA", mode: undefined, ruleId: undefined, otherRuleRows: undefined,
  rules: [{ ...oneRule.rules[0], objectUsage: undefined }] };
const policyPage = { metadata: {}, objects: [], page: 0, pageSize: 50, total: 2, sections: [{ id: "s1", name: "SECTION-ALPHA", source: "", parentRuleId: null, total: 2, rules: [
  { id: "r1", uuid: "u1", number: 12, name: "RULE-ALPHA" }, { id: "r2", uuid: "u2", number: 13, name: "RULE-BRAVO" }] }] };

beforeEach(() => {
  vi.mocked(listPolicies).mockResolvedValue({ policies: [{ id: "p1", name: "POLICY-ALPHA" }], devices: [] } as never);
  vi.mocked(listOfflineAnalyses).mockResolvedValue({ analyses: [oneRule, wholePolicy], canManage: true });
  vi.mocked(getOfflineAnalysis).mockImplementation(async (id) => (id === "a2" ? oneRule : wholePolicy));
  vi.mocked(uploadOfflineAnalysis).mockResolvedValue({ id: "a2" });
  vi.mocked(deleteOfflineAnalysis).mockResolvedValue({ deleted: true });
  vi.mocked(getPolicy).mockResolvedValue(policyPage as never);
});
afterEach(() => { vi.clearAllMocks(); vi.restoreAllMocks(); window.localStorage.clear(); window.history.replaceState(null, "", "/"); });

function csvFile() {
  const text = "src,dst,dstport,proto\n192.0.2.8,198.51.100.8,443,tcp\n";
  const f = new File([text], "synthetic.csv", { type: "text/csv" });
  vi.spyOn(f, "slice").mockReturnValue({ size: f.size, text: async () => text } as Blob); return f;
}
async function prepareUpload() {
  fireEvent.change(await screen.findByLabelText("SIEM CSV file"), { target: { files: [csvFile()] } });
  await waitFor(() => expect(screen.getByLabelText(/I confirm the mapping/)).toBeEnabled());
  fireEvent.click(screen.getByLabelText(/I confirm the mapping/));
}
async function openStored(name: RegExp) {
  fireEvent.mouseDown(await screen.findByLabelText("Stored analysis")); fireEvent.click(await screen.findByRole("option", { name }));
}
const rowOf = (name: string) => screen.getByText(name).closest("tr")!;

describe("Rule object usage: address and menu", () => {
  it.each([
    ["?screen=offline_analysis", "?mode=policy"],
    ["?screen=offline_analysis&policy_id=p1", "?policy_id=p1&mode=policy"],
    ["?screen=policy&tab=offline&policy_id=p1", "?policy_id=p1&mode=policy"],
    ["?screen=policy&tab=offline-analysis&policy_id=p1", "?policy_id=p1&mode=policy"],
  ])("%s lands on the screen with its parameters kept", (old, expectedSearch) => {
    expect(screenFromSearch(old)).toEqual({ screen: "rule_usage", preview: false });
    expect(window.location.pathname).toBe("/m/policy/rule-usage");
    expect(window.location.search).toBe(expectedSearch);
    expect(activeLeafId("rule_usage", old)).toBe("rule-usage");
  });

  it("lights Rule object usage, in Policy Manager, and nothing in Tools", () => {
    expect(activeLeafId("rule_usage", "?screen=rule_usage&mode=policy")).toBe("rule-usage");
    expect(groupOfLeaf("rule-usage")!.label).toBe("Policy Manager");
    render(<App search="?screen=offline_analysis" />);
    const lit = within(screen.getByRole("navigation", { name: "Primary" })).getAllByRole("link").filter((a) => a.getAttribute("aria-current") === "page");
    expect(lit.map((a) => a.textContent)).toEqual(["Rule object usage"]);
    expect(screen.queryByRole("link", { name: "Offline analysis" })).toBeNull();
  });
});

describe("Rule object usage: mode switch", () => {
  it("lets the file decide unless the address names a mode, and writes a chosen mode to the address", async () => {
    expect(ruleUsageModeFromUrl(null)).toBe("auto"); expect(ruleUsageModeFromUrl("policy")).toBe("policy"); expect(ruleUsageModeFromUrl("rule")).toBe("rule"); expect(ruleUsageModeFromUrl("nonsense")).toBe("auto");
    window.history.replaceState(null, "", "/?screen=rule_usage&mode=rule&policy_id=p1");
    render(<RuleUsageScreen />);
    expect(screen.getByRole("heading", { name: "Rule object usage" })).toBeInTheDocument();
    const modes = await screen.findByRole("group", { name: "Analysis mode" });
    expect(within(modes).getByRole("button", { name: "One rule" })).toHaveAttribute("aria-pressed", "true");
    expect(await screen.findByRole("combobox", { name: /Rule/ })).toBeInTheDocument();
    fireEvent.click(within(modes).getByRole("button", { name: "Whole policy" }));
    expect(within(modes).getByRole("button", { name: "Whole policy" })).toHaveAttribute("aria-pressed", "true");
    expect(window.location.search).toContain("mode=policy");
    expect(screen.queryByRole("combobox", { name: /Rule/ })).toBeNull();
    expect(screen.getByRole("region", { name: "Whole policy analysis" })).toBeInTheDocument();
  });

  it("opens with the upload line alone: no mode switch and no policy to choose before a file is there", async () => {
    window.history.replaceState(null, "", "/?screen=rule_usage");
    render(<RuleUsageScreen />);
    const upload = await screen.findByRole("group", { name: "New analysis" });
    expect(within(upload).getByLabelText("SIEM CSV file")).toBeInTheDocument();
    expect(within(upload).getByRole("button", { name: "Upload and analyze" })).toBeDisabled();
    expect(screen.queryByRole("group", { name: "Analysis mode" })).toBeNull();
    expect(within(upload).queryByRole("combobox", { name: /Policy snapshot/ })).toBeNull();
    // the policy is asked for only where stored analyses are read
    expect(within(screen.getByRole("group", { name: "Stored analyses" })).getByRole("combobox", { name: /Policy snapshot/ })).toBeInTheDocument();
    expect(listOfflineAnalyses).not.toHaveBeenCalled();
  });

  it("a file without a rule column is a One rule analysis and asks for the policy inside the upload", async () => {
    window.history.replaceState(null, "", "/?screen=rule_usage");
    render(<RuleUsageScreen />);
    fireEvent.change(await screen.findByLabelText("SIEM CSV file"), { target: { files: [csvFile()] } });
    const upload = screen.getByRole("group", { name: "New analysis" });
    const modes = await within(upload).findByRole("group", { name: "Analysis mode" });
    expect(within(modes).getByRole("button", { name: "One rule" })).toHaveAttribute("aria-pressed", "true");
    expect(within(upload).getByRole("combobox", { name: /Policy snapshot/ })).toBeInTheDocument();
    expect(within(upload).getByText(/This file has no rule column/)).toBeInTheDocument();
    expect(window.location.search).not.toContain("mode=");
  });

  it("an old address opens Whole policy, and a whole-policy upload sends the columns alone", async () => {
    window.history.replaceState(null, "", "/?screen=rule_usage&mode=policy&policy_id=p1");
    render(<RuleUsageScreen />);
    await prepareUpload();
    await waitFor(() => expect(screen.getByRole("button", { name: "Upload and analyze" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Upload and analyze" }));
    await waitFor(() => expect(uploadOfflineAnalysis).toHaveBeenCalledWith("p1", expect.any(File), { source: "src", destination: "dst", port: "dstport", protocol: "proto" }));
    expect(getPolicy).not.toHaveBeenCalled();
  });
});

describe("Rule object usage: the policy snapshot picker names the gateway", () => {
  it("tells two ASA policies of the same name apart and keeps a Check Point name plain", async () => {
    vi.mocked(listPolicies).mockResolvedValue({ policies: [
      { id: "pa1", name: "ASA access rules", vendor: "ASA", sourceName: "FW-BRAVO-02", containerName: "single" },
      { id: "pa2", name: "ASA access rules", vendor: "ASA", sourceName: "FW-BRAVO-03", containerName: "single" },
      { id: "pc1", name: "POLICY-ALPHA", vendor: "CP" }], devices: [] } as never);
    render(<RuleUsageScreen />);
    fireEvent.mouseDown(await screen.findByRole("combobox", { name: /Policy snapshot/ }));
    // The first option clears the choice: an upload with a rule column needs none (ROU ledger amendment D17).
    const labels = (await screen.findAllByRole("option")).map((o) => o.textContent).filter((l) => l !== "No policy chosen");
    expect(labels).toEqual(["ASA access rules · FW-BRAVO-02", "ASA access rules · FW-BRAVO-03", "POLICY-ALPHA"]);
    expect(new Set(labels).size).toBe(3);
    fireEvent.click(screen.getByRole("option", { name: "ASA access rules · FW-BRAVO-03" }));
    expect(window.location.search).toContain("policy_id=pa2");
  });
});

describe("Rule object usage: the rule of a One rule upload", () => {
  it("needs a rule, lists the snapshot's rules by number, name and section, and sends the picked rule as ruleId in the mapping", async () => {
    render(<PolicyOfflineTab policy="p1" mode="rule" openRule={vi.fn()} />);
    await prepareUpload();
    expect(screen.getByRole("button", { name: "Upload and analyze" })).toBeDisabled();
    const picker = screen.getByRole("combobox", { name: /Rule/ });
    fireEvent.change(picker, { target: { value: "ALPHA" } });
    await waitFor(() => expect(getPolicy).toHaveBeenLastCalledWith("p1", 0, "ALPHA"));
    const option = await screen.findByRole("option", { name: /12 · RULE-ALPHA/ });
    expect(option).toHaveTextContent("Section SECTION-ALPHA");
    fireEvent.click(option);
    expect(document.querySelector("[data-rule-choice]")).toHaveAttribute("data-rule-choice", "picked");
    expect(document.querySelector("[data-rule-choice]")).toHaveTextContent("Chosen: rule 12 · RULE-ALPHA · section SECTION-ALPHA.");
    fireEvent.click(screen.getByRole("button", { name: "Upload and analyze" }));
    await waitFor(() => expect(uploadOfflineAnalysis).toHaveBeenCalledWith("p1", expect.any(File), { source: "src", destination: "dst", port: "dstport", protocol: "proto", ruleId: "r1" }));
    expect(await screen.findByRole("region", { name: "Rule object usage result" })).toBeInTheDocument();
  });

  it("sends a pasted rule UID / id as it was typed, trimmed and nothing else", async () => {
    render(<PolicyOfflineTab policy="p1" mode="rule" openRule={vi.fn()} />);
    await prepareUpload();
    fireEvent.change(screen.getByRole("combobox", { name: /Rule/ }), { target: { value: "  UID-0007  " } });
    expect(document.querySelector("[data-rule-choice]")).toHaveAttribute("data-rule-choice", "pasted");
    expect(document.querySelector("[data-rule-choice]")).toHaveTextContent("must match exactly one rule");
    await waitFor(() => expect(screen.getByRole("button", { name: "Upload and analyze" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Upload and analyze" }));
    await waitFor(() => expect(uploadOfflineAnalysis).toHaveBeenCalledWith("p1", expect.any(File), expect.objectContaining({ ruleId: "UID-0007" })));
  });

  it.each([
    ["RULE_NOT_FOUND", "The rule was not found in this policy snapshot."],
    ["RULE_AMBIGUOUS: 2 rules", "matches more than one rule of this snapshot"],
  ])("says %s in plain words and shows no result", async (code, words) => {
    vi.mocked(uploadOfflineAnalysis).mockRejectedValue({ status: 400, body: { error: code } });
    render(<PolicyOfflineTab policy="p1" mode="rule" openRule={vi.fn()} />);
    await prepareUpload();
    fireEvent.change(screen.getByRole("combobox", { name: /Rule/ }), { target: { value: "UID-0007" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Upload and analyze" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Upload and analyze" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(words); expect(alert).toHaveTextContent("Nothing was analysed."); expect(alert).not.toHaveTextContent("Upload rejected");
    expect(screen.queryByRole("region", { name: "Rule object usage result" })).toBeNull();
    expect(ruleRefusalText("CSV_ROW_LIMIT: maximum 2000000 rows")).toBeNull(); expect(ruleRefusalText(undefined)).toBeNull();
  });

  it("gives a role that cannot upload no rule picker, only the stored results", async () => {
    vi.mocked(listOfflineAnalyses).mockResolvedValue({ analyses: [oneRule], canManage: false });
    render(<PolicyOfflineTab policy="p1" mode="rule" openRule={vi.fn()} />);
    expect(await screen.findByRole("group", { name: "SIEM CSV upload" })).toHaveTextContent("Role: not permitted");
    expect(screen.queryByRole("combobox", { name: /Rule/ })).toBeNull();
    await openStored(/FILE-BRAVO/);
    const result = await screen.findByRole("region", { name: "Rule object usage result" });
    expect(within(result).queryByRole("button", { name: "Delete stored analysis" })).toBeNull();
    expect(within(result).getByRole("button", { name: "Export object list CSV" })).toBeEnabled();
  });
});

describe("Rule object usage: the one-rule result", () => {
  const show = (result = oneRule, openRule = vi.fn()) => render(<RuleUsageResult result={result} openRule={openRule} onExport={vi.fn()} />);

  it("names the rule, the period and what the file held", () => {
    const openRule = vi.fn(); show(oneRule, openRule);
    expect(screen.getByRole("heading", { name: "Rule 12 · RULE-ALPHA" })).toBeInTheDocument();
    expect(document.querySelector('[data-fact="rule-header"]')).toHaveTextContent("Section SECTION-ALPHA · Action allow");
    expect(document.querySelector('[data-fact="period"]')).toHaveTextContent("2026-11-01T00:00:00Z – 2026-11-08T00:00:00Z");
    const fact = (name: string) => document.querySelector(`[data-fact="${name}"] dd`)!.textContent;
    expect([fact("rows-read"), fact("attributed"), fact("set-aside"), fact("unknown"), fact("invalid")]).toEqual(["1,200", "40", "800", "50", "10"]);
    // reasons are sentences, each with its count
    expect(document.querySelector('[data-reason="protocol unsupported"]')).toHaveTextContent("Protocols other than TCP and UDP are not analysed. 50");
    expect(document.querySelector('[data-reason="invalid IP address"]')).toHaveTextContent("The source or destination is not an IP address. 10");
    fireEvent.click(screen.getByRole("button", { name: "Open rule in Policy" })); expect(openRule).toHaveBeenCalledWith("r1");
  });

  it("says how many set-aside rows the lookup engine would give to this rule, and why those objects read UNKNOWN (ROU-10)", () => {
    const reason = "the log gives 4 rows to another rule while the lookup engine decides this rule";
    const withOwn: OfflineAnalysisResult = { ...oneRule, otherRuleRowsEngineThisRule: 4,
      rules: [{ ...oneRule.rules[0], objectUsage: [{ dimension: "source", objectId: "h2", name: "HOST-BRAVO", parentId: null, depth: 0, state: "UNKNOWN", flowCount: 0, reason }] }] };
    show(withOwn);
    expect(document.querySelector('[data-fact="set-aside"] dd')).toHaveTextContent("800");
    expect(document.querySelector('[data-fact="set-aside-engine-own"]')).toHaveTextContent("of which 4 the lookup engine would give to this rule");
    expect(rowOf("HOST-BRAVO")).toHaveAttribute("data-state", "UNKNOWN"); expect(rowOf("HOST-BRAVO")).not.toHaveTextContent("Not seen");
    expect(rowOf("HOST-BRAVO")).toHaveTextContent("The log gives 4 rows to another rule while the lookup engine decides this rule");
  });

  it("adds no such sentence when the engine would give none of the set-aside rows to this rule", () => {
    show(oneRule);
    expect(document.querySelector('[data-fact="set-aside-engine-own"]')).toBeNull();
  });

  it("gives every object one state with its flow count, and NOT_AUDITABLE and UNKNOWN always their reason", () => {
    show();
    expect(within(screen.getByRole("table", { name: "Source objects" })).getAllByRole("row")).toHaveLength(5);
    expect(rowOf("HOST-ALPHA")).toHaveAttribute("data-state", "USED"); expect(rowOf("HOST-ALPHA")).toHaveTextContent("Used"); expect(rowOf("HOST-ALPHA")).toHaveTextContent("40");
    expect(rowOf("HOST-BRAVO")).toHaveAttribute("data-state", "NOT_SEEN"); expect(rowOf("HOST-BRAVO")).toHaveTextContent("Not seen");
    expect(rowOf("GROUP-BRAVO")).toHaveTextContent("UNKNOWN"); expect(rowOf("GROUP-BRAVO")).toHaveTextContent("The object is not in the stored policy snapshot"); expect(rowOf("GROUP-BRAVO")).not.toHaveTextContent("Not seen");
    const anyRow = document.querySelector<HTMLElement>('tr[data-object="s1"]')!;
    expect(anyRow).toHaveTextContent("Not auditable"); expect(within(anyRow).getAllByRole("cell")[4]).toHaveTextContent("The cell is Any");
    // every state is explained in one line beside the lists
    const legend = screen.getByLabelText("What the states mean");
    for (const state of ["USED", "NOT_SEEN", "NOT_AUDITABLE", "UNKNOWN"]) expect(legend.querySelector(`[data-legend="${state}"] dd`)!.textContent!.length).toBeGreaterThan(20);
    // a reason the server left out is said, never left blank
    const { unmount } = show({ ...oneRule, rules: [{ ...oneRule.rules[0], objectUsage: [{ ...usage[3], name: "GROUP-ECHO", reason: null }] }] });
    expect(rowOf("GROUP-ECHO")).toHaveTextContent("No reason was given by the server.");
    unmount();
  });

  it.each([[true, true], [false, false], [undefined, true]])("warns about the narrowing lists for flag %s: %s", (flag, shown) => {
    const rule = oneRule.rules[0];
    render(<NarrowingSuggestion rule={{ ...rule, narrowing: { ...rule.narrowing, mayAllowUnobserved: flag } }} />);
    expect(screen.queryByText(UNOBSERVED_LISTS_WARNING) !== null).toBe(shown);
  });

  it("summarises the not seen members per dimension, with today's narrowing suggestion", () => {
    show();
    const summary = screen.getByRole("region", { name: "Tightening summary" });
    expect(within(summary).getByText(/Not seen in the uploaded period: source 1 · destination 0 · service 1\./)).toBeInTheDocument();
    expect(document.querySelector('[data-fact="not-judged"]')).toHaveTextContent("2 objects could not be judged");
    expect(within(summary).getByRole("table", { name: "Narrowing for rule 12" })).toHaveTextContent("192.0.2.8/32");
    expect(screen.getByText(/Source · 4 objects · 1 not seen/)).toBeInTheDocument();
  });

  it("filters to Not seen only, keeping the group that holds an unseen member, and back to All", () => {
    show();
    const filter = screen.getByRole("group", { name: "Objects shown" });
    expect(within(filter).getByRole("button", { name: "All" })).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(within(filter).getByRole("button", { name: "Not seen only" }));
    expect(screen.queryByText("HOST-ALPHA")).toBeNull(); expect(screen.queryByText("GROUP-BRAVO")).toBeNull(); expect(document.querySelector('tr[data-object="s1"]')).toBeNull();
    expect(screen.getByText("HOST-BRAVO")).toBeInTheDocument(); expect(screen.getByText("GROUP-ALPHA")).toBeInTheDocument(); expect(screen.getByText("SVC-DELTA")).toBeInTheDocument();
    expect(screen.getByText("No destination object is marked not seen.")).toBeInTheDocument();
    fireEvent.click(within(filter).getByRole("button", { name: "All" }));
    expect(screen.getByText("HOST-ALPHA")).toBeInTheDocument();
  });

  it("collapses and expands a group", () => {
    show();
    fireEvent.click(screen.getByRole("button", { name: "Collapse GROUP-ALPHA" }));
    expect(screen.queryByText("HOST-ALPHA")).toBeNull(); expect(screen.queryByText("HOST-BRAVO")).toBeNull(); expect(screen.getByText("GROUP-BRAVO")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Expand GROUP-ALPHA" }));
    expect(screen.getByText("HOST-BRAVO")).toBeInTheDocument();
  });

  it("carries the fixed wording on every result, whatever it holds", () => {
    expect(NOT_SEEN_WORDING).toBe("Not seen in the uploaded period. This is not proof that the object is unused: the export covers only what was logged in that period.");
    const variants: OfflineAnalysisResult[] = [oneRule, { ...oneRule, rules: [{ ...oneRule.rules[0], objectUsage: [] }] },
      { ...oneRule, rules: [{ ...oneRule.rules[0], objectUsage: usage.filter((u) => u.state === "USED"), narrowing: {} }] }];
    for (const variant of variants) {
      const { unmount } = show(variant);
      expect(document.querySelector('[data-wording="not-seen"]')).toHaveTextContent(NOT_SEEN_WORDING);
      unmount();
    }
    show(variants[2]);
    expect(screen.getByText("No object of this rule is marked not seen in the uploaded period.")).toBeInTheDocument();
  });

  it("says so when a stored one-rule analysis holds no rule entry, and never invents one", () => {
    show({ ...oneRule, rules: [] });
    expect(screen.getByRole("alert")).toHaveTextContent("holds no result for it");
  });

  it("exports the object list from the aggregates alone, formula-safe, the wording on each not seen row", () => {
    const csv = ruleUsageCsv({ ...oneRule, rules: [{ ...oneRule.rules[0], objectUsage: [...usage, { ...usage[1], name: "=synthetic-formula" }] }] });
    const lines = csv.split("\r\n");
    expect(lines[0]).toBe('"Rule number","Rule name","Period start","Period end","Dimension","Object","Object id","Parent id","Depth","State","Flows","First seen","Last seen","Reason","Note",'
      + '"Rows read","Flows attributed to this rule","Rows set aside for other rules","Set aside rows the lookup engine would give this rule","Unknown flows","Invalid rows","Snapshot collected","Logging coverage"');
    expect(lines).toHaveLength(9);
    expect(lines[3]).toBe(`"12","RULE-ALPHA","2026-11-01T00:00:00Z","2026-11-08T00:00:00Z","source","HOST-BRAVO","o2","g1","1","NOT_SEEN","0","","","","${NOT_SEEN_WORDING}","1200","40","800","","50","10","UNKNOWN","UNKNOWN: the export does not say"`);
    expect(lines[4]).toContain('"UNKNOWN","","","","unresolved object",""');
    expect(csv).toContain("'=synthetic-formula");
    // nothing but the object list: no observed value of the sample leaves in this file
    expect(csv).not.toContain("192.0.2.8");
  });
});

describe("Rule object usage: first and last seen, and the log coverage", () => {
  const T1 = "2026-11-02T08:15:00Z", T2 = "2026-11-05T17:40:00Z";
  const withUsage = (objectUsage: RuleObjectUsage[]): OfflineAnalysisResult => ({ ...oneRule, rules: [{ ...oneRule.rules[0], objectUsage }] });
  const timed: RuleObjectUsage[] = usage.map((u) => u.state === "USED" ? { ...u, firstSeen: T1, lastSeen: T2 } : u);
  const seen = (row: Element) => row.querySelector('[data-cell="seen"]')!.textContent;
  const show = (result: OfflineAnalysisResult) => render(<RuleUsageResult result={result} openRule={vi.fn()} onExport={vi.fn()} />);

  it("shows first -> last, in the screen's time format, for a USED object, a group and its members each their own", () => {
    show(withUsage([{ ...usage[0], firstSeen: T1, lastSeen: T2 }, { ...usage[1], firstSeen: "2026-11-03T01:00:00Z", lastSeen: "2026-11-04T02:00:00Z" }, usage[2]]));
    expect(seen(rowOf("GROUP-ALPHA"))).toBe(`${formatStamp(T1)} -> ${formatStamp(T2)}`);
    expect(seen(rowOf("HOST-ALPHA"))).toBe(`${formatStamp("2026-11-03T01:00:00Z")} -> ${formatStamp("2026-11-04T02:00:00Z")}`);
    expect(seen(rowOf("GROUP-ALPHA"))).not.toBe(seen(rowOf("HOST-ALPHA")));
  });

  it("says no time in the file for a USED object without the keys, and a dash for the other states", () => {
    show(withUsage(usage));
    expect(seen(rowOf("HOST-ALPHA"))).toBe("no time in the file");
    expect(seen(rowOf("HOST-BRAVO"))).toBe("-");
    expect(seen(rowOf("GROUP-BRAVO"))).toBe("-");
    expect(seen(document.querySelector('tr[data-object="s1"]')!)).toBe("-");
  });

  it("shows an unparsable value as received with UNKNOWN, and treats one key alone as absent", () => {
    show(withUsage([{ ...usage[0], firstSeen: "not-a-time", lastSeen: T2 }, { ...usage[1], firstSeen: T1 }, { ...usage[2], state: "USED", firstSeen: null, lastSeen: T2 }]));
    expect(seen(rowOf("GROUP-ALPHA"))).toBe(`not-a-time UNKNOWN -> ${formatStamp(T2)}`);
    expect(seen(rowOf("HOST-ALPHA"))).toBe("no time in the file");
    expect(seen(rowOf("HOST-BRAVO"))).toBe("no time in the file");
  });

  it("never shows a time on a state that is not USED, even if the server sent one", () => {
    show(withUsage([{ ...usage[2], firstSeen: T1, lastSeen: T2 }]));
    expect(seen(rowOf("HOST-BRAVO"))).toBe("-");
  });

  it("states that log coverage is UNKNOWN on every result, with times or without", () => {
    for (const variant of [withUsage(timed), withUsage(usage), withUsage([]), { ...oneRule, periodStart: "", periodEnd: "" }]) {
      const { unmount } = show(variant);
      expect(document.querySelector('[data-fact="log-coverage"]')).toHaveTextContent("Whether logging covered the whole period is UNKNOWN: the export does not say.");
      unmount();
    }
  });

  it("exports First seen and Last seen after Flows, values only for entries that carry them, and guards a formula", () => {
    const csv = ruleUsageCsv(withUsage([{ ...usage[0], firstSeen: T1, lastSeen: T2 }, usage[1], usage[2], { ...usage[4], firstSeen: "=synthetic-formula", lastSeen: T2 }, { ...usage[3], firstSeen: T1 }]));
    const lines = csv.split("\r\n");
    expect(lines[0]).toContain('"State","Flows","First seen","Last seen","Reason","Note"');
    expect(lines[1]).toContain(`"USED","40","${T1}","${T2}","",""`);
    expect(lines[2]).toContain('"USED","40","","","",""');
    expect(lines[3]).toContain('"NOT_SEEN","0","","","",');
    expect(lines[4]).toContain(`"USED","40","'=synthetic-formula","${T2}"`);
    expect(lines[5]).toContain('"UNKNOWN","","","","unresolved object"');
  });

  it("renders an older stored analysis without any of the keys, and the export of it", () => {
    show(withUsage(usage));
    expect(screen.getByRole("region", { name: "Rule object usage result" })).toBeInTheDocument();
    expect(ruleUsageCsv(withUsage(usage)).split("\r\n")).toHaveLength(8);
  });
});

describe("Rule object usage: stored analyses of both modes", () => {
  it("shows each stored analysis in the view of its own mode, and says so when the switch is on the other", async () => {
    render(<PolicyOfflineTab policy="p1" mode="rule" openRule={vi.fn()} />);
    await openStored(/FILE-ALPHA/);
    expect(await screen.findByRole("region", { name: "Whole policy result" })).toBeInTheDocument();
    expect(screen.getByRole("note")).toHaveTextContent("This stored analysis is a Whole policy analysis");
    expect(screen.queryByRole("region", { name: "Rule object usage result" })).toBeNull();
    await openStored(/FILE-BRAVO.*One rule/);
    expect(await screen.findByRole("region", { name: "Rule object usage result" })).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "Whole policy result" })).toBeNull(); expect(screen.queryByRole("note")).toBeNull();
    await waitFor(() => expect(screen.getByRole("button", { name: "Delete stored analysis" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Delete stored analysis" }));
    await waitFor(() => expect(deleteOfflineAnalysis).toHaveBeenCalledWith("a2"));
  });
});
