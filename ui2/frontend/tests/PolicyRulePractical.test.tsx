import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyRuleTightening } from "../src/product-modules/policy/PolicyRuleTightening";
import { readLevels, readPractical, type Finding, type Level, type Practical } from "../src/product-modules/policy/PolicyRulePractical";
import type { RuleTighteningResult } from "../src/auth/adminApi";
import { downloadText } from "../src/ui-kit/csv";

vi.mock("../src/ui-kit/csv", async (original) => ({ ...(await original<typeof import("../src/ui-kit/csv")>()), downloadText: vi.fn() }));

const line = (position: number, source: string, flowCount: number, daysSeen: number) =>
  ({ position, source: [source], destination: ["198.51.100.10"], service: ["tcp/443"], distinctFlows: 1, flowCount, daysSeen, firstSeen: "", lastSeen: "" });
const finding = (kind: string, over: Partial<Finding> = {}): Finding => ({ id: kind, kind, applied: true, effect: "LEFT_OUT", values: ["203.0.113.5"],
  valuesTotal: 1, distinctFlows: 1, flowCount: 12, daysSeen: 1, firstSeen: "", lastSeen: "", ...over });
const NETWORK = finding("CHANGING_ADDRESSES", { id: "CHANGING_ADDRESSES:203.0.113.0/24", effect: "NETWORK", network: "203.0.113.0/24",
  networkName: "NET-TANGO", networkAddresses: 256, values: Array.from({ length: 8 }, (_v, i) => `203.0.113.${i + 1}`), valuesTotal: 8 });
const practical = (over: Partial<Practical> = {}): Practical => ({
  findings: [finding("PORT_SWEEP"), NETWORK, finding("SOMETHING_NEW")],
  rules: [{ ...line(1, "192.0.2.10", 1500, 9), unobservedCombinations: "1200" }], rulesExact: 3, rulesPractical: 1,
  coveredFlows: 3, coveredCount: 1600, leftOutFlows: 2, leftOutCount: 24, unobservedCombinations: "1200",
  replay: { learnedDays: 62, replayedDays: 32, replayedCount: 700000, exactCut: 669621, practicalCut: 44501 }, reasons: [], ...over });
const answer = (over: Partial<RuleTighteningResult> = {}): RuleTighteningResult => ({
  status: "PROVISIONAL_RECOMMENDATION", reasons: [], ruleId: "r1", limitations: [], distinctFlows: 3,
  proposedRules: [line(1, "192.0.2.1", 5, 1), line(2, "192.0.2.2", 3000, 4), line(3, "192.0.2.3", 40, 0)],
  combinationsBefore: "100", combinationsAfter: "3", canSendToCleanup: true, resultSha256: "a".repeat(64), practical: practical(), ...over });

const level = (id: string, over: Partial<Level> = {}): Level => ({ id, rules: [{ ...line(1, "192.0.2.20", 700, 3), unobservedCombinations: "0" }],
  ruleCount: 1, unobservedCombinations: "0", coveredFlows: 3, coveredCount: 1600, leftOutFlows: 2, leftOutCount: 24,
  replay: { learnedDays: 62, replayedDays: 32, replayedCount: 700000, cut: 669000 }, reasons: [], ...over });
const LEVELS = [level("EXACT_CLEAN"), level("FEWEST", { unobservedCombinations: "4500",
  rules: [{ ...line(1, "198.51.100.0/24", 1600, 9), unobservedCombinations: "4500" }] })];
const choices = () => within(screen.getByRole("group", { name: "Which proposal" })).getAllByRole("button").map(b => b.textContent);

type Sent = { url: string; mapping: Record<string, string>; file: File };
function mount(...replies: RuleTighteningResult[]) {
  const sent: Sent[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    if (String(url).includes("/offline-analyses?")) return new Response(JSON.stringify({ analyses: [], canManage: true }), { status: 200 });
    if (!(init?.body instanceof FormData)) return new Response("{}", { status: 200 });
    sent.push({ url: String(url), mapping: JSON.parse(String(init.body.get("mapping"))), file: init.body.get("file") as File });
    if (String(url).endsWith("/cleanup-run")) return new Response(JSON.stringify({ cleanupRun: { runId: "run-1" } }), { status: 201 });
    return new Response(JSON.stringify(replies.length > 1 ? replies.shift() : replies[0]), { status: 200 });
  }));
  render(<ThemeProvider theme={m3Theme}><PolicyRuleTightening policy="p1" ruleId="r1" /></ThemeProvider>);
  return sent;
}
async function analyse(header = "src,dst,dport,proto,rule,time") {
  fireEvent.click(await screen.findByRole("button", { name: "Narrow this rule from a log" }));
  const text = `${header}\n192.0.2.10,198.51.100.10,443,tcp,r1,2026-10-01T10:00:00Z\n`;
  const file = new File([text], "log.csv", { type: "text/csv" });
  vi.spyOn(file, "slice").mockReturnValue({ size: file.size, text: async () => text } as Blob);
  fireEvent.change(screen.getByLabelText("Traffic log CSV file"), { target: { files: [file] } });
  const confirm = await screen.findByRole("checkbox", { name: "I confirm the columns" });
  await waitFor(() => expect(confirm).toBeEnabled());
  fireEvent.click(confirm);
  await waitFor(() => expect(screen.getByRole("button", { name: "Find narrower rules" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Find narrower rules" }));
  await screen.findByRole("region", { name: "Narrower rules" });
}
const region = () => screen.getByRole("region", { name: "Narrower rules" }).textContent ?? "";
const rows = () => within(screen.getByRole("table", { name: "Proposed rules" })).getAllByRole("row").slice(1);
const view = (name: RegExp) => screen.getByRole("button", { name });
const pressed = (name: RegExp) => view(name).getAttribute("aria-pressed");
const csv = () => vi.mocked(downloadText).mock.calls[vi.mocked(downloadText).mock.calls.length - 1];
afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); vi.mocked(downloadText).mockClear(); });

describe("Practical proposal", () => {
  it("asks for it, shows it first and offers no send for it", async () => {
    const sent = mount(answer());
    await analyse();
    expect(sent[0].mapping.practical).toBe("true");
    expect(sent[0].mapping).not.toHaveProperty("practicalOff");
    expect(pressed(/^Practical \(1 rule\)/)).toBe("true");
    expect(pressed(/^Exact \(3 rules\)/)).toBe("false");
    expect(region()).toContain("May open traffic that was not seen.");
    expect(region()).toContain("Only what the log shows. Breaks when an address changes.");
    expect(region()).toContain("Practical rules are exported as CSV for now; only exact rules can be sent to approval.");
    expect(screen.queryByRole("button", { name: "Send to approval" })).toBeNull();
    expect(rows()[0].textContent).toContain("1,500");
    expect(rows()[0].textContent).toContain("1,200");
    expect(region()).toContain("Tried on the last 32 days with rules from the first 62: exact would cut 669,621 connections, practical 44,501.");
    expect(region()).toContain("leaves out 2");
  });

  it("starts with the exact rules when the practical ones are none, and says why", async () => {
    mount(answer({ practical: practical({ rules: [], rulesPractical: 0, reasons: ["RULE_EXPANSION_LIMIT_EXCEEDED"], replay: null }) }));
    await analyse();
    expect(pressed(/^Exact/)).toBe("true");
    expect(screen.getByRole("button", { name: "Send to approval" })).toBeTruthy();
    fireEvent.click(view(/^Practical/));
    expect(region()).toContain("than the limit allows");
    expect(region()).not.toContain("Tried on the last");
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("names each finding, keeps long values behind a button and shows an unknown kind as it is", async () => {
    mount(answer());
    await analyse();
    const list = screen.getByRole("list", { name: "What was changed" });
    expect(list.textContent).toContain("Looks like a port scan, left out");
    expect(list.textContent).toContain("Confirm with the owner.");
    expect(list.textContent).toContain("203.0.113.0/24 · NET-TANGO · 8 addresses seen, 256 in the network");
    expect(list.textContent).not.toContain("203.0.113.8");
    fireEvent.click(within(list).getByRole("button", { name: /^Show all 8/ }));
    expect(list.textContent).toContain("203.0.113.8");
    expect(screen.getByRole("switch", { name: "SOMETHING_NEW" })).toBeChecked();
  });

  it("sends the switched-off findings with the same file and keeps the view and the switches", async () => {
    const off = practical();
    off.findings = [finding("PORT_SWEEP", { applied: false }), NETWORK, finding("SOMETHING_NEW", { applied: false })];
    const sent = mount(answer(), answer({ practical: off }), answer());
    await analyse();
    const apply = () => screen.getByRole("button", { name: "Apply changes" });
    expect(apply()).toBeDisabled();
    fireEvent.click(screen.getByRole("switch", { name: "Looks like a port scan, left out" }));
    fireEvent.click(screen.getByRole("switch", { name: "SOMETHING_NEW" }));
    await waitFor(() => expect(apply()).toBeEnabled());
    fireEvent.click(apply());
    await waitFor(() => expect(sent).toHaveLength(2));
    expect(sent[1].mapping).toMatchObject({ practical: "true", practicalOff: "PORT_SWEEP,SOMETHING_NEW", ruleId: "r1" });
    expect(sent[1].file.name).toBe("log.csv");
    await waitFor(() => expect(screen.getByRole("switch", { name: "SOMETHING_NEW" })).not.toBeChecked());
    expect(pressed(/^Practical/)).toBe("true");
    expect(apply()).toBeDisabled();
    fireEvent.click(screen.getByRole("switch", { name: "SOMETHING_NEW" }));
    await waitFor(() => expect(apply()).toBeEnabled());
    fireEvent.click(apply());
    await waitFor(() => expect(sent).toHaveLength(3));
    expect(sent[2].mapping.practicalOff).toBe("PORT_SWEEP");
  });

  it("asks per scanning source and sends its own id when switched off", async () => {
    const scan = (source: string, over: Partial<Finding> = {}) => finding("SCANNING_SOURCE", { id: `SCANNING_SOURCE:${source}`, values: [source],
      scanDay: "2026-10-01", scanDestinations: 63, scanPorts: 2, ...over });
    const found = practical({ findings: [scan("192.0.2.7"), scan("192.0.2.8", { scanDestinations: 1, scanPorts: 80 })] });
    const sent = mount(answer({ practical: found }), answer({ practical: found }));
    await analyse();
    const list = screen.getByRole("list", { name: "What was changed" });
    expect(list.textContent).toContain("Looks like a scan: many servers or ports in one day");
    expect(list.textContent).toContain("192.0.2.7: on 2026-10-01 reached 63 servers on 2 ports. Give these accesses?");
    expect(list.textContent).toContain("192.0.2.8: on 2026-10-01 reached 1 server on 80 ports. Give these accesses?");
    expect(list.textContent).toContain("Switch off: these accesses are given.");
    expect(list.textContent).toContain("Confirm with the owner.");
    const toggle = screen.getByRole("switch", { name: "Leave out the scan accesses of 192.0.2.7" });
    expect(toggle).toBeChecked();
    fireEvent.click(toggle);
    await waitFor(() => expect(screen.getByRole("button", { name: "Apply changes" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Apply changes" }));
    await waitFor(() => expect(sent).toHaveLength(2));
    expect(sent[1].mapping.practicalOff).toBe("SCANNING_SOURCE:192.0.2.7");
  });

  it("sorts by times seen while ticks, numbers and the sent positions stay with their rule", async () => {
    const sent = mount(answer());
    await analyse();
    fireEvent.click(view(/^Exact/));
    fireEvent.click(screen.getByRole("checkbox", { name: "Send rule 2" }));
    fireEvent.click(screen.getByRole("button", { name: "Log rows" }));
    expect(rows().map(r => within(r).getByRole("checkbox").getAttribute("aria-label"))).toEqual(["Send rule 2", "Send rule 3", "Send rule 1"]);
    expect(screen.getByRole("checkbox", { name: "Send rule 2" })).not.toBeChecked();
    expect(rows()[2].textContent).toContain("Seen on one day");
    await waitFor(() => expect(screen.getByRole("button", { name: "Send to approval" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Send to approval" }));
    const dialog = await screen.findByRole("dialog", { name: "Send to approval" });
    fireEvent.change(within(dialog).getByRole("textbox", { name: /Reason/ }), { target: { value: "Synthetic reason for the test" } });
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Send" })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole("button", { name: "Send" }));
    await screen.findByText(/a cleanup run was created/);
    expect(sent[1].mapping.positions).toBe("1,3");
    expect(sent[1].mapping).not.toHaveProperty("practical");
  });

  it("names the count column when one is mapped", async () => {
    mount(answer());
    await analyse("src,dst,dport,proto,rule,time,count");
    expect(screen.getByRole("button", { name: "Times seen" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Log rows" })).toBeNull();
  });

  it("exports each proposal with the columns of its table", async () => {
    mount(answer());
    await analyse();
    await waitFor(() => expect(screen.getByRole("button", { name: "Export rules (CSV)" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Export rules (CSV)" }));
    expect(csv()).toEqual(["narrower-rules-practical.csv", ['"Position","Source","Destination","Service","Log rows","Days seen","Not seen before"',
      '"1","192.0.2.10","198.51.100.10","tcp/443","1500","9","1200"'].join("\r\n")]);
    fireEvent.click(view(/^Exact/));
    fireEvent.click(screen.getByRole("button", { name: "Export rules (CSV)" }));
    expect(csv()[0]).toBe("narrower-rules.csv");
    expect(String(csv()[1]).split("\r\n")).toEqual(['"Position","Source","Destination","Service","Log rows","Days seen"',
      '"1","192.0.2.1","198.51.100.10","tcp/443","5","1"', '"2","192.0.2.2","198.51.100.10","tcp/443","3000","4"',
      '"3","192.0.2.3","198.51.100.10","tcp/443","40",""']);
  });

  it("shortens a long cell and exports all of it", async () => {
    const many = Array.from({ length: 15 }, (_v, i) => `192.0.2.${i + 1}`);
    mount(answer({ practical: practical({ findings: [], rules: [{ ...line(1, "192.0.2.1", 2, 2), source: many, unobservedCombinations: "0" }] }) }));
    await analyse();
    expect(rows()[0].textContent).not.toContain("192.0.2.15");
    await waitFor(() => expect(screen.getByRole("button", { name: "Export rules (CSV)" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Export rules (CSV)" }));
    expect(String(csv()[1])).toContain("192.0.2.15");
    fireEvent.click(screen.getByRole("button", { name: "Show all 15 sources of rule 1" }));
    expect(rows()[0].textContent).toContain("192.0.2.15");
  });

  it.each<[string, unknown]>([["missing", undefined], ["not an object", "many"], ["without its rules", { ...practical(), rules: "x" }],
    ["with a broken finding", { ...practical(), findings: [{ id: "x" }] }], ["with a broken replay", { ...practical(), replay: {} }]])(
    "stays as before when the practical part is %s", async (_name, value) => {
      const result = answer({ practical: value as Practical });
      expect(readPractical(result)).toBeNull();
      mount(result);
      await analyse();
      expect(screen.queryByRole("button", { name: /^Practical/ })).toBeNull();
      expect(screen.queryByRole("button", { name: "Log rows" })).toBeNull();
      expect(screen.getByRole("button", { name: "Send to approval" })).toBeTruthy();
      expect(rows()).toHaveLength(3);
    });

  it("orders the four levels from strict to wide and still shows the practical one first", async () => {
    mount(answer({ practical: practical({ levels: LEVELS }) }));
    await analyse();
    expect(choices()).toEqual(["Exact (3 rules)", "Exact without noise (1 rule)", "Practical (1 rule)", "Fewest rules (1 rule)"]);
    expect(pressed(/^Practical \(/)).toBe("true");
    expect(region()).toContain("Exact without noise: The log without what the findings mark as noise: leaves out 2 observed combinations and opens 0 combinations beyond the traffic seen.");
    expect(region()).toContain("Fewest rules: Writes known networks and merges more: leaves out 2 observed combinations and opens 4,500 combinations beyond the traffic seen. This is the widest of the four.");
  });

  it("shows the rules of a level, offers no send and exports them", async () => {
    mount(answer({ practical: practical({ levels: LEVELS }) }));
    await analyse();
    fireEvent.click(view(/^Fewest rules/));
    expect(rows()).toHaveLength(1);
    expect(rows()[0].textContent).toContain("198.51.100.0/24");
    expect(rows()[0].textContent).toContain("4,500");
    expect(region()).toContain("this level would cut 669,000 connections.");
    expect(region()).toContain("only exact rules can be sent to approval.");
    expect(screen.queryByRole("button", { name: "Send to approval" })).toBeNull();
    expect(screen.queryByRole("list", { name: "What was changed" })).toBeNull();
    await waitFor(() => expect(screen.getByRole("button", { name: "Export rules (CSV)" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Export rules (CSV)" }));
    expect(csv()).toEqual(["narrower-rules-fewest.csv", ['"Position","Source","Destination","Service","Log rows","Days seen","Not seen before"',
      '"1","198.51.100.0/24","198.51.100.10","tcp/443","1600","9","4500"'].join("\r\n")]);
    fireEvent.click(view(/^Exact without noise/));
    fireEvent.click(screen.getByRole("button", { name: "Export rules (CSV)" }));
    expect(csv()[0]).toBe("narrower-rules-exact-without-noise.csv");
    fireEvent.click(view(/^Exact \(/));
    expect(screen.getByRole("button", { name: "Send to approval" })).toBeTruthy();
  });

  it("says why a level gives no rules and keeps the others", async () => {
    mount(answer({ practical: practical({ levels: [LEVELS[0],
      level("FEWEST", { rules: [], ruleCount: 0, replay: null, reasons: ["ANALYSIS_BUDGET_EXCEEDED"] })] }) }));
    await analyse();
    expect(region()).toContain("Fewest rules: Not available. This level needs more work than one analysis may use.");
    fireEvent.click(view(/^Fewest rules \(0 rules\)/));
    expect(screen.queryByRole("table")).toBeNull();
    fireEvent.click(view(/^Exact without noise/));
    expect(rows()).toHaveLength(1);
  });

  it("shows the two proposals as before for an answer without levels or with broken ones", async () => {
    const broken = practical({ levels: [{ id: "FEWEST" } as unknown as Level, level("OTHER")] });
    expect(readLevels(broken)).toEqual([]);
    expect(readLevels(practical())).toEqual([]);
    mount(answer({ practical: broken }));
    await analyse();
    expect(choices()).toEqual(["Practical (1 rule)", "Exact (3 rules)"]);
  });
});
