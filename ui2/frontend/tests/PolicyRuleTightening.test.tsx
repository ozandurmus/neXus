import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { OpenCleanupRunContext, PolicyRuleTightening, optionRules, reasonWords, tighteningCsv, wholeNumber } from "../src/product-modules/policy/PolicyRuleTightening";
import { readReplies, repliesSentence, replyHeader } from "../src/product-modules/policy/PolicyRuleReplies";
import { fields, suggestMapping } from "../src/product-modules/policy/offlineCsv";
import { cellSentence } from "../src/product-modules/policy/PolicyRuleNarrowing";
import type { RuleTighteningResult } from "../src/auth/adminApi";
import { downloadText } from "../src/ui-kit/csv";

vi.mock("../src/ui-kit/csv", async (original) => ({ ...(await original<typeof import("../src/ui-kit/csv")>()), downloadText: vi.fn() }));

const line = (position: number, source: string, destination: string, service: string) =>
  ({ position, source: [source], destination: [destination], service: [service], distinctFlows: 1, flowCount: 1, firstSeen: "", lastSeen: "" });
const answer = (over: Partial<RuleTighteningResult> = {}): RuleTighteningResult => ({
  status: "PROVISIONAL_RECOMMENDATION", reasons: [], ruleId: "r1", limitations: ["Observed traffic is not authorized traffic."], evidenceGaps: [], distinctFlows: 2, rulesNeeded: 2,
  proposedRules: [line(1, "192.0.2.10", "198.51.100.10", "tcp/443"), line(2, "192.0.2.20", "198.51.100.20", "tcp/1521")],
  singleRule: { selectable: false, combinations: "8", unobservedCombinations: "6", source: ["192.0.2.10", "192.0.2.20"], destination: ["198.51.100.10", "198.51.100.20"], service: ["tcp/443", "tcp/1521"] },
  combinationsBefore: "2417851639229258349412352", combinationsAfter: "2", placement: "Directly above the original rule.",
  afterRemoval: { outcome: "NO_LATER_ALLOW", laterAllowRules: 0, undecidedRules: 0, coveredByLaterAllow: false }, ...over });

const MAY = () => Promise.resolve(new Response(JSON.stringify({ analyses: [], canManage: true }), { status: 200 }));

function mount(reply: unknown, status = 200, gate: () => Promise<Response> = MAY) {
  const sent: { url: string; mapping: unknown }[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    if (String(url).includes("/offline-analyses?")) return gate();
    if (!(init?.body instanceof FormData)) return new Response("{}", { status: 200 });
    sent.push({ url: String(url), mapping: JSON.parse(String(init.body.get("mapping"))) });
    return new Response(JSON.stringify(reply), { status });
  }));
  render(<ThemeProvider theme={m3Theme}><PolicyRuleTightening policy="p1" ruleId="r1" /></ThemeProvider>);
  return sent;
}
async function upload(header = "src,dst,dport,proto,rule,time") {
  fireEvent.click(await screen.findByRole("button", { name: "Narrow this rule from a log" }));
  const text = `${header}\n192.0.2.10,198.51.100.10,443,tcp,r1,2026-10-01T10:00:00Z\n`;
  const file = new File([text], "log.csv", { type: "text/csv" });
  // jsdom has no Blob.text(); the preview reads the slice it takes of the picked file.
  vi.spyOn(file, "slice").mockReturnValue({ size: file.size, text: async () => text } as Blob);
  fireEvent.change(screen.getByLabelText("Traffic log CSV file"), { target: { files: [file] } });
  return screen.findByRole("checkbox", { name: "I confirm the columns" });
}
async function analyse() {
  const confirm = await upload();
  await waitFor(() => expect(confirm).toBeEnabled());
  fireEvent.click(confirm);
  await waitFor(() => expect(screen.getByRole("button", { name: "Find narrower rules" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Find narrower rules" }));
}
afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); vi.mocked(downloadText).mockClear(); });

describe("Narrow this rule from a log", () => {
  it("sends the confirmed columns with the rule and shows the exact rules", async () => {
    const sent = mount(answer());
    await analyse();
    const table = await screen.findByRole("table", { name: "Proposed rules" });
    expect(within(table).getAllByRole("row")).toHaveLength(3);
    expect(sent).toEqual([{ url: expect.stringContaining("/api/v2/policy/policies/p1/rule-tightening"),
      mapping: { source: "src", destination: "dst", port: "dport", protocol: "proto", rule: "rule", time: "time", practical: "true", ruleId: "r1" } }]);
  });

  const entriesField = () => screen.getByRole("spinbutton", { name: "Most entries in one list" }) as HTMLInputElement;
  const findButton = () => screen.getByRole("button", { name: "Find narrower rules" }) as HTMLButtonElement;
  const HINT = 'You can raise "Most entries in one list" up to 1000 and analyse again.';
  const tooLong = () => answer({ status: "MANUAL_REVIEW_REQUIRED", reasons: ["RULE_EXPANSION_LIMIT_EXCEEDED"], rulesNeeded: 1, proposedRules: undefined, singleRule: undefined });

  it("offers 200 entries in one list, sends another choice and refuses one outside 1 to 1000", async () => {
    const sent = mount(tooLong());
    const confirm = await upload();
    await waitFor(() => expect(confirm).toBeEnabled());
    fireEvent.click(confirm);
    expect(entriesField().value).toBe("200");
    expect(entriesField().min).toBe("1");
    expect(entriesField().max).toBe("1000");
    for (const bad of ["1001", "0", "", "1.5"]) {
      fireEvent.change(entriesField(), { target: { value: bad } });
      expect(findButton().disabled).toBe(true);
    }
    fireEvent.change(entriesField(), { target: { value: "900" } });
    fireEvent.click(findButton());
    expect(await screen.findByText(HINT)).toBeTruthy();
    expect(sent[0].mapping).toMatchObject({ maxEntries: "900" });
  });

  it("says the entry limit can be raised only while it is below 1000", async () => {
    mount(tooLong());
    await analyse();
    expect(await screen.findByText(HINT)).toBeTruthy();
    fireEvent.change(entriesField(), { target: { value: "1000" } });
    fireEvent.click(findButton());
    await screen.findByRole("region", { name: "Narrower rules" });
    await waitFor(() => expect(screen.queryByText(HINT)).toBeNull());
  });

  it("does not offer longer lists when more rules are needed than the most", async () => {
    mount(answer({ status: "MANUAL_REVIEW_REQUIRED", reasons: ["RULE_EXPANSION_LIMIT_EXCEEDED"], rulesNeeded: 6854, proposedRules: undefined, singleRule: undefined }));
    await analyse();
    await screen.findByRole("region", { name: "Narrower rules" });
    expect(screen.queryByText(HINT)).toBeNull();
  });

  it("shows one rule that would open unobserved access, with its cost, and does not let it be chosen", async () => {
    mount(answer());
    await analyse();
    const one = await screen.findByRole("radio", { name: /One rule: not available, it would open 6 combinations that were not observed/ });
    expect((one as HTMLInputElement).disabled).toBe(true);
    expect(optionRules(answer(), "single")).toEqual([]);
  });

  it("names every evidence gap and never calls the result approved", async () => {
    mount(answer({ status: "INSUFFICIENT_EVIDENCE", reasons: ["OBSERVATION_TOO_SHORT"], evidenceGaps: ["OBSERVATION_TOO_SHORT"] }));
    await analyse();
    expect((await screen.findByRole("list", { name: "What limits this result" })).textContent).toContain("Too few days with traffic");
    expect(screen.getByRole("region", { name: "Narrower rules" }).textContent).not.toMatch(/\bapproved\b/i);
  });

  it("says how many rows went to an address the rule excludes, and what a short period misses", async () => {
    const evidence = { observedDays: 2, periodStart: "", periodEnd: "", ruleRows: 5, rowCount: 8, excludedAddressRows: 3 };
    mount(answer({ status: "INSUFFICIENT_EVIDENCE", reasons: ["FLOWS_OUTSIDE_STORED_RULE", "OBSERVATION_TOO_SHORT"], evidence, limitations: ["The original rule excludes addresses (a NOT cell)."] }));
    await analyse();
    const region = await screen.findByRole("region", { name: "Narrower rules" });
    expect(region.textContent).toContain("3 rows of the log name this rule for a source or destination the rule excludes (NOT). They are not in the proposal");
    expect(region.textContent).toContain("A short period does not show rare traffic");
    expect(region.textContent).toContain("The original rule excludes addresses (a NOT cell).");
  });

  it("shows no table when the rule cannot be narrowed", async () => {
    mount(answer({ status: "NOT_ELIGIBLE", reasons: ["RULE_NOT_RESOLVED: unresolved object"], evidenceGaps: undefined, proposedRules: undefined, singleRule: undefined }));
    await analyse();
    expect((await screen.findByRole("list", { name: "What limits this result" })).textContent).toContain("unresolved object");
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("says why a result is too large even when the evidence has no gap", async () => {
    mount(answer({ status: "MANUAL_REVIEW_REQUIRED", reasons: ["RULE_EXPANSION_LIMIT_EXCEEDED"], evidenceGaps: [], proposedRules: undefined, singleRule: undefined }));
    await analyse();
    expect((await screen.findByRole("list", { name: "What limits this result" })).textContent).toContain("than the limit allows");
  });

  it("shows all of sixty rules with their number", async () => {
    const rules = Array.from({ length: 60 }, (_v, i) => line(i + 1, `192.0.2.${i}`, "198.51.100.10", "tcp/443"));
    mount(answer({ proposedRules: rules, rulesNeeded: 60, distinctFlows: 60 }));
    await analyse();
    const table = await screen.findByRole("table", { name: "Proposed rules" });
    expect(within(table).getAllByRole("row")).toHaveLength(61);
    expect(screen.getByText("60 rules")).toBeTruthy();
    expect(screen.getByRole("region", { name: "Narrower rules" }).textContent).not.toContain("by hand");
  });

  it.each(["RULE_EXPANSION_LIMIT_EXCEEDED", "FLOW_LIMIT_EXCEEDED"])("says what to do next, not to work by hand, for %s", async (reason) => {
    mount(answer({ status: "MANUAL_REVIEW_REQUIRED", reasons: [reason], proposedRules: undefined, singleRule: undefined }));
    await analyse();
    const region = await screen.findByRole("region", { name: "Narrower rules" });
    expect(region.textContent).toContain("Analyse a shorter period or fewer rows.");
    expect(region.textContent).not.toContain("by hand");
  });

  it("cannot be sent without a rule column", async () => {
    const sent = mount(answer());
    const confirm = await upload("src,dst,dport,proto,other,time");
    expect((confirm as HTMLInputElement).disabled).toBe(true);
    expect((screen.getByRole("button", { name: "Find narrower rules" }) as HTMLButtonElement).disabled).toBe(true);
    expect(sent).toEqual([]);
  });

  it("shows a refusal", async () => {
    mount({ error: "CSV_EMPTY: at least one data row is required" }, 400);
    await analyse();
    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("CSV_EMPTY"));
  });

  it.each([
    ["the server says this user may not upload", () => Promise.resolve(new Response(JSON.stringify({ analyses: [], canManage: false }), { status: 200 }))],
    ["the answer has no canManage", () => Promise.resolve(new Response("{}", { status: 200 }))],
    ["the request fails", () => Promise.resolve(new Response("{}", { status: 500 }))],
    ["the server has not answered", () => new Promise<Response>(() => {})],
  ])("is absent when %s", async (_name, gate) => {
    mount(answer(), 200, gate);
    await act(() => new Promise<void>(done => setTimeout(done, 20)));
    expect(screen.queryByRole("button", { name: "Narrow this rule from a log" })).toBeNull();
  });

  it("is present once the server says this user may upload", async () => {
    mount(answer());
    expect(screen.queryByRole("button", { name: "Narrow this rule from a log" })).toBeNull();
    expect(await screen.findByRole("button", { name: "Narrow this rule from a log" })).toBeTruthy();
  });

  it("keeps large counts exact and unknown words unknown", () => {
    expect(wholeNumber("2417851639229258349412352")).toBe("2,417,851,639,229,258,349,412,352");
    expect(wholeNumber(undefined)).toBe("UNKNOWN");
    expect(reasonWords("SOMETHING_NEW")).toBe("UNKNOWN reason.");
    expect(tighteningCsv(answer().proposedRules!).split("\r\n")).toHaveLength(3);
  });
});

describe("Send to approval", () => {
  const SHA = "a".repeat(64);
  const sendable = (over: Partial<RuleTighteningResult> = {}) => answer({ canSendToCleanup: true, resultSha256: SHA, ...over });

  function mountSend(result: RuleTighteningResult, reply: unknown = { cleanupRun: { runId: "run-1" } }, status = 201) {
    const sent: { mapping: unknown; file: string }[] = [];
    const openRun = vi.fn();
    vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
      if (String(url).includes("/offline-analyses?")) return MAY();
      if (!(init?.body instanceof FormData)) return new Response("{}", { status: 200 });
      if (!String(url).endsWith("/rule-tightening/cleanup-run")) return new Response(JSON.stringify(result), { status: 200 });
      sent.push({ mapping: JSON.parse(String(init.body.get("mapping"))), file: (init.body.get("file") as File).name });
      return new Response(JSON.stringify(reply), { status });
    }));
    render(<ThemeProvider theme={m3Theme}><OpenCleanupRunContext.Provider value={openRun}>
      <PolicyRuleTightening policy="p1" ruleId="r1" ruleName="#7 · RULE-TANGO-7" />
    </OpenCleanupRunContext.Provider></ThemeProvider>);
    return { sent, openRun };
  }
  const openDialog = async () => {
    await waitFor(() => expect(screen.getByRole("button", { name: "Send to approval" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Send to approval" }));
    return screen.findByRole("dialog", { name: "Send to approval" });
  };
  const columns = { source: "src", destination: "dst", port: "dport", protocol: "proto", rule: "rule", time: "time", ruleId: "r1" };
  const REASON = "Synthetic reason for the test";
  const writeReason = (dialog: HTMLElement) => fireEvent.change(within(dialog).getByRole("textbox", { name: /Reason/ }), { target: { value: REASON } });

  it("is absent unless the server says the result can be sent", async () => {
    mount(answer({ resultSha256: SHA }));
    await analyse();
    await screen.findByRole("table", { name: "Proposed rules" });
    expect(screen.queryByRole("button", { name: "Send to approval" })).toBeNull();
    expect(screen.queryByRole("checkbox", { name: "Send rule 1" })).toBeNull();
  });

  it("sends the ticked rules with the same file and columns and opens the new run", async () => {
    const { sent, openRun } = mountSend(sendable());
    await analyse();
    const dialog = await openDialog();
    expect(dialog.textContent).toContain("2 new rules for the broad rule #7 · RULE-TANGO-7.");
    expect(dialog.textContent).toContain("Overwatch changes nothing on the firewall. An administrator adds the rules by hand after the approval.");
    fireEvent.change(within(dialog).getByRole("spinbutton", { name: "Waiting days" }), { target: { value: "14" } });
    writeReason(dialog);
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Send" })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole("button", { name: "Send" }));
    expect(await screen.findByText(/a cleanup run was created/)).toBeTruthy();
    expect(sent).toEqual([{ file: "log.csv", mapping: { ...columns, choice: "SEVERAL", resultSha256: SHA, positions: "1,2", reason: REASON, waitDays: "14" } }]);
    fireEvent.click(screen.getByRole("button", { name: "Open cleanup run" }));
    expect(openRun).toHaveBeenCalledWith("run-1");
  });

  it("sends one rule without positions when it may be chosen", async () => {
    const { sent } = mountSend(sendable({ singleRule: { selectable: true, combinations: "2", unobservedCombinations: "0",
      source: ["192.0.2.10"], destination: ["198.51.100.10"], service: ["tcp/443"] } }));
    await analyse();
    fireEvent.click(await screen.findByRole("radio", { name: /^One rule/ }));
    const dialog = await openDialog();
    expect(dialog.textContent).toContain("1 new rule for the broad rule");
    writeReason(dialog);
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Send" })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole("button", { name: "Send" }));
    await screen.findByText(/a cleanup run was created/);
    expect(sent[0].mapping).toEqual({ ...columns, choice: "SINGLE", resultSha256: SHA, reason: REASON });
  });

  // Product Owner, 2026-12-25, Q31 (a), condition 1: the gaps and the days of a log under 90 days are shown before sending.
  it.each<[number, string]>([
    [30, "The log has traffic on 30 days. A cleanup run normally asks for 90."],
    [0, "It is not known on how many days the log has traffic. A cleanup run normally asks for 90."],
  ])("shows the gaps and %i counted days of a short log before sending", async (observedDays, words) => {
    mountSend(sendable({ status: "INSUFFICIENT_EVIDENCE", evidenceGaps: ["OBSERVATION_TOO_SHORT"],
      evidence: { observedDays, periodStart: "", periodEnd: "", ruleRows: 2, rowCount: 2 } }));
    await analyse();
    const dialog = await openDialog();
    expect(within(dialog).getByText(words)).toBeTruthy();
    expect(within(dialog).getByRole("list", { name: "Evidence gaps" }).textContent).toContain("Too few days with traffic");
    expect(screen.queryByText(/Traffic on 0 days/)).toBeNull();
  });

  // Condition 2: a reason before the run starts, also when the evidence has no gaps.
  it("sends nothing without a reason, also when the evidence has no gaps", async () => {
    const { sent } = mountSend(sendable());
    await analyse();
    const dialog = await openDialog();
    expect(within(dialog).queryByRole("list", { name: "Evidence gaps" })).toBeNull();
    const send = within(dialog).getByRole("button", { name: "Send" }) as HTMLButtonElement;
    expect(send.disabled).toBe(true);
    fireEvent.change(within(dialog).getByRole("textbox", { name: /Reason/ }), { target: { value: "          " } });
    expect(send.disabled).toBe(true);
    expect((within(dialog).getByRole("textbox", { name: /Reason/ }) as HTMLTextAreaElement).required).toBe(true);
    expect(dialog.textContent).toContain("an uploaded log needs a reason");
    expect(sent).toEqual([]);
  });

  it("needs a reason when the evidence has gaps", async () => {
    const { sent } = mountSend(sendable({ status: "INSUFFICIENT_EVIDENCE", evidenceGaps: ["OBSERVATION_TOO_SHORT"] }));
    await analyse();
    const dialog = await openDialog();
    expect(within(dialog).getByRole("list", { name: "Evidence gaps" }).textContent).toContain("Too few days with traffic");
    const send = within(dialog).getByRole("button", { name: "Send" }) as HTMLButtonElement;
    expect(send.disabled).toBe(true);
    fireEvent.change(within(dialog).getByRole("textbox", { name: /Reason/ }), { target: { value: "too short" } });
    expect(send.disabled).toBe(true);
    fireEvent.change(within(dialog).getByRole("textbox", { name: /Reason/ }), { target: { value: "Synthetic reason for the test" } });
    await waitFor(() => expect(send).toBeEnabled());
    fireEvent.click(send);
    await screen.findByText(/a cleanup run was created/);
    expect(sent[0].mapping).toMatchObject({ reason: "Synthetic reason for the test" });
  });

  it("warns when a partial choice leaves observed traffic out", async () => {
    const { sent } = mountSend(sendable());
    await analyse();
    fireEvent.click(await screen.findByRole("checkbox", { name: "Send rule 2" }));
    const dialog = await openDialog();
    expect(dialog.textContent).toContain("1 of 2 observed source, destination and port combinations are left out");
    writeReason(dialog);
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Send" })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole("button", { name: "Send" }));
    await screen.findByText(/a cleanup run was created/);
    expect(sent[0].mapping).toMatchObject({ choice: "SEVERAL", positions: "1" });
  });

  const row = (...cells: string[]) => cells.map(cell => `"${cell}"`).join(",");
  const HEADER = row("Position", "Source", "Destination", "Service");
  const ROW_1 = row("1", "192.0.2.10", "198.51.100.10", "tcp/443");
  const ROW_2 = row("2", "192.0.2.20", "198.51.100.20", "tcp/1521");
  const ROW_3 = row("3", "192.0.2.30", "198.51.100.30", "tcp/22");
  const three = () => sendable({ distinctFlows: 3, rulesNeeded: 3,
    proposedRules: [...answer().proposedRules!, line(3, "192.0.2.30", "198.51.100.30", "tcp/22")] });
  const exportCsv = async (name: string) => {
    await waitFor(() => expect(screen.getByRole("button", { name })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name }));
    expect(downloadText).toHaveBeenCalledTimes(1);
    const [file, text] = vi.mocked(downloadText).mock.calls[0];
    expect(file).toBe("narrower-rules.csv");
    return text;
  };

  it("exports every rule while all are ticked", async () => {
    mountSend(three());
    await analyse();
    await screen.findByRole("table", { name: "Proposed rules" });
    expect(await exportCsv("Export rules (CSV)")).toBe([HEADER, ROW_1, ROW_2, ROW_3].join("\r\n"));
  });

  it.each([
    [1, [ROW_2, ROW_3]],
    [2, [ROW_1, ROW_3]],
  ])("leaves unticked rule %i out of the file and keeps the screen positions", async (position, rows) => {
    mountSend(three());
    await analyse();
    fireEvent.click(await screen.findByRole("checkbox", { name: `Send rule ${position}` }));
    expect(await exportCsv("Export 2 of 3 rules (CSV)")).toBe([HEADER, ...rows].join("\r\n"));
  });

  it("cannot export while no rule is ticked", async () => {
    mountSend(sendable());
    await analyse();
    fireEvent.click(await screen.findByRole("checkbox", { name: "Send rule 1" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "Send rule 2" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Export 0 of 2 rules (CSV)" })).toBeDisabled());
  });

  it("exports every rule when there are no checkboxes because the result cannot be sent", async () => {
    mount(answer());
    await analyse();
    await screen.findByRole("table", { name: "Proposed rules" });
    expect(screen.queryByRole("checkbox", { name: "Send rule 1" })).toBeNull();
    expect(await exportCsv("Export rules (CSV)")).toBe([HEADER, ROW_1, ROW_2].join("\r\n"));
  });

  it("exports the one rule whole when it is chosen, whatever was unticked before", async () => {
    mountSend(sendable({ singleRule: { selectable: true, combinations: "2", unobservedCombinations: "0",
      source: ["192.0.2.10"], destination: ["198.51.100.10"], service: ["tcp/443"] } }));
    await analyse();
    fireEvent.click(await screen.findByRole("checkbox", { name: "Send rule 1" }));
    fireEvent.click(screen.getByRole("radio", { name: /^One rule/ }));
    expect(await exportCsv("Export rules (CSV)")).toBe([HEADER, ROW_1].join("\r\n"));
  });

  it("unticks all, then sends and exports only the two ticked rules", async () => {
    const { sent } = mountSend(three());
    await analyse();
    await screen.findByRole("table", { name: "Proposed rules" });
    const all = () => screen.getByRole("checkbox", { name: "Send all rules" }) as HTMLInputElement;
    expect(all().checked).toBe(true);
    expect(screen.getByText("3 rules")).toBeTruthy();
    fireEvent.click(all());
    expect(all().checked).toBe(false);
    expect(screen.getByText("3 rules, 0 ticked")).toBeTruthy();
    await waitFor(() => expect(screen.getByRole("button", { name: "Export 0 of 3 rules (CSV)" })).toBeDisabled());
    expect(screen.getByRole("button", { name: "Send to approval" })).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox", { name: "Send rule 1" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "Send rule 3" }));
    expect(all().getAttribute("data-indeterminate")).toBe("true");
    expect(screen.getByText("3 rules, 2 ticked")).toBeTruthy();
    expect(await exportCsv("Export 2 of 3 rules (CSV)")).toBe([HEADER, ROW_1, ROW_3].join("\r\n"));
    const dialog = await openDialog();
    writeReason(dialog);
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Send" })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole("button", { name: "Send" }));
    await screen.findByText(/a cleanup run was created/);
    expect(sent[0].mapping).toMatchObject({ choice: "SEVERAL", positions: "1,3" });
  });

  it("ticks all again from a partial choice", async () => {
    mountSend(three());
    await analyse();
    fireEvent.click(await screen.findByRole("checkbox", { name: "Send rule 2" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "Send all rules" }));
    expect((screen.getByRole("checkbox", { name: "Send rule 2" }) as HTMLInputElement).checked).toBe(true);
    expect(screen.getByText("3 rules")).toBeTruthy();
  });

  it.each<[string, number, string]>([
    ["with a several rules option", 2, "This one rule is too long for one plan. Choose the several rules option and tick fewer rules, or use the CSV export."],
    ["without one", 1, "This rule is too long for one plan. Use the CSV export."],
  ])("says what to do when the one rule is too long, %s", async (_name, count, words) => {
    const one = { selectable: true, combinations: "2", unobservedCombinations: "0", source: ["192.0.2.10"], destination: ["198.51.100.10"], service: ["tcp/443"] };
    mountSend(sendable({ singleRule: one, proposedRules: answer().proposedRules!.slice(0, count) }), { code: "PLAN_TOO_LARGE", error: "PLAN_TOO_LARGE" }, 409);
    await analyse();
    await screen.findByRole("table", { name: "Proposed rules" });
    // With one proposed rule there is nothing to choose between: the single rule is sent as that one rule.
    if (count > 1) fireEvent.click(screen.getByRole("radio", { name: /^One rule/ }));
    const dialog = await openDialog();
    writeReason(dialog);
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Send" })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole("button", { name: "Send" }));
    await waitFor(() => expect(dialog.textContent).toContain(words));
  });

  it.each([
    ["RESULT_CHANGED", "Run the analysis again"],
    ["PLAN_TOO_LARGE", "Tick fewer rules"],
    ["SOMETHING_NEW", "Upload rejected. SOMETHING_NEW"],
  ])("says what the refusal %s means", async (code, words) => {
    mountSend(sendable(), { code, error: code }, 409);
    await analyse();
    const dialog = await openDialog();
    writeReason(dialog);
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Send" })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole("button", { name: "Send" }));
    await waitFor(() => expect(dialog.textContent).toContain(words));
  });
});

describe("What to narrow", () => {
  type Narrowing = NonNullable<RuleTighteningResult["narrowing"]>;
  const cell = (name: string, over: Partial<Narrowing["cells"][number]> = {}): Narrowing["cells"][number] =>
    ({ cell: name, verdict: "NARROW", reason: "", observedValues: 27, entries: 27, growth: "STABLE", lateValues: 0, ...over });
  const openRule = (position: number, destination: string) =>
    ({ position, source: null, destination: [destination], service: null, distinctFlows: 1, flowCount: 1, firstSeen: "", lastSeen: "" });
  const option = (cells: string[], over: Partial<Narrowing["options"][number]> = {}): Narrowing["options"][number] => ({
    id: cells.join("+"), cells, exact: false, available: true, reason: "", rulesNeeded: 2, combinationsAfter: "3436",
    rules: [openRule(1, "198.51.100.10"), openRule(2, "198.51.100.20")], ...over });
  const EXACT = ["SOURCE", "DESTINATION", "SERVICE"];
  const narrowing = (exactAvailable: boolean, recommended = "DESTINATION"): Narrowing => ({
    cells: [cell("SOURCE", { verdict: "KEEP", reason: "TOO_MANY_VALUES", observedValues: 1718 }), cell("DESTINATION"),
      cell("SERVICE", { verdict: "KEEP", reason: "ALREADY_NARROW", observedValues: 1 })],
    options: [
      option(EXACT, exactAvailable ? { exact: true, rules: undefined, combinationsAfter: "2" }
        : { exact: true, available: false, reason: "RULE_EXPANSION_LIMIT_EXCEEDED", rulesNeeded: 120, rules: undefined, combinationsAfter: undefined }),
      option(["DESTINATION"]),
    ],
    recommended,
  });
  const dmz = (recommended?: string) => answer({ status: "MANUAL_REVIEW_REQUIRED", reasons: ["RULE_EXPANSION_LIMIT_EXCEEDED"], proposedRules: undefined,
    singleRule: undefined, combinationsAfter: undefined, canSendToCleanup: true, resultSha256: "a".repeat(64), narrowing: narrowing(false, recommended) });
  const both = () => answer({ canSendToCleanup: true, resultSha256: "a".repeat(64), narrowing: narrowing(true) });
  const radio = (name: RegExp) => screen.getByRole("radio", { name }) as HTMLInputElement;

  it("preselects the recommendation for a rule that cannot be narrowed whole", async () => {
    mount(dmz());
    await analyse();
    const table = await screen.findByRole("table", { name: "Proposed rules" });
    expect(radio(/^Destination only · 2 rules · allows 3,436 combinations/).checked).toBe(true);
    expect(within(table).getAllByText("As in the rule today")).toHaveLength(4);
    const says = screen.getByRole("list", { name: "What the log says" }).textContent;
    expect(says).toContain("Source: 1,718 different values. Better left as it is: too many to list.");
    expect(says).toContain("Destination: 27 different values. Can be narrowed.");
    expect(says).toContain("Service: already as narrow as the traffic.");
    const region = screen.getByRole("region", { name: "Narrower rules" }).textContent;
    expect(region).toContain("You can narrow part of the rule below.");
    expect(region).toContain("The source stays as it is today, so these rules also allow sources that were never seen in the log.");
    expect(region).toContain("With the narrower rules: 3,436.");
    expect(region).toContain("Only the option that narrows everything can be sent to approval for now.");
    expect(screen.queryByRole("button", { name: "Send to approval" })).toBeNull();
    expect(screen.queryByRole("checkbox", { name: "Send rule 1" })).toBeNull();
  });

  it("exports every rule of a part option and marks the open cells", async () => {
    mount(dmz());
    await analyse();
    await waitFor(() => expect(screen.getByRole("button", { name: "Export rules (CSV)" })).toBeEnabled());
    fireEvent.click(await screen.findByRole("button", { name: "Export rules (CSV)" }));
    expect(vi.mocked(downloadText).mock.calls[0][1]).toBe([
      '"Position","Source","Destination","Service"',
      '"1","UNCHANGED","198.51.100.10","UNCHANGED"',
      '"2","UNCHANGED","198.51.100.20","UNCHANGED"',
    ].join("\r\n"));
  });

  it("disables an unavailable option and says why", async () => {
    mount(dmz());
    await analyse();
    await screen.findByRole("table", { name: "Proposed rules" });
    expect(radio(/^Source, destination and service: not available, it needs more rules, or longer lists in a rule, than the limit allows \(rules needed: 120\)/).disabled).toBe(true);
  });

  it("gives the exact view with the send only for the option that narrows everything", async () => {
    mount(both());
    await analyse();
    await screen.findByRole("table", { name: "Proposed rules" });
    expect(screen.queryByRole("button", { name: "Send to approval" })).toBeNull();
    fireEvent.click(radio(/^Source, destination and service/));
    expect(screen.getByRole("button", { name: "Send to approval" })).toBeTruthy();
    expect(screen.getByRole("checkbox", { name: "Send rule 1" })).toBeTruthy();
    expect(screen.getByRole("radio", { name: /^One rule/ })).toBeTruthy();
    expect(screen.queryByText("As in the rule today")).toBeNull();
    fireEvent.click(radio(/^Destination only/));
    expect(screen.queryByRole("button", { name: "Send to approval" })).toBeNull();
  });

  it("selects nothing when the server recommends nothing", async () => {
    mount(dmz(""));
    await analyse();
    expect(await screen.findByText("Overwatch recommends none of these. Choose one yourself.")).toBeTruthy();
    expect(screen.queryByRole("table")).toBeNull();
    expect(radio(/^Destination only/).checked).toBe(false);
    fireEvent.click(radio(/^Destination only/));
    expect(screen.getByRole("table", { name: "Proposed rules" })).toBeTruthy();
  });

  it.each([["missing", undefined], ["malformed", { options: "many" } as unknown as Narrowing]])("stays as before when the choices are %s", async (_name, value) => {
    mount(answer({ narrowing: value }));
    await analyse();
    await screen.findByRole("table", { name: "Proposed rules" });
    expect(screen.queryByRole("radiogroup", { name: "What to narrow" })).toBeNull();
    expect(screen.queryByRole("list", { name: "What the log says" })).toBeNull();
  });

  it("starts again from the recommendation after a new analysis", async () => {
    mount(both());
    await analyse();
    await screen.findByRole("table", { name: "Proposed rules" });
    fireEvent.click(radio(/^Source, destination and service/));
    await waitFor(() => expect(screen.getByRole("button", { name: "Find narrower rules" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Find narrower rules" }));
    await screen.findByRole("table", { name: "Proposed rules" });
    expect(radio(/^Destination only/).checked).toBe(true);
  });

  const withRule = (rule: object) => {
    const value = narrowing(true);
    value.options[1] = option(["DESTINATION"], { rules: [rule as never] });
    return value;
  };
  const without = (key: "source" | "destination") => { const rule: Record<string, unknown> = openRule(1, "198.51.100.10"); delete rule[key]; return rule; };

  it.each<[string, object]>([
    ["a narrowed cell is null", { ...openRule(1, "198.51.100.10"), destination: null }],
    ["a narrowed cell is absent", without("destination")],
    ["a narrowed cell is empty", { ...openRule(1, "198.51.100.10"), destination: [] }],
    ["a cell that is not narrowed carries values", { ...openRule(1, "198.51.100.10"), source: ["192.0.2.10"] }],
  ])("counts the choices as missing when %s", async (_name, rule) => {
    mount(answer({ narrowing: withRule(rule) }));
    await analyse();
    await screen.findByRole("table", { name: "Proposed rules" });
    expect(screen.queryByRole("radiogroup", { name: "What to narrow" })).toBeNull();
    expect(screen.queryByText("As in the rule today")).toBeNull();
  });

  it("accepts an absent key for a cell that is not narrowed", async () => {
    mount(answer({ narrowing: withRule(without("source")) }));
    await analyse();
    const table = await screen.findByRole("table", { name: "Proposed rules" });
    expect(within(table).getAllByText("As in the rule today")).toHaveLength(2);
  });

  it("does not speak of rules below while only the exact option is offered and nothing is selected", async () => {
    const value = narrowing(true, "");
    value.options = [value.options[0]];
    mount(answer({ narrowing: value }));
    await analyse();
    await screen.findByRole("radiogroup", { name: "What to narrow" });
    const region = screen.getByRole("region", { name: "Narrower rules" }).textContent;
    expect(region).toContain("Choose what to narrow below.");
    expect(region).not.toContain("rules below");
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("words growth and unknown values without guessing", () => {
    expect(cellSentence(cell("SOURCE", { verdict: "KEEP", reason: "STILL_GROWING", observedValues: 340, lateValues: 60, growth: "GROWING" })))
      .toBe("Source: 340 different values, 60 of them first seen in the last quarter of the period. Better left as it is: new ones keep appearing.");
    expect(cellSentence(cell("DESTINATION", { growth: "UNKNOWN" })))
      .toBe("Destination: 27 different values. Can be narrowed. The log is too short, or has rows without a time, to see whether new ones keep appearing.");
    expect(cellSentence(cell("SOMETHING_NEW", { verdict: "SOMETHING_NEW" }))).toBe("UNKNOWN: 27 different values. UNKNOWN verdict.");
  });

  const PORTS = /Some of these ports may change with every connection, as in voice and video calls\. Ask the application owner/;
  const media = (dynamicPorts: unknown) => {
    const value = narrowing(true);
    value.cells[2] = cell("SERVICE", { verdict: "KEEP", reason: "DYNAMIC_PORTS", observedValues: 12, dynamicPorts: dynamicPorts as number });
    return value;
  };

  it("words high ports with their numbers, and without one that is not a count", () => {
    const report = (observedValues: number, dynamicPorts: unknown) =>
      cellSentence(cell("SERVICE", { verdict: "KEEP", reason: "DYNAMIC_PORTS", observedValues, dynamicPorts: dynamicPorts as number }));
    expect(report(12, 6)).toBe("Service: 12 different values, 6 of them high ports that may change with every connection. Better left as it is.");
    expect(report(1, 1)).toBe("Service: 1 value, 1 of them a high port that may change with every connection. Better left as it is.");
    for (const bad of [undefined, "6", -1, 2.5, Number.NaN, null])
      expect(report(12, bad)).toBe("Service: 12 different values, some of them high ports that may change with every connection. Better left as it is.");
  });

  it("warns about changing ports only while the chosen option narrows the service, also before sending", async () => {
    mount(answer({ canSendToCleanup: true, resultSha256: "a".repeat(64), narrowing: media(6) }));
    await analyse();
    await screen.findByRole("table", { name: "Proposed rules" });
    expect(screen.queryByText(PORTS)).toBeNull();
    fireEvent.click(radio(/^Source, destination and service/));
    expect(screen.getByText(PORTS)).toBeTruthy();
    await waitFor(() => expect(screen.getByRole("button", { name: "Send to approval" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Send to approval" }));
    const dialog = await screen.findByRole("dialog", { name: "Send to approval" });
    expect(within(dialog).getByText(PORTS)).toBeTruthy();
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Cancel" })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    fireEvent.click(radio(/^Destination only/));
    expect(screen.queryByText(PORTS)).toBeNull();
  });

  it.each<[string, unknown]>([["absent", undefined], ["zero", 0], ["text", "6"], ["negative", -1], ["an object", {}]])(
    "shows no port warning when the count is %s", async (_name, count) => {
      const value = narrowing(true);
      value.cells[2] = cell("SERVICE", { observedValues: 12, ...(count === undefined ? {} : { dynamicPorts: count as number }) });
      mount(answer({ canSendToCleanup: true, resultSha256: "a".repeat(64), narrowing: value }));
      await analyse();
      await screen.findByRole("table", { name: "Proposed rules" });
      fireEvent.click(radio(/^Source, destination and service/));
      expect(screen.queryByText(PORTS)).toBeNull();
      await waitFor(() => expect(screen.getByRole("button", { name: "Send to approval" })).toBeEnabled());
      fireEvent.click(screen.getByRole("button", { name: "Send to approval" }));
      expect(within(await screen.findByRole("dialog", { name: "Send to approval" })).queryByText(PORTS)).toBeNull();
    });
});

describe("Which destinations answered", () => {
  type Replies = NonNullable<RuleTighteningResult["replies"]>;
  const HEADER = "src,dst,dport,proto,rule,time,packets_in";
  const SHA = "a".repeat(64);
  const columns = { source: "src", destination: "dst", port: "dport", protocol: "proto", rule: "rule", time: "time", replies: "packets_in", practical: "true", ruleId: "r1" };
  const replies = (over: Partial<Replies> = {}): Replies => ({
    leftOut: false, answered: 27, unanswered: 42, oneWay: 0, unknown: 0, unansweredFlows: 60, unansweredRows: 80, unansweredCount: 90,
    unansweredEndpoints: [{ destination: "198.51.100.99", service: "tcp/23", flowCount: 5, sources: 4, firstSeen: "2026-10-01T10:00:00Z", lastSeen: "2026-10-02T10:00:00Z" }],
    unansweredEndpointsTotal: 42, ...over });
  const whole = () => answer({ canSendToCleanup: true, resultSha256: SHA, replies: replies() });
  const without = () => answer({ canSendToCleanup: true, resultSha256: "b".repeat(64), status: "INSUFFICIENT_EVIDENCE", evidenceGaps: ["UNANSWERED_LEFT_OUT"],
    proposedRules: [line(1, "192.0.2.10", "198.51.100.10", "tcp/443")], replies: replies({ leftOut: true }) });
  const ok = (body: unknown, status = 200) => () => Promise.resolve(new Response(JSON.stringify(body), { status }));

  /** Each analysis takes the next reply; a send is recorded and accepted. */
  function mountReplies(...queue: (() => Promise<Response>)[]) {
    const sent: { url: string; mapping: Record<string, string>; file: File }[] = [];
    vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
      if (String(url).includes("/offline-analyses?")) return MAY();
      if (!(init?.body instanceof FormData)) return new Response("{}", { status: 200 });
      sent.push({ url: String(url), mapping: JSON.parse(String(init.body.get("mapping"))), file: init.body.get("file") as File });
      if (String(url).endsWith("/cleanup-run")) return new Response(JSON.stringify({ cleanupRun: { runId: "run-1" } }), { status: 201 });
      return queue.shift()!();
    }));
    render(<ThemeProvider theme={m3Theme}><PolicyRuleTightening policy="p1" ruleId="r1" /></ThemeProvider>);
    return sent;
  }
  async function start(header = HEADER) {
    const confirm = await upload(header);
    await waitFor(() => expect(confirm).toBeEnabled());
    fireEvent.click(confirm);
    await waitFor(() => expect(screen.getByRole("button", { name: "Find narrower rules" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Find narrower rules" }));
    await screen.findByRole("region", { name: "Narrower rules" });
  }
  const box = () => screen.getByRole("checkbox", { name: "Leave out the ones that never answered (42)" }) as HTMLInputElement;
  const toggle = async () => { await waitFor(() => expect(box()).toBeEnabled()); fireEvent.click(box()); };
  const rows = () => within(screen.getByRole("table", { name: "Proposed rules" })).getAllByRole("row");

  it("suggests the reply column only when one header fits and leaves the other uploads alone", () => {
    expect(replyHeader(["src", "Packets_In"])).toBe("Packets_In");
    expect(replyHeader(["packets_in", "pkts_received"])).toBeUndefined();
    expect(replyHeader(["packets_out"])).toBeUndefined();
    expect(Object.values(suggestMapping(["src", "packets_in"]))).not.toContain("packets_in");
    expect(fields).not.toContain("replies");
  });

  it("can be mapped by hand and must not repeat another column", async () => {
    const sent = mountReplies(ok(whole()));
    const confirm = await upload("src,dst,dport,proto,rule,time,back");
    const choose = async (option: string) => {
      fireEvent.mouseDown(await screen.findByRole("combobox", { name: /Reply packets/ }));
      fireEvent.click(await screen.findByRole("option", { name: option }));
    };
    await choose("src");
    expect(confirm).toBeDisabled();
    await choose("back");
    await waitFor(() => expect(confirm).toBeEnabled());
    fireEvent.click(confirm);
    await waitFor(() => expect(screen.getByRole("button", { name: "Find narrower rules" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Find narrower rules" }));
    await screen.findByRole("region", { name: "Narrower rules" });
    expect(sent[0].mapping).toEqual({ ...columns, replies: "back" });
  });

  it("takes a typed column name when the file cannot be previewed", async () => {
    vi.stubGlobal("DecompressionStream", undefined);
    const sent = mountReplies(ok(whole()));
    fireEvent.click(await screen.findByRole("button", { name: "Narrow this rule from a log" }));
    fireEvent.change(screen.getByLabelText("Traffic log CSV file"), { target: { files: [new File(["x"], "log.csv.gz")] } });
    await screen.findByRole("textbox", { name: /Source IP/ });
    for (const [label, value] of [["Source IP", "src"], ["Destination IP", "dst"], ["Destination port", "dport"], ["Protocol", "proto"],
      ["Log rule id", "rule"], ["Time", "time"], ["Reply packets", "packets_in"]]) {
      fireEvent.change(screen.getByRole("textbox", { name: new RegExp(`^${label}`) }), { target: { value } });
    }
    const confirm = screen.getByRole("checkbox", { name: "I confirm the columns" });
    await waitFor(() => expect(confirm).toBeEnabled());
    fireEvent.click(confirm);
    await waitFor(() => expect(screen.getByRole("button", { name: "Find narrower rules" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Find narrower rules" }));
    await screen.findByRole("region", { name: "Narrower rules" });
    expect(sent[0].mapping).toEqual(columns);
  });

  it("asks for the column when it was not mapped and sends no key for it", async () => {
    const sent = mountReplies(ok(answer()));
    await start("src,dst,dport,proto,rule,time");
    expect(screen.getByText("Map the reply packets column to see destinations that never answered.")).toBeTruthy();
    expect(sent[0].mapping).not.toHaveProperty("replies");
    expect(sent[0].mapping).not.toHaveProperty("leaveOutUnanswered");
  });

  it.each<[string, Partial<RuleTighteningResult>]>([
    ["the rule cannot be narrowed", { status: "NOT_ELIGIBLE", distinctFlows: undefined, proposedRules: undefined, singleRule: undefined }],
    ["the log holds no traffic of the rule", { status: "NO_TRAFFIC_OBSERVED", distinctFlows: 0, proposedRules: undefined, singleRule: undefined }],
    ["there are too many flows to analyse", { status: "MANUAL_REVIEW_REQUIRED", reasons: ["FLOW_LIMIT_EXCEEDED"], proposedRules: undefined, singleRule: undefined }],
  ])("does not ask for the column when %s", async (_name, over) => {
    mountReplies(ok(answer(over)));
    await start("src,dst,dport,proto,rule,time");
    expect(screen.queryByText(/Map the reply packets column/)).toBeNull();
  });

  it("shows nothing for a malformed answer", async () => {
    const bad = { leftOut: "no" } as unknown as Replies;
    expect(readReplies(answer({ replies: bad }))).toBeNull();
    mountReplies(ok(answer({ replies: bad })));
    await start();
    expect(screen.queryByText("Which destinations answered")).toBeNull();
    expect(screen.queryByText(/Map the reply packets column/)).toBeNull();
    expect(screen.queryByRole("checkbox", { name: /Leave out/ })).toBeNull();
  });

  it("words the counts and leaves out empty groups", () => {
    expect(repliesSentence(replies({ oneWay: 3, unknown: 1 }))).toBe(
      "27 destination and port pairs answered, 42 never answered, 3 are one-way UDP and are kept, 1 is UNKNOWN because rows have no reply count and is kept.");
    expect(repliesSentence(replies({ answered: 0, unanswered: 1 }))).toBe("1 destination and port pair never answered.");
  });

  it("keeps the list closed, says when it is cut and exports it", async () => {
    mountReplies(ok(whole()));
    await start();
    expect(screen.queryByRole("table", { name: "Destinations that never answered" })).toBeNull();
    expect(box().checked).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "Show the 42 that never answered" }));
    expect((await screen.findByRole("table", { name: "Destinations that never answered" })).textContent).toContain("198.51.100.99");
    expect(screen.getByText("The first 1 of 42 are shown.")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Export (CSV)" }));
    expect(downloadText).toHaveBeenCalledWith("never-answered.csv",
      '"Destination","Service","Connections","Sources","Last seen"\r\n"198.51.100.99","tcp/23","5","4","2026-10-02T10:00:00Z"');
  });

  it("computes again with the same file when ticked and unticked", async () => {
    let release = (_response: Response) => {};
    const sent = mountReplies(ok(whole()), () => new Promise<Response>(done => { release = done; }), ok(whole()));
    await start();
    await toggle();
    expect(await screen.findByText(/Analysing…/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Send to approval" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Export rules (CSV)" })).toBeNull();
    await act(async () => release(new Response(JSON.stringify(without()), { status: 200 })));
    await waitFor(() => expect(rows()).toHaveLength(2));
    expect(box().checked).toBe(true);
    const region = screen.getByRole("region", { name: "Narrower rules" }).textContent;
    expect(region).toContain("Destinations that never answered are left out of these rules, as you chose.");
    expect(region).toContain("without the destinations that never answered, which you left out.");
    await toggle();
    await waitFor(() => expect(rows()).toHaveLength(3));
    expect(box().checked).toBe(false);
    expect(sent.map(s => s.mapping)).toEqual([columns, { ...columns, leaveOutUnanswered: "true" }, columns]);
    expect(sent[1].file.name).toBe(sent[0].file.name);
  });

  it("brings the previous result back when the new analysis fails", async () => {
    mountReplies(ok(whole()), ok({ error: "Synthetic failure" }, 400));
    await start();
    fireEvent.click(screen.getByRole("checkbox", { name: "Send rule 2" }));
    await toggle();
    expect(await screen.findByText("Upload rejected. Synthetic failure")).toBeTruthy();
    expect(box().checked).toBe(false);
    expect((screen.getByRole("checkbox", { name: "Send rule 2" }) as HTMLInputElement).checked).toBe(false);
  });

  it("ignores an answer for a file that was replaced meanwhile", async () => {
    let release = (_response: Response) => {};
    mountReplies(ok(whole()), () => new Promise<Response>(done => { release = done; }));
    await start();
    await toggle();
    const other = new File(["x"], "other.txt");
    fireEvent.change(screen.getByLabelText("Traffic log CSV file"), { target: { files: [other] } });
    await act(async () => release(new Response(JSON.stringify(without()), { status: 200 })));
    expect(screen.queryByRole("region", { name: "Narrower rules" })).toBeNull();
    expect(screen.queryByText(/Analysing…/)).toBeNull();
  });

  it("sends both keys after leaving out", async () => {
    const sent = mountReplies(ok(whole()), ok(without()));
    await start();
    await toggle();
    await waitFor(() => expect(box().checked).toBe(true));
    await waitFor(() => expect(screen.getByRole("button", { name: "Send to approval" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Send to approval" }));
    const dialog = await screen.findByRole("dialog", { name: "Send to approval" });
    fireEvent.change(within(dialog).getByRole("textbox", { name: /Reason/ }), { target: { value: "Synthetic reason for the test" } });
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Send" })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole("button", { name: "Send" }));
    await screen.findByText(/a cleanup run was created/);
    expect(sent[2].mapping).toMatchObject({ replies: "packets_in", leaveOutUnanswered: "true", resultSha256: "b".repeat(64) });
  });
});
