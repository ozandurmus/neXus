import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { OpenCleanupRunContext, PolicyRuleTightening, optionRules, reasonWords, tighteningCsv, wholeNumber } from "../src/product-modules/policy/PolicyRuleTightening";
import type { RuleTighteningResult } from "../src/auth/adminApi";
import { downloadText } from "../src/ui-kit/csv";

vi.mock("../src/ui-kit/csv", async (original) => ({ ...(await original<typeof import("../src/ui-kit/csv")>()), downloadText: vi.fn() }));

const line = (position: number, source: string, destination: string, service: string) =>
  ({ position, source: [source], destination: [destination], service: [service], distinctFlows: 1, flowCount: 1, firstSeen: "", lastSeen: "" });
const answer = (over: Partial<RuleTighteningResult> = {}): RuleTighteningResult => ({
  status: "PROVISIONAL_RECOMMENDATION", reasons: [], ruleId: "r1", limitations: ["Observed traffic is not authorized traffic."], evidenceGaps: [], distinctFlows: 2, rulesNeeded: 2,
  proposedRules: [line(1, "192.0.2.10/32", "198.51.100.10/32", "tcp/443"), line(2, "192.0.2.20/32", "198.51.100.20/32", "tcp/1521")],
  singleRule: { selectable: false, combinations: "8", unobservedCombinations: "6", source: ["192.0.2.10/32", "192.0.2.20/32"], destination: ["198.51.100.10/32", "198.51.100.20/32"], service: ["tcp/443", "tcp/1521"] },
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
      mapping: { source: "src", destination: "dst", port: "dport", protocol: "proto", rule: "rule", time: "time", ruleId: "r1" } }]);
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
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Send" })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole("button", { name: "Send" }));
    expect(await screen.findByText(/a cleanup run was created/)).toBeTruthy();
    expect(sent).toEqual([{ file: "log.csv", mapping: { ...columns, choice: "SEVERAL", resultSha256: SHA, positions: "1,2", waitDays: "14" } }]);
    fireEvent.click(screen.getByRole("button", { name: "Open cleanup run" }));
    expect(openRun).toHaveBeenCalledWith("run-1");
  });

  it("sends one rule without positions when it may be chosen", async () => {
    const { sent } = mountSend(sendable({ singleRule: { selectable: true, combinations: "2", unobservedCombinations: "0",
      source: ["192.0.2.10/32"], destination: ["198.51.100.10/32"], service: ["tcp/443"] } }));
    await analyse();
    fireEvent.click(await screen.findByRole("radio", { name: /^One rule/ }));
    const dialog = await openDialog();
    expect(dialog.textContent).toContain("1 new rule for the broad rule");
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Send" })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole("button", { name: "Send" }));
    await screen.findByText(/a cleanup run was created/);
    expect(sent[0].mapping).toEqual({ ...columns, choice: "SINGLE", resultSha256: SHA });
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
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Send" })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole("button", { name: "Send" }));
    await screen.findByText(/a cleanup run was created/);
    expect(sent[0].mapping).toMatchObject({ choice: "SEVERAL", positions: "1" });
  });

  const row = (...cells: string[]) => cells.map(cell => `"${cell}"`).join(",");
  const HEADER = row("Position", "Source", "Destination", "Service");
  const ROW_1 = row("1", "192.0.2.10/32", "198.51.100.10/32", "tcp/443");
  const ROW_2 = row("2", "192.0.2.20/32", "198.51.100.20/32", "tcp/1521");
  const ROW_3 = row("3", "192.0.2.30/32", "198.51.100.30/32", "tcp/22");
  const three = () => sendable({ distinctFlows: 3, rulesNeeded: 3,
    proposedRules: [...answer().proposedRules!, line(3, "192.0.2.30/32", "198.51.100.30/32", "tcp/22")] });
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
      source: ["192.0.2.10/32"], destination: ["198.51.100.10/32"], service: ["tcp/443"] } }));
    await analyse();
    fireEvent.click(await screen.findByRole("checkbox", { name: "Send rule 1" }));
    fireEvent.click(screen.getByRole("radio", { name: /^One rule/ }));
    expect(await exportCsv("Export rules (CSV)")).toBe([HEADER, ROW_1].join("\r\n"));
  });

  it.each([
    ["RESULT_CHANGED", "Run the analysis again"],
    ["PLAN_TOO_LARGE", "Choose fewer rules"],
    ["SOMETHING_NEW", "Upload rejected. SOMETHING_NEW"],
  ])("says what the refusal %s means", async (code, words) => {
    mountSend(sendable(), { code, error: code }, 409);
    await analyse();
    const dialog = await openDialog();
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Send" })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole("button", { name: "Send" }));
    await waitFor(() => expect(dialog.textContent).toContain(words));
  });
});
