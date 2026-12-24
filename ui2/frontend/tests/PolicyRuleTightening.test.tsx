import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyRuleTightening, optionRules, reasonWords, tighteningCsv, wholeNumber } from "../src/product-modules/policy/PolicyRuleTightening";
import type { RuleTighteningResult } from "../src/auth/adminApi";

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
afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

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
