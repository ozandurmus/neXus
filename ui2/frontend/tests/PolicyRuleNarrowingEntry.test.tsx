import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { RuleDetailPanel } from "../src/product-modules/policy/PolicyRuleViewer";
import { rulesIncomplete } from "../src/product-modules/policy/narrowingEligibility";
import type { PolicyMetadata, PolicyRule, PolicySection, RuleTighteningResult } from "../src/auth/adminApi";

const NARROW = { name: "Narrow this rule from a log" };
const empty = { refs: [], negated: false };
const rule: PolicyRule = { id: "rule-1", uuid: "uuid-1", name: "RULE-TANGO-1", number: 7, enabled: true, source: empty, destination: empty, service: empty, application: empty,
  action: "Accept", log: "Log", comment: "", extras: {}, permissiveness: { level: "High", reasons: ["Any source"] } };
const metadata: PolicyMetadata = { id: "policy-1", name: "OBJ-POLICY-01", sourceId: "source-1", sourceName: "MGR-BRAVO-01", vendor: "CP", containerId: "domain-1", containerName: "DOM-TANGO-01",
  collectedAt: "2026-10-09T12:00:00Z", artefactRef: "a1", targets: [] };
const section: PolicySection = { id: "section-1", name: "OBJ-SECTION-01", source: "CP access layer", parentRuleId: null, rules: [rule], total: 1 };

interface Given { rule?: Partial<PolicyRule>; section?: Partial<PolicySection>; vendor?: string; incomplete?: boolean }
const panel = (given: Given = {}) => <ThemeProvider theme={m3Theme}><RuleDetailPanel rule={{ ...rule, ...given.rule }} section={{ ...section, ...given.section }}
  metadata={{ ...metadata, vendor: given.vendor ?? "CP" }} objects={new Map()} openObject={vi.fn()} incomplete={given.incomplete} /></ThemeProvider>;

const result: RuleTighteningResult = { status: "NO_TRAFFIC_OBSERVED", reasons: [], ruleId: "rule-1", limitations: [] };
function server(canManage = true, reply: RuleTighteningResult = result) {
  const sent: { url: string; ruleId: string }[] = [];
  const fetcher = vi.fn(async (url: string, init?: RequestInit) => {
    if (String(url).includes("/offline-analyses?")) return new Response(JSON.stringify({ analyses: [], canManage }), { status: 200 });
    if (!(init?.body instanceof FormData)) return new Response(JSON.stringify({ error: "NOT_FOUND" }), { status: 404 });
    if (String(url).endsWith("/cleanup-run")) return new Response(JSON.stringify({ cleanupRun: { runId: "run-1" } }), { status: 201 });
    sent.push({ url: String(url), ruleId: JSON.parse(String(init.body.get("mapping"))).ruleId });
    return new Response(JSON.stringify(reply), { status: 200 });
  });
  vi.stubGlobal("fetch", fetcher);
  return { sent, asked: () => fetcher.mock.calls.filter(([url]) => String(url).includes("/offline-analyses?")) };
}
async function pick() {
  fireEvent.click(await screen.findByRole("button", NARROW));
  const text = "src,dst,dport,proto,rule,time\n192.0.2.10,198.51.100.10,443,tcp,rule-1,2026-10-01T10:00:00Z\n";
  const file = new File([text], "log.csv", { type: "text/csv" });
  // jsdom has no Blob.text(); the preview reads the slice it takes of the picked file.
  vi.spyOn(file, "slice").mockReturnValue({ size: file.size, text: async () => text } as Blob);
  fireEvent.change(screen.getByLabelText("Traffic log CSV file"), { target: { files: [file] } });
  return screen.findByRole("checkbox", { name: "I confirm the columns" });
}
async function analyse() {
  const confirm = await pick();
  await waitFor(() => expect(confirm).toBeEnabled());
  fireEvent.click(confirm);
  await waitFor(() => expect(screen.getByRole("button", { name: "Find narrower rules" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Find narrower rules" }));
  await screen.findByRole("region", { name: "Narrower rules" });
}
const settle = () => act(() => new Promise<void>(done => setTimeout(done, 20)));
afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

describe("Narrowing from the ordinary rule detail", () => {
  it.each(["High", "Medium", "Low"] as const)("is offered for a %s rule", async level => {
    server();
    render(panel({ rule: { permissiveness: { level, reasons: [] } } }));
    expect(await screen.findByRole("button", NARROW)).toBeTruthy();
  });

  it.each<[string, Partial<PolicyRule>]>([["source", { source: { refs: [], negated: true } }], ["destination", { destination: { refs: [], negated: true } }]])(
    "is offered for an Unknown rule with an excluded %s", async (_name, cells) => {
      server();
      render(panel({ rule: { permissiveness: { level: "Unknown", reasons: ["Negated cell"] }, ...cells } }));
      expect(await screen.findByRole("button", NARROW)).toBeTruthy();
      expect(screen.getAllByText(/UNKNOWN/).length).toBeGreaterThan(0);
    });

  it.each<[string, Given]>([
    ["an Unknown rule with an excluded service only", { rule: { permissiveness: { level: "Unknown", reasons: [] }, service: { refs: [], negated: true } } }],
    ["a deny rule with an excluded source", { rule: { action: "Drop", permissiveness: { level: "Unknown", reasons: [] }, source: { refs: [], negated: true } } }],
    ["an Unknown rule", { rule: { permissiveness: { level: "Unknown", reasons: [] } } }],
    ["a rule without an assessment", { rule: { permissiveness: undefined } }],
    ["a disabled rule", { rule: { enabled: false } }],
    ["a rule whose state is unknown", { rule: { enabled: null } }],
    ["a deny rule", { rule: { action: "Drop" } }],
    ["another vendor", { vendor: "FGT" }],
    ["a Check Point NAT section", { section: { source: "CP NAT rulebase" } }],
    ["a Palo Alto default section", { vendor: "PAN", section: { name: "Post default rules", source: "Shared" } }],
    ["an incompletely collected policy", { incomplete: true }],
  ])("is not offered, and the server is not asked, for %s", async (_name, given) => {
    const { asked } = server();
    render(panel(given));
    await settle();
    expect(screen.queryByRole("button", NARROW)).toBeNull();
    expect(asked()).toHaveLength(0);
  });

  it("is not offered to a user who may not upload a log", async () => {
    const { asked } = server(false);
    render(panel());
    await settle();
    expect(asked()).toHaveLength(1);
    expect(screen.queryByRole("button", NARROW)).toBeNull();
  });

  it("uploads for the policy and rule of the detail", async () => {
    const { sent } = server();
    render(panel());
    await analyse();
    expect(sent).toEqual([{ url: expect.stringContaining("/api/v2/policy/policies/policy-1/rule-tightening"), ruleId: "rule-1" }]);
  });

  it("says where the run is when it cannot be opened from here", async () => {
    server(true, { ...result, status: "PROVISIONAL_RECOMMENDATION", canSendToCleanup: true, resultSha256: "a".repeat(64), distinctFlows: 1,
      proposedRules: [{ position: 1, source: ["192.0.2.10"], destination: ["198.51.100.10"], service: ["tcp/443"], distinctFlows: 1, flowCount: 1, firstSeen: "", lastSeen: "" }] });
    render(panel());
    await analyse();
    await waitFor(() => expect(screen.getByRole("button", { name: "Send to approval" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Send to approval" }));
    const dialog = await screen.findByRole("dialog", { name: "Send to approval" });
    fireEvent.change(within(dialog).getByRole("textbox", { name: /Reason/ }), { target: { value: "Synthetic reason for the test" } });
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Send" })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole("button", { name: "Send" }));
    expect(await screen.findByText(/You find the run under Policy, Policy Insights tab, Cleanup runs\./)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Open cleanup run" })).toBeNull();
  });

  it("carries no file over to another rule", async () => {
    server();
    const view = render(panel());
    await pick();
    view.rerender(panel({ rule: { id: "rule-2", number: 8 } }));
    expect(await screen.findByRole("button", NARROW)).toBeTruthy();
    expect(screen.queryByRole("group", NARROW)).toBeNull();
    expect(screen.queryByText("log.csv")).toBeNull();
  });

  it("counts a policy as incomplete only when rules may be missing", () => {
    expect(rulesIncomplete(undefined)).toBe(false);
    expect(rulesIncomplete([{ reason: "POLICY_HITS_UNAVAILABLE" }, { reason: "VENDOR_NAME_NOT_UNIQUE" }])).toBe(false);
    expect(rulesIncomplete([{ reason: "COLLECTION_PENDING" }])).toBe(true);
  });
});
