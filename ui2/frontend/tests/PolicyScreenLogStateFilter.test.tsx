import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyScreen } from "../src/product-modules/policy/PolicyScreen";
import { expandByText, findButtonByText, findByAria } from "./fastQueries";
import { LOG_STATE_CHOICES, NOT_SEEN_SENTENCE, hasRuleLedger, logFilterSentence, logStateRequest } from "../src/product-modules/policy/ruleLedgerWords";
import type { PolicyMetadata, PolicyPage } from "../src/auth/adminApi";

/** The rule table's "Seen in logs" filter (usage ledger state). Synthetic data only; the clock is pinned. */
const CONTEXTS: Record<string, { source: string; container: string; policy: string }> = {
  CP: { source: "FW-TANGO-04", container: "DOM-TANGO-01", policy: "POL-CP-01" },
  ASA: { source: "FW-BRAVO-02", container: "single", policy: "POL-ASA-01" },
};
const metadataFor = (vendor: string): PolicyMetadata => ({ id: `policy-${vendor}`, name: CONTEXTS[vendor].policy, sourceId: `source-${vendor}`, sourceName: CONTEXTS[vendor].source,
  vendor, containerId: `container-${vendor}`, containerName: CONTEXTS[vendor].container, collectedAt: "2026-12-02T00:00:00Z", artefactRef: `artifact-${vendor}`, ruleCount: 40, targets: [] });
const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { "X-Nexus-Masked": "true" } });
const rule = { id: "rule-1", uuid: "uuid-1", number: 1, name: "RULE-ONE", enabled: true, source: { refs: ["any-1"], negated: false }, destination: { refs: ["any-1"], negated: false },
  service: { refs: ["any-1"], negated: false }, application: { refs: [], negated: false }, action: "allow", log: "UNKNOWN", comment: "", extras: {} };

/** `logFilter` of the answer for a `logState` the request carried: 3 of 40 match, unless the test asks for an unreadable ledger. */
function mockEstate(vendor: string, options: { unreadable?: boolean } = {}) {
  const meta = metadataFor(vendor);
  const fetch = vi.fn(async (input: string) => {
    if (input === "/api/v2/policy/devices") return json({ policies: [meta], devices: [] });
    if (input === "/api/v2/policy/sources") return json({ sources: [{ sourceId: meta.sourceId, sourceName: meta.sourceName, vendor }], canCollect: false });
    if (input.startsWith("/api/v2/policy/tree")) {
      const params = new URL(input, "https://example.invalid").searchParams;
      if (params.get("container")) return json({ policies: [meta] });
      if (params.get("source")) return json({ containers: [{ containerId: meta.containerId, containerName: meta.containerName }] });
      return json({ sources: [{ sourceId: meta.sourceId, sourceName: meta.sourceName, vendor }] });
    }
    if (input.includes("/rules.csv")) return new Response("Policy,Rule number\r\n", { status: 200, headers: { "Content-Type": "text/csv" } });
    const url = new URL(input, "https://example.invalid");
    const logState = url.searchParams.get("logState");
    const logFilter = logState ? { state: logState, matched: options.unreadable ? 0 : 3, evaluated: 40, unreadable: !!options.unreadable } : undefined;
    return json({ metadata: meta, sections: [{ id: "s1", name: "SEC-ONE", source: "Shared", parentRuleId: null, rules: [rule], total: 1 }],
      objects: [{ id: "any-1", name: "ANY", type: "any", status: "RESOLVED" }], page: Number(url.searchParams.get("page") ?? 0), pageSize: 200,
      total: logFilter && !logFilter.unreadable ? 3 : 450, ...(logFilter ? { logFilter } : {}) } as unknown as PolicyPage);
  });
  vi.stubGlobal("fetch", fetch);
  return fetch;
}
async function mountVendor(vendor: string, options: { unreadable?: boolean } = {}) {
  // The screen re-reads the open policy once per wall-clock minute; pin Date so a minute boundary cannot add a request mid-test.
  vi.useFakeTimers({ toFake: ["Date"], now: new Date("2026-12-05T10:00:10Z") });
  const fetch = mockEstate(vendor, options);
  render(<ThemeProvider theme={m3Theme}><PolicyScreen /></ThemeProvider>);
  const c = CONTEXTS[vendor];
  await expandByText(c.source);
  fireEvent.click(await findButtonByText(c.container));
  fireEvent.click(await findByAria(`Policy ${c.policy}`));
  await waitFor(() => expect(document.querySelector(`[aria-label="Policy rulebase"]`)).not.toBeNull());
  return fetch;
}
const logSelect = () => screen.getByRole("combobox", { name: "Seen in logs" });
const choose = async (select: HTMLElement, name: string) => { fireEvent.mouseDown(select); fireEvent.click(await screen.findByRole("option", { name })); };
const policyUrls = (fetch: ReturnType<typeof vi.fn>) => fetch.mock.calls.map(([url]) => String(url))
  .filter(url => url.includes("/api/v2/policy/policies/") && !url.includes("/rules.csv") && !url.includes("rule-usage-ledger"));
const lastPolicyUrl = (fetch: ReturnType<typeof vi.fn>) => policyUrls(fetch).at(-1) ?? "";
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); window.history.replaceState(null, "", "/"); });

describe("logStateRequest", () => {
  it("maps each option to its closed ledger state and anything else to no narrowing", () => {
    expect(LOG_STATE_CHOICES.map(option => [option.label, logStateRequest(option.value)])).toEqual([
      ["Any", ""], ["Seen", "SEEN"], ["Not seen in the covered period", "NOT_SEEN_IN_COVERED_PERIOD"], ["Cannot be judged (coverage)", "NOT_EVALUABLE"],
      ["No log days uploaded", "NO_LEDGER_DAYS"], ["UNKNOWN", "UNKNOWN"]]);
    for (const other of ["", "seen", "UNUSED", "NOT_SEEN", " SEEN"]) expect(logStateRequest(other)).toBe(other === "SEEN" ? "SEEN" : "");
  });
  it("offers the filter for the vendors with a ledger only", () => {
    expect(["CP", "PAN", "FGT"].map(hasRuleLedger)).toEqual([true, true, true]);
    expect([hasRuleLedger("ASA"), hasRuleLedger(""), hasRuleLedger(undefined)]).toEqual([false, false, false]);
  });
  it("words what the filter counted, never as unused", () => {
    expect(logFilterSentence({ state: "SEEN", matched: 3, evaluated: 40, unreadable: false })).toBe('3 of 40 rules match "Seen" in the uploaded logs.');
    expect(logFilterSentence({ state: "NOT_SEEN_IN_COVERED_PERIOD", matched: 12, evaluated: 40, unreadable: false }))
      .toBe(`12 of 40 rules match "Not seen in the covered period" in the uploaded logs. ${NOT_SEEN_SENTENCE}`);
    expect(logFilterSentence({ state: "UNKNOWN", matched: 0, evaluated: 0, unreadable: false })).toBe('0 of 0 rules match "UNKNOWN" in the uploaded logs.');
    expect(logFilterSentence({ state: "SEEN", matched: 0, evaluated: 40, unreadable: true })).toBe("Log evidence unavailable; no rule can be told apart");
    expect(logFilterSentence(undefined)).toBe("");
  });
});

describe("the rule table's Seen in logs select", () => {
  it("is hidden for a vendor without a ledger", async () => {
    await mountVendor("ASA");
    expect(screen.queryByRole("combobox", { name: "Seen in logs" })).toBeNull();
  });

  it("sends today's request for Any, then the closed value and page 0 for a choice, and says what it counted", async () => {
    const fetch = await mountVendor("CP");
    expect(policyUrls(fetch)).toEqual(["/api/v2/policy/policies/policy-CP?page=0&q="]);
    fireEvent.mouseDown(logSelect());
    expect((await screen.findAllByRole("option")).map(o => o.textContent)).toEqual(["Any", "Seen", "Not seen in the covered period", "Cannot be judged (coverage)", "No log days uploaded", "UNKNOWN"]);
    fireEvent.click(await screen.findByRole("option", { name: "Seen" }));
    await waitFor(() => expect(lastPolicyUrl(fetch)).toBe("/api/v2/policy/policies/policy-CP?page=0&q=&logState=SEEN"));
    expect((await screen.findByRole("status", { name: "Seen in logs filter note" })).textContent).toBe('3 of 40 rules match "Seen" in the uploaded logs.');
    expect(screen.getByText("3 rules found")).toBeTruthy();
    await choose(logSelect(), "Any");
    await waitFor(() => expect(lastPolicyUrl(fetch)).toBe("/api/v2/policy/policies/policy-CP?page=0&q="));
    await waitFor(() => expect(screen.queryByRole("status", { name: "Seen in logs filter note" })).toBeNull());
  });

  it("resets to page 0 when the choice changes", async () => {
    const fetch = await mountVendor("CP");
    fireEvent.click(await screen.findByRole("button", { name: /next page/i }).catch(() => screen.findByLabelText(/next/i)));
    await waitFor(() => expect(lastPolicyUrl(fetch)).toContain("page=1"));
    await choose(logSelect(), "No log days uploaded");
    await waitFor(() => expect(lastPolicyUrl(fetch)).toBe("/api/v2/policy/policies/policy-CP?page=0&q=&logState=NO_LEDGER_DAYS"));
  });

  it("prints the contract wording after the not-seen count", async () => {
    await mountVendor("CP");
    await choose(logSelect(), "Not seen in the covered period");
    const note = await screen.findByRole("status", { name: "Seen in logs filter note" });
    expect(note.textContent).toBe(`3 of 40 rules match "Not seen in the covered period" in the uploaded logs. ${NOT_SEEN_SENTENCE}`);
    expect(note.textContent).not.toMatch(/unused(?!\.)/i);
  });

  it("combines with the usage preset and the typed query, one request", async () => {
    const fetch = await mountVendor("CP");
    await choose(screen.getByRole("combobox", { name: "Usage filter" }), "No hits recorded (0 hits)");
    await choose(logSelect(), "Cannot be judged (coverage)");
    await waitFor(() => expect(lastPolicyUrl(fetch)).toBe("/api/v2/policy/policies/policy-CP?page=0&q=&hitFilter=never&days=180&logState=NOT_EVALUABLE"));
    fireEvent.change(screen.getByLabelText("Rule query"), { target: { value: "action='allow'" } });
    await waitFor(() => expect(lastPolicyUrl(fetch)).toContain("q=action%3D'allow'"));
    expect(lastPolicyUrl(fetch)).toContain("hitFilter=never");
    expect(lastPolicyUrl(fetch)).toContain("logState=NOT_EVALUABLE");
  });

  it("shows the warning and the rows, never an empty or green table, when the ledger cannot be read", async () => {
    await mountVendor("CP", { unreadable: true });
    await choose(logSelect(), "Seen");
    const note = await screen.findByRole("alert", { name: "Seen in logs filter note" });
    expect(note.textContent).toContain("Log evidence unavailable; no rule can be told apart");
    expect(screen.getByText("450 rules found")).toBeTruthy();
    expect(screen.queryByText("No matching rules.")).toBeNull();
    expect(screen.getAllByText("RULE-ONE").length).toBeGreaterThan(0);
  });

  it("passes the same logState to the CSV download", async () => {
    const fetch = await mountVendor("CP");
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: () => "blob:rules", revokeObjectURL: () => undefined }));
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
    await choose(logSelect(), "Not seen in the covered period");
    fireEvent.click(await screen.findByRole("button", { name: "Export CSV (3 rules)" }));
    await waitFor(() => expect(click).toHaveBeenCalledTimes(1));
    const call = fetch.mock.calls.find(([url]) => String(url).includes("/rules.csv"))!;
    expect(String(call[0])).toBe("/api/v2/policy/policies/policy-CP/rules.csv?q=&logState=NOT_SEEN_IN_COVERED_PERIOD");
  });
});
