import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyScreen } from "../src/product-modules/policy/PolicyScreen";
import { expandByText, findButtonByText, findByAria, openPicker } from "./fastQueries";
import type { PolicyMetadata, PolicyPage } from "../src/auth/adminApi";

const CONTEXTS: Record<string, { source: string; container: string; policy: string }> = {
  CP: { source: "FW-TANGO-04", container: "DOM-TANGO-01", policy: "POL-CP-01" },
  PAN: { source: "FW-JULIET-06", container: "DG-JULIET-01", policy: "POL-PAN-01" },
  ASA: { source: "FW-BRAVO-02", container: "single", policy: "POL-ASA-01" },
  FGT: { source: "FW-ROMEO-03", container: "root", policy: "POL-FGT-01" },
};
const metadataFor = (vendor: string): PolicyMetadata => ({ id: `policy-${vendor}`, name: CONTEXTS[vendor].policy, sourceId: `source-${vendor}`, sourceName: CONTEXTS[vendor].source,
  vendor, containerId: `container-${vendor}`, containerName: CONTEXTS[vendor].container, collectedAt: "2026-12-02T00:00:00Z", artefactRef: `artifact-${vendor}`, ruleCount: 450, targets: [] });
const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { "X-Nexus-Masked": "true" } });
const rule = { id: "rule-1", uuid: "uuid-1", number: 1, name: "RULE-ONE", enabled: true, source: { refs: ["any-1"], negated: false }, destination: { refs: ["any-1"], negated: false },
  service: { refs: ["any-1"], negated: false }, application: { refs: [], negated: false }, action: "allow", log: "UNKNOWN", comment: "", extras: {} };

/** The expiring horizon the mocked rules page answers with; undefined = an older answer that does not carry it (14 then). */
let answeredHorizon: number | undefined;
function mockEstate(vendors: string[]) {
  const all = vendors.map(metadataFor);
  const fetch = vi.fn(async (input: string) => {
    if (input === "/api/v2/policy/devices") return json({ policies: all, devices: [] });
    if (input === "/api/v2/policy/sources") return json({ sources: all.map(m => ({ sourceId: m.sourceId, sourceName: m.sourceName, vendor: m.vendor })), canCollect: false });
    if (input.startsWith("/api/v2/policy/tree")) {
      const params = new URL(input, "https://example.invalid").searchParams;
      const container = params.get("container"), source = params.get("source");
      if (container) return json({ policies: all.filter(m => m.containerId === container) });
      if (source) return json({ containers: all.filter(m => m.sourceId === source).map(m => ({ containerId: m.containerId, containerName: m.containerName })) });
      return json({ sources: all.map(m => ({ sourceId: m.sourceId, sourceName: m.sourceName, vendor: m.vendor })) });
    }
    if (input.includes("/rules.csv")) return new Response("Policy,Rule number\r\n", { status: 200, headers: { "Content-Type": "text/csv" } });
    const id = decodeURIComponent(input.split("/api/v2/policy/policies/")[1]?.split("?")[0] ?? "");
    const metadata = all.find(m => m.id === id) ?? all[0];
    return json({ metadata, sections: [{ id: "s1", name: "SEC-ONE", source: "Shared", parentRuleId: null, rules: [rule], total: 1 }],
      objects: [{ id: "any-1", name: "ANY", type: "any", status: "RESOLVED" }], page: Number(new URL(input, "https://example.invalid").searchParams.get("page") ?? 0), pageSize: 200, total: 450, ...(answeredHorizon === undefined ? {} : { expiringHorizonDays: answeredHorizon }) } as unknown as PolicyPage);
  });
  vi.stubGlobal("fetch", fetch);
  return fetch;
}
async function openVendor(vendor: string) {
  const c = CONTEXTS[vendor];
  await expandByText(c.source);
  fireEvent.click(await findButtonByText(c.container));
  fireEvent.click(await findByAria(`Policy ${c.policy}`));
  await waitFor(() => expect(document.querySelector(`[aria-label="Policy rulebase"]`)).not.toBeNull());
}
const mountVendor = async (vendors: string[], open = vendors[0]) => {
  // The screen re-reads the open policy once per wall-clock minute; pin Date so a minute boundary cannot add a request mid-test.
  vi.useFakeTimers({ toFake: ["Date"], now: new Date("2026-12-05T10:00:10Z") });
  const fetch = mockEstate(vendors);
  render(<ThemeProvider theme={m3Theme}><PolicyScreen /></ThemeProvider>);
  await openVendor(open);
  return fetch;
};
const scheduleSelect = () => screen.getByRole("combobox", { name: "Time objects" });
const scheduleValue = () => (scheduleSelect().parentElement?.querySelector("input.MuiSelect-nativeInput") as HTMLInputElement).value;
const usageSelect = () => screen.getByRole("combobox", { name: "Usage filter" });
const choose = async (select: HTMLElement, name: string) => { fireEvent.mouseDown(select); fireEvent.click(await screen.findByRole("option", { name })); };
const policyUrls = (fetch: ReturnType<typeof vi.fn>) => fetch.mock.calls.map(([url]) => String(url)).filter(url => url.includes("/api/v2/policy/policies/") && !url.includes("/rules.csv") && !url.includes("rule-usage-ledger"));
const lastPolicyUrl = (fetch: ReturnType<typeof vi.fn>) => policyUrls(fetch).at(-1) ?? "";
afterEach(() => { answeredHorizon = undefined; vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); window.history.replaceState(null, "", "/"); });

it.each(["CP", "PAN"])("offers the six time presets on a %s policy and sends exactly today's request for All rules", async vendor => {
  const fetch = await mountVendor([vendor]);
  expect(scheduleSelect()).not.toHaveAttribute("aria-disabled", "true");
  expect(scheduleValue()).toBe("");
  expect(screen.queryByText(/Time objects are not mapped for/)).toBeNull();
  expect(screen.queryByRole("status", { name: "Time objects filter note" })).toBeNull();
  expect(policyUrls(fetch)).toEqual([`/api/v2/policy/policies/policy-${vendor}?page=0&q=`]);
  fireEvent.mouseDown(scheduleSelect());
  expect((await screen.findAllByRole("option")).map(o => o.textContent)).toEqual(
    ["All rules", "Time-limited", "Active now", "Not yet active", "Expired", "Expiring within 14 days", "Recurring"]);
});

it.each([
  ["Time-limited", "time%3D'bound'"], ["Active now", "schedule%3D'active'"], ["Not yet active", "schedule%3D'upcoming'"],
  ["Expired", "schedule%3D'expired'"], ["Expiring within 14 days", "expiring%3Dtrue"], ["Recurring", "recurring%3Dtrue"],
])("choosing %s refetches the rules with the one clause and says what the filter does not list", async (label, encoded) => {
  const fetch = await mountVendor(["CP"]);
  await choose(scheduleSelect(), label);
  await waitFor(() => expect(lastPolicyUrl(fetch)).toBe(`/api/v2/policy/policies/policy-CP?page=0&q=${encoded}`));
  const note = await screen.findByRole("status", { name: "Time objects filter note" });
  expect(note).toHaveTextContent("Schedules evaluated as of ");
  expect(note).toHaveTextContent("Rules whose schedule could not be read are not listed by any time filter.");
});

it("ANDs the preset to a typed query in parentheses and returns to the bare request for All rules", async () => {
  const fetch = await mountVendor(["CP"]);
  fireEvent.change(screen.getByLabelText("Rule query"), { target: { value: "action='accept'" } });
  await waitFor(() => expect(lastPolicyUrl(fetch)).toBe("/api/v2/policy/policies/policy-CP?page=0&q=action%3D'accept'"));
  await choose(scheduleSelect(), "Expired");
  await waitFor(() => expect(lastPolicyUrl(fetch)).toBe("/api/v2/policy/policies/policy-CP?page=0&q=(action%3D'accept')%20AND%20schedule%3D'expired'"));
  await choose(scheduleSelect(), "All rules");
  await waitFor(() => expect(lastPolicyUrl(fetch)).toBe("/api/v2/policy/policies/policy-CP?page=0&q=action%3D'accept'"));
  expect(screen.queryByRole("status", { name: "Time objects filter note" })).toBeNull();
});

it("combines with a usage preset and the typed query", async () => {
  const fetch = await mountVendor(["CP"]);
  await choose(usageSelect(), "Hit in last 30 d");
  await choose(scheduleSelect(), "Recurring");
  await waitFor(() => expect(lastPolicyUrl(fetch)).toBe("/api/v2/policy/policies/policy-CP?page=0&q=(lasthit.days%3C30)%20AND%20recurring%3Dtrue"));
});

it("exports the CSV with the same query as the table", async () => {
  const fetch = await mountVendor(["CP"]);
  const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
  vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: () => "blob:rules", revokeObjectURL: () => undefined }));
  await choose(scheduleSelect(), "Expired");
  await waitFor(() => expect(lastPolicyUrl(fetch)).toContain("q=schedule%3D'expired'"));
  fireEvent.click(await screen.findByRole("button", { name: "Export CSV (450 rules)" }));
  await waitFor(() => expect(click).toHaveBeenCalledTimes(1));
  const csv = fetch.mock.calls.map(([url]) => String(url)).find(url => url.includes("/rules.csv"));
  expect(csv).toBe("/api/v2/policy/policies/policy-CP/rules.csv?q=schedule%3D'expired'");
});

it("returns to page 0 when the preset changes", async () => {
  const fetch = await mountVendor(["CP"]);
  await waitFor(() => expect(screen.getByRole("button", { name: "Go to next page" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Go to next page" }));
  await waitFor(() => expect(lastPolicyUrl(fetch)).toBe("/api/v2/policy/policies/policy-CP?page=1&q="));
  await choose(scheduleSelect(), "Active now");
  await waitFor(() => expect(lastPolicyUrl(fetch)).toBe("/api/v2/policy/policies/policy-CP?page=0&q=schedule%3D'active'"));
});

it.each([["ASA", "Cisco ASA"], ["FGT", "FortiGate"]])("disables the Time objects filter for a %s policy and names the vendor", async (vendor, name) => {
  const fetch = await mountVendor([vendor]);
  expect(scheduleSelect()).toHaveAttribute("aria-disabled", "true");
  expect(scheduleValue()).toBe("");
  expect(screen.getByText(`Time objects are not mapped for ${name} yet, so time filters cannot match`)).toBeInTheDocument();
  expect(policyUrls(fetch).every(url => !/schedule|expiring|recurring|time%3D/.test(url))).toBe(true);
});

it("resets a preset chosen on a Check Point policy when an ASA policy is opened, and re-enables it for Check Point", async () => {
  const fetch = await mountVendor(["CP", "ASA"], "CP");
  await choose(scheduleSelect(), "Expired");
  await waitFor(() => expect(policyUrls(fetch).some(url => url.includes("schedule%3D'expired'"))).toBe(true));
  fetch.mockClear();
  await openVendor("ASA");
  await waitFor(() => expect(policyUrls(fetch).some(url => url.includes("policy-ASA"))).toBe(true));
  await waitFor(() => expect(scheduleSelect()).toHaveAttribute("aria-disabled", "true"));
  expect(scheduleValue()).toBe("");
  expect(policyUrls(fetch).every(url => !url.includes("schedule%3D"))).toBe(true);
  // The Check Point container was left open by the first selection; pick its policy again.
  await openPicker();
  fireEvent.click(await findByAria(`Policy ${CONTEXTS.CP.policy}`));
  await waitFor(() => expect(policyUrls(fetch).some(url => url.includes("policy-CP"))).toBe(true));
  await waitFor(() => expect(scheduleSelect()).not.toHaveAttribute("aria-disabled", "true"));
  expect(scheduleValue()).toBe("");
});

it.each([[1, "1 day"], [30, "30 days"], [90, "90 days"]])("prints the horizon the rules page was answered with (%i): the menu label and the sentence say %s", async (horizon, words) => {
  answeredHorizon = horizon;
  await mountVendor(["CP"]);
  fireEvent.mouseDown(scheduleSelect());
  expect((await screen.findAllByRole("option")).map(o => o.textContent)).toEqual(
    ["All rules", "Time-limited", "Active now", "Not yet active", "Expired", `Expiring within ${words}`, "Recurring"]);
  fireEvent.click(screen.getByRole("option", { name: `Expiring within ${words}` }));
  await waitFor(() => expect(screen.getByText(`Rules whose time window ends within ${words}.`)).toBeInTheDocument());
  expect(screen.queryByText(/within 14 days/)).toBeNull();
});
