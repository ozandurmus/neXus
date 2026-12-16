import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyScreen } from "../src/product-modules/policy/PolicyScreen";
import { expandByText, findButtonByText, findByAria } from "./fastQueries";
import type { PolicyMetadata, PolicyPage } from "../src/auth/adminApi";

const CONTEXTS: Record<string, { source: string; container: string; policy: string }> = {
  CP: { source: "FW-TANGO-04", container: "DOM-TANGO-01", policy: "POL-CP-01" },
  PAN: { source: "FW-JULIET-06", container: "DG-JULIET-01", policy: "POL-PAN-01" },
  ASA: { source: "FW-BRAVO-02", container: "single", policy: "POL-ASA-01" },
  FGT: { source: "FW-ROMEO-03", container: "root", policy: "POL-FGT-01" },
};
const metadataFor = (vendor: string): PolicyMetadata => ({ id: `policy-${vendor}`, name: CONTEXTS[vendor].policy, sourceId: `source-${vendor}`, sourceName: CONTEXTS[vendor].source,
  vendor, containerId: `container-${vendor}`, containerName: CONTEXTS[vendor].container, collectedAt: "2026-11-20T00:00:00Z", artefactRef: `artifact-${vendor}`, ruleCount: 1, targets: [] });
const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { "X-Nexus-Masked": "true" } });
const rule = { id: "rule-1", uuid: "uuid-1", number: 1, name: "RULE-ONE", enabled: true, source: { refs: ["any-1"], negated: false }, destination: { refs: ["any-1"], negated: false },
  service: { refs: ["any-1"], negated: false }, application: { refs: [], negated: false }, action: "allow", log: "UNKNOWN", comment: "", extras: {} };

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
    const id = decodeURIComponent(input.split("/api/v2/policy/policies/")[1]?.split("?")[0] ?? "");
    const metadata = all.find(m => m.id === id) ?? all[0];
    return json({ metadata, sections: [{ id: "s1", name: "SEC-ONE", source: "Shared", parentRuleId: null, rules: [rule], total: 1 }],
      objects: [{ id: "any-1", name: "ANY", type: "any", status: "RESOLVED" }], page: 0, pageSize: 200, total: 1 } as unknown as PolicyPage);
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
const usageSelect = () => screen.getByRole("combobox", { name: "Usage filter" });
const usageValue = () => (usageSelect().parentElement?.querySelector("input.MuiSelect-nativeInput") as HTMLInputElement).value;
const policyUrls = (fetch: ReturnType<typeof vi.fn>) => fetch.mock.calls.map(([url]) => String(url)).filter(url => url.includes("/api/v2/policy/policies/"));
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); window.history.replaceState(null, "", "/"); });

it.each([["ASA", "Cisco ASA"], ["FGT", "FortiGate"]])("disables the Usage filter for a %s container and names the vendor", async (vendor, name) => {
  const fetch = mockEstate([vendor]);
  render(<ThemeProvider theme={m3Theme}><PolicyScreen /></ThemeProvider>);
  await openVendor(vendor);
  expect(usageSelect()).toHaveAttribute("aria-disabled", "true");
  expect(usageValue()).toBe("");
  expect(screen.getByText(`Hit counters are not read for ${name} in this phase, so usage filters cannot match`)).toBeInTheDocument();
  expect(screen.queryByLabelText("Days without hits")).toBeNull();
  expect(policyUrls(fetch).every(url => !url.includes("hitFilter"))).toBe(true);
});

it.each(["CP", "PAN"])("keeps the five usage choices enabled for a %s container", async vendor => {
  mockEstate([vendor]);
  render(<ThemeProvider theme={m3Theme}><PolicyScreen /></ThemeProvider>);
  await openVendor(vendor);
  expect(usageSelect()).not.toHaveAttribute("aria-disabled", "true");
  expect(screen.queryByText(/Hit counters are not read for/)).toBeNull();
  fireEvent.mouseDown(usageSelect());
  expect((await screen.findAllByRole("option")).map(o => o.textContent)).toEqual(
    ["All usage evidence", "Unused 180 d", "Unused N days", "No hits recorded (0 hits)", "Hit in last 30 d"]);
});

it("resets a preset chosen on a Check Point container when an ASA container is opened and sends no hit filter", async () => {
  // The screen re-reads the open policy once per wall-clock minute (schedule status refresh, with the active hit filter). Pin Date so a minute
  // boundary crossed on a slow machine cannot land a legitimate Check Point refresh after fetch.mockClear() below.
  vi.useFakeTimers({ toFake: ["Date"], now: new Date("2026-12-02T10:00:10Z") });
  const fetch = mockEstate(["CP", "ASA"]);
  render(<ThemeProvider theme={m3Theme}><PolicyScreen /></ThemeProvider>);
  await openVendor("CP");
  fireEvent.mouseDown(usageSelect());
  fireEvent.click(await screen.findByRole("option", { name: "Unused 180 d" }));
  await waitFor(() => expect(policyUrls(fetch).some(url => url.includes("hitFilter=inactive&days=180"))).toBe(true));
  fetch.mockClear();
  await openVendor("ASA");
  await waitFor(() => expect(policyUrls(fetch).some(url => url.includes("policy-ASA"))).toBe(true));
  await waitFor(() => expect(usageSelect()).toHaveAttribute("aria-disabled", "true"));
  expect(usageValue()).toBe("");
  expect(policyUrls(fetch).every(url => !url.includes("hitFilter"))).toBe(true);
});
