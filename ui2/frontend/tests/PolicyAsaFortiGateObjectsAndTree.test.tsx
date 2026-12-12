import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyDomainTab, objectTypes } from "../src/product-modules/policy/PolicyDomainTabs";
import { PolicyScreen } from "../src/product-modules/policy/PolicyScreen";
import { expandByText, openPicker, findButtonByText, findByAria } from "./fastQueries";
import type { PolicyInventoryObject, PolicyMetadata, PolicyObjectPage, PolicyPage } from "../src/auth/adminApi";

const metadataFor = (vendor: string, containerName: string): PolicyMetadata => ({ id: "policy-1", name: "POL-ALPHA-01", sourceId: "source-1", sourceName: "FW-TANGO-04",
  vendor, containerId: "container-1", containerName, collectedAt: "2026-11-20T00:00:00Z", artefactRef: "artifact-1", ruleCount: 1, targets: [] });
const base = { values: ["192.0.2.10"], members: [], emptyGroup: false, singleMember: false, unused: null, ruleCount: 1, groupCount: 0, usageComplete: false, usageReasons: [], unusedReasons: [] };
const objectPage = (gap: string): PolicyObjectPage => ({ page: 0, pageSize: 200, total: 3, types: [{ type: "address", status: "RESOLVED", collectedAt: "2026-11-20T00:00:00Z", objects: 2 }],
  usageGaps: [gap], objects: [
    { ...base, id: "o1", uid: "o1", name: "OBJ-EDGE-01", type: "address", duplicateId: "dup-a" },
    { ...base, id: "o2", uid: "o2", name: "OBJ-EDGE-02", type: "address", duplicateId: "dup-a", values: ["198.51.100.7"] },
    { ...base, id: "o3", uid: "o3", name: "OBJ-WINDOW-01", type: "schedule", duplicateId: null, values: [] },
  ] as PolicyInventoryObject[] });
const usageBody = { object: { id: "o1", name: "OBJ-EDGE-01" }, rules: [{ policyId: "policy-1", policyName: "POL-ALPHA-01", layerRef: "l1", layerName: "SEC-ONE", ruleId: "r1", number: 1 }],
  groups: [], ruleCount: 1, groupCount: 0, usageComplete: false, usageReasons: [], page: 0, pageSize: 200 };
const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { "X-Nexus-Masked": "true" } });
function mountTab(metadata: PolicyMetadata, gap = "ASA_OUTSIDE") {
  const fetch = vi.fn(async (input: string) => json(input.includes("object-usage") ? usageBody : objectPage(gap)));
  vi.stubGlobal("fetch", fetch);
  render(<ThemeProvider theme={m3Theme}><PolicyDomainTab tab="Objects" metadata={metadata} policies={[metadata]} /></ThemeProvider>);
  return fetch;
}
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); window.history.replaceState(null, "", "/"); });

it.each([["ASA", "single", "Context: single", "Policy", "Access-group", "ASA_OUTSIDE"], ["FGT", "root", "VDOM: root", "Policy", "Section", "FGT_OUTSIDE"],
  ["CP", "DOM-TANGO-01", "Domain: DOM-TANGO-01", "Package", "Layer", "CP_NOTE"]])(
  "labels the %s Objects tab by its own container and filters address and schedule", async (vendor, container, caption, first, second, gap) => {
    const fetch = mountTab(metadataFor(vendor, container), gap);
    const table = await screen.findByRole("table", { name: "Policy objects" });
    expect(screen.getByText(caption)).toBeInTheDocument();
    expect(screen.getByText(`• ${gap}`)).toBeInTheDocument();
    expect(within(table).getAllByText("Duplicate set")).toHaveLength(2);
    fireEvent.mouseDown(screen.getByRole("combobox", { name: "Object type" }));
    const options = (await screen.findAllByRole("option")).map(o => o.textContent);
    expect(options).toEqual(expect.arrayContaining(["All types", "address", "schedule"]));
    fireEvent.click(screen.getByRole("option", { name: "address" }));
    await waitFor(() => expect(fetch.mock.calls.some(([url]) => String(url).includes("type=address"))).toBe(true));
    fireEvent.click(await screen.findByRole("button", { name: "Where used: OBJ-EDGE-01" }));
    const drawer = await screen.findByRole("dialog", { name: "Object usage" });
    const rules = await within(drawer).findByRole("table", { name: "Rules using object" });
    expect(within(rules).getAllByRole("columnheader").map(h => h.textContent?.trim())).toEqual([first, second, "Rule number"]);
  });

// The words PolicyQueryService.OBJECT_TYPE_WORDS accepts: any other Object type is refused with 400, so the dropdown offers these and no more.
const acceptedTypeWords = ["host", "network", "range", "group", "service", "service-group", "time", "access-role", "dynamic", "dns-domain", "zone",
  "address", "schedule", "address-group", "address-range", "any", "unresolved", "sdwan-zone", "asa-interfaces", "fgt-interfaces"];
it.each([["ASA", "single"], ["FGT", "root"]])("offers exactly the accepted Object type words on the %s Objects tab, also for a type the server reports outside them", async (vendor, container) => {
  const page = objectPage("GAP");
  const fetch = vi.fn(async (input: string) => json(input.includes("object-usage") ? usageBody : {
    ...page, types: [...page.types, { type: "service-tcp", status: "RESOLVED", collectedAt: "2026-11-20T00:00:00Z", objects: 1 }],
    objects: [...page.objects, { ...page.objects[0], id: "o9", uid: "o9", name: "OBJ-EDGE-09", type: "unlisted-type" }] }));
  vi.stubGlobal("fetch", fetch);
  const metadata = metadataFor(vendor, container);
  render(<ThemeProvider theme={m3Theme}><PolicyDomainTab tab="Objects" metadata={metadata} policies={[metadata]} /></ThemeProvider>);
  await screen.findByRole("table", { name: "Policy objects" });
  fireEvent.mouseDown(screen.getByRole("combobox", { name: "Object type" }));
  const options = (await screen.findAllByRole("option")).map(o => o.textContent);
  expect(options).toEqual(["All types", ...acceptedTypeWords]);
  expect([...objectTypes]).toEqual(acceptedTypeWords);
  for (const word of ["address-range", "asa-interfaces", "fgt-interfaces", "sdwan-zone"]) expect(options).toContain(word);
  fireEvent.click(screen.getByRole("option", { name: "schedule" }));
  await waitFor(() => expect(fetch.mock.calls.some(([url]) => String(url).includes("type=schedule"))).toBe(true));
  expect(fetch.mock.calls.every(([url]) => !String(url).includes("type=service-tcp") && !String(url).includes("type=unlisted-type"))).toBe(true);
});

const oldCaption = /Unused comes only from the management unused-object report/;
const newCaption = "A stored gateway configuration has no unused-object report, so unused objects are not evaluated here. Where used counts references in the stored access lists and policies only; it is never proof that an object is unused.";
const hygieneOptions = async () => {
  fireEvent.mouseDown(screen.getByRole("combobox", { name: "Hygiene" }));
  const names = (await screen.findAllByRole("option")).map(o => o.textContent);
  fireEvent.keyDown(screen.getByRole("listbox"), { key: "Escape" });
  return names;
};
it.each([["ASA", "single"], ["FGT", "root"]])("does not offer an always-empty Unused filter or promise a management report on the %s Objects tab", async (vendor, container) => {
  mountTab(metadataFor(vendor, container));
  await screen.findByRole("table", { name: "Policy objects" });
  expect(await hygieneOptions()).toEqual(["All objects", "Duplicates", "Empty groups", "Single-member groups"]);
  expect(screen.getByText(newCaption)).toBeInTheDocument();
  expect(screen.queryByText(oldCaption)).toBeNull();
  expect(screen.getAllByText("Unused: not proven").length).toBeGreaterThan(0);
  fireEvent.click(await screen.findByRole("button", { name: "Where used: OBJ-EDGE-01" }));
  const drawer = await screen.findByRole("dialog", { name: "Object usage" });
  await within(drawer).findByRole("table", { name: "Rules using object" });
  expect(drawer.textContent ?? "").not.toMatch(/management/i);
});
it.each([["ASA", "single"], ["FGT", "root"]])("shows the gateway wording for an object with no references on the %s tab", async (vendor, container) => {
  const fetch = vi.fn(async (input: string) => json(input.includes("object-usage") ? { ...usageBody, rules: [], ruleCount: 0, usageComplete: true } : objectPage("GAP")));
  vi.stubGlobal("fetch", fetch);
  const metadata = metadataFor(vendor, container);
  render(<ThemeProvider theme={m3Theme}><PolicyDomainTab tab="Objects" metadata={metadata} policies={[metadata]} /></ThemeProvider>);
  fireEvent.click(await screen.findByRole("button", { name: "Where used: OBJ-EDGE-01" }));
  const drawer = await screen.findByRole("dialog", { name: "Object usage" });
  expect(await within(drawer).findByText("No references. Counted from the stored access lists and policies only; not proof of non-use.")).toBeInTheDocument();
  expect(drawer.textContent ?? "").not.toMatch(/management/i);
});
it("falls back to no hygiene filter when a container keeps an Unused selection but is a gateway", async () => {
  const fetch = vi.fn(async (input: string) => json(input.includes("object-usage") ? usageBody : objectPage("GAP")));
  vi.stubGlobal("fetch", fetch);
  const cp = metadataFor("CP", "DOM-TANGO-01"), asa = metadataFor("ASA", "single");
  const view = render(<ThemeProvider theme={m3Theme}><PolicyDomainTab tab="Objects" metadata={cp} policies={[cp]} /></ThemeProvider>);
  await screen.findByRole("table", { name: "Policy objects" });
  fireEvent.mouseDown(screen.getByRole("combobox", { name: "Hygiene" }));
  fireEvent.click(await screen.findByRole("option", { name: "Unused" }));
  await waitFor(() => expect(fetch.mock.calls.some(([url]) => String(url).includes("hygiene=unused"))).toBe(true));
  fetch.mockClear();
  view.rerender(<ThemeProvider theme={m3Theme}><PolicyDomainTab tab="Objects" metadata={asa} policies={[asa]} /></ThemeProvider>);
  await waitFor(() => expect(fetch).toHaveBeenCalled());
  expect(fetch.mock.calls.every(([url]) => !String(url).includes("hygiene=unused"))).toBe(true);
  expect((screen.getByRole("combobox", { name: "Hygiene" }).parentElement?.querySelector("input.MuiSelect-nativeInput") as HTMLInputElement).value).toBe("");
});
it("keeps the Unused filter and the management-report caption on the CP Objects tab", async () => {
  mountTab(metadataFor("CP", "DOM-TANGO-01"), "CP_NOTE");
  await screen.findByRole("table", { name: "Policy objects" });
  expect(await hygieneOptions()).toEqual(["All objects", "Unused", "Duplicates", "Empty groups", "Single-member groups"]);
  expect(screen.getByText(oldCaption)).toBeInTheDocument();
  expect(screen.queryByText(newCaption)).toBeNull();
});

function mockTree(vendor: string) {
  const metadata = metadataFor(vendor, vendor === "ASA" ? "single" : vendor === "FGT" ? "root" : "DOM-TANGO-01");
  const rule = { id: "rule-1", uuid: "uuid-1", number: 1, name: "RULE-ONE", enabled: true, source: { refs: ["any-1"], negated: false }, destination: { refs: ["any-1"], negated: false },
    service: { refs: ["any-1"], negated: false }, application: { refs: [], negated: false }, action: "allow", log: "UNKNOWN", comment: "", extras: {} };
  const page: PolicyPage = { metadata, sections: [{ id: "s1", name: "SEC-ONE", source: "Shared", parentRuleId: null, rules: [rule], total: 1 }],
    objects: [{ id: "any-1", name: "ANY", type: "any", status: "RESOLVED" }], page: 0, pageSize: 200, total: 1 } as unknown as PolicyPage;
  vi.stubGlobal("fetch", vi.fn(async (input: string) => {
    if (input === "/api/v2/policy/devices") return json({ policies: [metadata], devices: [] });
    if (input === "/api/v2/policy/sources") return json({ sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName, vendor }], canCollect: false });
    if (input.startsWith("/api/v2/policy/tree")) {
      const params = new URL(input, "https://example.invalid").searchParams;
      return json(params.get("container") ? { policies: [metadata] } : params.get("source") ? { containers: [{ containerId: metadata.containerId, containerName: metadata.containerName }] }
        : { sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName, vendor }] });
    }
    return json(page);
  }));
  return metadata;
}
async function openPolicy(metadata: PolicyMetadata) {
  render(<ThemeProvider theme={m3Theme}><PolicyScreen /></ThemeProvider>);
  await expandByText(metadata.sourceName);
  fireEvent.click(await findButtonByText(metadata.containerName));
  fireEvent.click(await findByAria(`Policy ${metadata.name}`));
  await screen.findByRole("region", { name: "Policy rulebase" });
}
it.each([["ASA", "ASA", "Cisco ASA"], ["FGT", "FTNT", "FortiGate"]])("shows the %s source with its badge and caption and no management-package Installation", async (vendor, badge, caption) => {
  await openPolicy(mockTree(vendor));
  await openPicker();
  const group = screen.getByRole("group", { name: "Policy source" });
  expect(within(group).getByText(badge)).toBeInTheDocument();
  expect(within(group).getByText(new RegExp(`^${caption} · 1 containers`))).toBeInTheDocument();
  expect(within(group).queryByText(/^Management server ·/)).toBeNull();
  expect(screen.queryByRole("region", { name: "Installation" })).toBeNull();
});
it.each([["CP", "CP", "MDS"], ["PAN", "PAN", "Panorama"]])("keeps the %s Installation section and caption", async (vendor, badge, caption) => {
  await openPolicy(mockTree(vendor));
  await openPicker();
  const group = screen.getByRole("group", { name: "Policy source" });
  expect(within(group).getByText(badge)).toBeInTheDocument();
  expect(within(group).getByText(new RegExp(`^${caption} · 1 containers`))).toBeInTheDocument();
  expect(screen.getByRole("region", { name: "Installation" })).toBeInTheDocument();
});
