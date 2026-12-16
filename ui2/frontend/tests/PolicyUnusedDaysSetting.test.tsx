import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyScreen } from "../src/product-modules/policy/PolicyScreen";
import { PolicyHygieneTab } from "../src/product-modules/policy/PolicyHygieneTab";
import { DEFAULT_THRESHOLD_NOTE, UnusedDaysContext } from "../src/product-modules/policy/unusedDaysSetting";
import { expandByText, findButtonByText, findByAria } from "./fastQueries";
import type { PolicyHygienePage, PolicyMetadata, PolicyPage } from "../src/auth/adminApi";

/** The "unused for N days" setting (V364) as the Policy screens start from it. Synthetic names only. */
const metadata: PolicyMetadata = { id: "policy-CP", name: "POL-CP-01", sourceId: "source-CP", sourceName: "FW-TANGO-04", vendor: "CP", containerId: "container-CP",
  containerName: "DOM-TANGO-01", collectedAt: "2026-11-20T00:00:00Z", artefactRef: "artifact-CP", ruleCount: 1, targets: [] };
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "X-Nexus-Masked": "true" } });
const rule = { id: "rule-1", uuid: "uuid-1", number: 1, name: "RULE-ONE", enabled: true, source: { refs: ["any-1"], negated: false }, destination: { refs: ["any-1"], negated: false },
  service: { refs: ["any-1"], negated: false }, application: { refs: [], negated: false }, action: "allow", log: "UNKNOWN", comment: "", extras: {} };
const settingsView = (unusedDays: number) => ({ expiring_horizon_days: 14, default_days: 14, min_days: 1, max_days: 90, unused_days: unusedDays, unused_default_days: 90,
  unused_min_days: 1, unused_max_days: 3650, snapshot_stale_hours: 24, snapshot_stale_default_hours: 24, snapshot_stale_min_hours: 1, snapshot_stale_max_hours: 168,
  snapshot_old_days: 7, snapshot_old_default_days: 7, snapshot_old_min_days: 1, snapshot_old_max_days: 90, updated_at: null, can_write: false });

/** `settings` answers the schedule-settings read: a number is that threshold, "fail" is a server error. */
function mockScreen(settings: number | "fail") {
  const fetch = vi.fn(async (input: string) => {
    if (input === "/api/v2/policy/schedule-settings") return settings === "fail" ? json({ message: "unavailable" }, 500) : json(settingsView(settings));
    if (input === "/api/v2/policy/devices") return json({ policies: [metadata], devices: [] });
    if (input === "/api/v2/policy/sources") return json({ sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName, vendor: metadata.vendor }], canCollect: false });
    if (input.startsWith("/api/v2/policy/tree")) {
      const params = new URL(input, "https://example.invalid").searchParams;
      if (params.get("container")) return json({ policies: [metadata] });
      if (params.get("source")) return json({ containers: [{ containerId: metadata.containerId, containerName: metadata.containerName }] });
      return json({ sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName, vendor: metadata.vendor }] });
    }
    if (input.includes("/hygiene?")) return json({ rows: [], counts: { shadowed: 0, conflict: 0, disabled: 0, unused: 0, expired: 0, broad: 0, unknown: 0 }, total: 0, page: 0, pageSize: 200, budgetReached: false, days: 90 });
    return json({ metadata, sections: [{ id: "s1", name: "SEC-ONE", source: "Shared", parentRuleId: null, rules: [rule], total: 1 }],
      objects: [{ id: "any-1", name: "ANY", type: "any", status: "RESOLVED" }], page: 0, pageSize: 200, total: 1 } as unknown as PolicyPage);
  });
  vi.stubGlobal("fetch", fetch);
  return fetch;
}
async function openPolicy() {
  await expandByText(metadata.sourceName);
  fireEvent.click(await findButtonByText(metadata.containerName));
  fireEvent.click(await findByAria(`Policy ${metadata.name}`));
  await waitFor(() => expect(document.querySelector(`[aria-label="Policy rulebase"]`)).not.toBeNull());
}
const usageSelect = () => screen.getByRole("combobox", { name: "Usage filter" });
const urls = (fetch: ReturnType<typeof vi.fn>) => fetch.mock.calls.map(([url]) => String(url));
const mountScreen = () => render(<ThemeProvider theme={m3Theme}><PolicyScreen /></ThemeProvider>);
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); window.history.replaceState(null, "", "/"); });

it.each([90, 180])("the unused preset reads 'Unused %i d' and asks the server for exactly that many days", async days => {
  const fetch = mockScreen(days);
  mountScreen();
  await openPolicy();
  await waitFor(() => expect(urls(fetch)).toContain("/api/v2/policy/schedule-settings"));
  fireEvent.mouseDown(usageSelect());
  const option = await screen.findByRole("option", { name: `Unused ${days} d` });
  expect((await screen.findAllByRole("option")).map(o => o.textContent)).toEqual(
    ["All usage evidence", `Unused ${days} d`, "Unused N days", "No hits recorded (0 hits)", "Hit in last 30 d"]);
  fireEvent.click(option);
  await waitFor(() => expect(urls(fetch).some(url => url.includes(`hitFilter=inactive&days=${days}`))).toBe(true));
  expect(screen.queryByText(DEFAULT_THRESHOLD_NOTE)).toBeNull();
});

it("with the setting at 90 a request that names no hit filter carries no days, exactly as before", async () => {
  const fetch = mockScreen(90);
  mountScreen();
  await openPolicy();
  expect(urls(fetch).filter(url => url.includes("/api/v2/policy/policies/")).every(url => !url.includes("days="))).toBe(true);
  expect(urls(fetch).filter(url => url === "/api/v2/policy/schedule-settings")).toHaveLength(1);
});

it("the custom 'Days without hits' field starts from the setting and overrides it", async () => {
  const fetch = mockScreen(180);
  mountScreen();
  await openPolicy();
  await waitFor(() => expect(urls(fetch)).toContain("/api/v2/policy/schedule-settings"));
  fireEvent.mouseDown(usageSelect());
  fireEvent.click(await screen.findByRole("option", { name: "Unused N days" }));
  await waitFor(() => expect(screen.getByLabelText("Days without hits")).toHaveValue(180));
  await waitFor(() => expect(urls(fetch).some(url => url.includes("hitFilter=inactive&days=180"))).toBe(true));
  fireEvent.change(screen.getByLabelText("Days without hits"), { target: { value: "30" } });
  await waitFor(() => expect(urls(fetch).some(url => url.includes("hitFilter=inactive&days=30"))).toBe(true));
  expect(screen.getByLabelText("Days without hits")).toHaveValue(30);
});

it("an unreadable setting falls back to 180 and says 'default threshold in use'", async () => {
  const fetch = mockScreen("fail");
  mountScreen();
  await openPolicy();
  await waitFor(() => expect(urls(fetch)).toContain("/api/v2/policy/schedule-settings"));
  fireEvent.mouseDown(usageSelect());
  fireEvent.click(await screen.findByRole("option", { name: "Unused 180 d" }));
  await waitFor(() => expect(urls(fetch).some(url => url.includes("hitFilter=inactive&days=180"))).toBe(true));
  expect(await screen.findByText(DEFAULT_THRESHOLD_NOTE)).toBeInTheDocument();
  expect(DEFAULT_THRESHOLD_NOTE).toMatch(/^Default threshold in use/);
});

const emptyPage: PolicyHygienePage = { rows: [], counts: { shadowed: 0, conflict: 0, disabled: 0, unused: 0, expired: 0, broad: 0, unknown: 0 }, total: 0, page: 0, pageSize: 200, budgetReached: false, days: 90 };
const hygieneFetch = () => { const fetch = vi.fn(async () => json(emptyPage)); vi.stubGlobal("fetch", fetch); return fetch; };
const hygieneUrls = (fetch: ReturnType<typeof vi.fn>) => fetch.mock.calls.map(([url]) => String(url)).filter(url => url.includes("/hygiene"));
const mountTab = (setting: { days: number; loaded: boolean; isDefault: boolean } | null) => render(<ThemeProvider theme={m3Theme}>{setting
  ? <UnusedDaysContext.Provider value={setting}><PolicyHygieneTab policy="p1" openRule={vi.fn()} openObject={vi.fn()} /></UnusedDaysContext.Provider>
  : <PolicyHygieneTab policy="p1" openRule={vi.fn()} openObject={vi.fn()} />}</ThemeProvider>);

it("the Hygiene tab starts from 180 without a setting and from the stored value with one", async () => {
  const lone = hygieneFetch();
  const first = mountTab(null);
  await waitFor(() => expect(hygieneUrls(lone).length).toBeGreaterThan(0));
  expect(screen.getByLabelText("Unused threshold (days)")).toHaveValue(180);
  expect(hygieneUrls(lone).every(url => url.includes("days=180"))).toBe(true);
  first.unmount();
  const stored = hygieneFetch();
  mountTab({ days: 120, loaded: true, isDefault: false });
  await waitFor(() => expect(hygieneUrls(stored).length).toBeGreaterThan(0));
  expect(screen.getByLabelText("Unused threshold (days)")).toHaveValue(120);
  expect(hygieneUrls(stored).every(url => url.includes("days=120"))).toBe(true);
  expect(screen.queryByTestId("unused-days-default-note")).toBeNull();
});

it("the Hygiene tab waits for the setting before it asks, and the field overrides it", async () => {
  const fetch = hygieneFetch();
  const view = mountTab({ days: 90, loaded: false, isDefault: false });
  await new Promise(resolve => setTimeout(resolve, 20));
  expect(hygieneUrls(fetch)).toHaveLength(0);
  view.rerender(<ThemeProvider theme={m3Theme}><UnusedDaysContext.Provider value={{ days: 365, loaded: true, isDefault: false }}>
    <PolicyHygieneTab policy="p1" openRule={vi.fn()} openObject={vi.fn()} /></UnusedDaysContext.Provider></ThemeProvider>);
  await waitFor(() => expect(hygieneUrls(fetch).some(url => url.includes("days=365"))).toBe(true));
  fireEvent.change(screen.getByLabelText("Unused threshold (days)"), { target: { value: "45" } });
  await waitFor(() => expect(hygieneUrls(fetch).some(url => url.includes("days=45"))).toBe(true));
});

it("the Hygiene tab says 'default threshold in use' when the setting could not be read", async () => {
  hygieneFetch();
  mountTab({ days: 90, loaded: true, isDefault: true });
  expect(await screen.findByTestId("unused-days-default-note")).toHaveTextContent(DEFAULT_THRESHOLD_NOTE);
  expect(screen.getByLabelText("Unused threshold (days)")).toHaveValue(90);
  fireEvent.change(screen.getByLabelText("Unused threshold (days)"), { target: { value: "30" } });
  await waitFor(() => expect(screen.queryByTestId("unused-days-default-note")).toBeNull());
});
