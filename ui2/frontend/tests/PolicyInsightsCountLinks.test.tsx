import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { handleInAppLinkClick, navigateTo } from "../src/app-shell/urlParams";
import { PolicyScreen } from "../src/product-modules/policy/PolicyScreen";
import { PolicyHygieneSummaryTable, type PolicyHygieneSummaryWithHa } from "../src/product-modules/policy/PolicyHygieneSummaryTable";
import { insightsLink, parseInsightsShow } from "../src/product-modules/policy/policyInsightsDeepLink";
import { ACTION_QUEUE_ORDER } from "../src/product-modules/policy/policyInsightActions";
import type { PolicyInsight, PolicyInsightCounts, PolicyInsightsPage } from "../src/auth/adminApi";

const AT = "2026-12-01T09:00:00Z";
const scrolled = vi.fn();
let originalScroll: typeof Element.prototype.scrollIntoView;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date("2026-12-01T12:00:00Z"));
  originalScroll = Element.prototype.scrollIntoView;
  Element.prototype.scrollIntoView = scrolled;
  scrolled.mockClear();
  window.history.replaceState(null, "", "/m/policy/rules?tab=insights");
});
afterEach(() => {
  Element.prototype.scrollIntoView = originalScroll;
  vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); window.localStorage.clear(); window.history.replaceState(null, "", "/");
});

const counts: PolicyInsightCounts = { rules: 10, decided: 4, upToWithLogs: 7, logResolvable: 3, collectionResolvable: 1, notResolvable: 2, notReadable: 0, waiting: 2,
  notDecidable: [], waitingRules: [], hitsCollected: 6, hitsMissing: 0, disabledRules: 2, outsideSecurityRules: 0 };
const insight = (id: string, type: "I1" | "I8", ruleId: string, name: string, grade = "PROVEN"): PolicyInsight => ({
  insightId: id, insightType: type, evidenceGrade: grade, insightScope: "package", rules: [{ ruleId, number: 3, name, insightRole: "subject" }], objectIds: [],
  raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NONE" }, insightCaveats: [], evidence: ["Synthetic evidence."], counter: {} }) as unknown as PolicyInsight;
const insights = (vendor: string): PolicyInsightsPage => ({ vendor, supported: true, counts, total: 3, page: 0, pageSize: 200, days: 90, complete: true, collectedAt: AT,
  insights: [insight("a0000000-0000-0000-0000-000000000001", "I8", "r3", "RULE-DISABLED-03"), insight("a0000000-0000-0000-0000-000000000002", "I8", "r4", "RULE-NE-04", "NOT_EVALUABLE"),
    insight("a0000000-0000-0000-0000-000000000003", "I1", "r5", "RULE-SHADOW-05")],
  byType: { I8: 2, I1: 1 }, byGrade: { PROVEN: 2, NOT_EVALUABLE: 1 } }) as unknown as PolicyInsightsPage;

const policy = (vendor: string) => ({ id: "p1", sourceId: "s1", sourceName: "MGR-BRAVO-01", vendor, containerId: "c1", containerName: "DOM-TANGO-01", name: "OBJ-POLICY-01",
  collectedAt: AT, artefactRef: "artifact-1", ruleCount: 10, accessRuleCount: 10, natRuleCount: 0, targets: [] });
const fleet = (vendor: string) => ({ insightFleetNote: "note", findingQueue: "expired", page: 0, pageSize: 50, total: 1, listed: 1, moreCount: 0, notCovered: [], packages: [{
  policyId: "p1", policyName: "OBJ-POLICY-01", vendor, sourceId: "s1", sourceName: "MGR-BRAVO-01", containerId: "c1", containerName: "DOM-TANGO-01", countStatus: "CURRENT",
  unknownReason: null, collectedAt: AT, snapshotCollectedAt: AT,
  cards: ACTION_QUEUE_ORDER.map(queue => ({ findingQueue: queue, count: queue === "disabled" || queue === "shadowed" ? 1 : 0, unknownReason: null,
    notEvaluableCount: queue === "disabled" ? 1 : null, notEvaluableRows: queue === "disabled" ? 1 : 0 })) }] });

/** The service of one package; `hold` keeps the insight read open, as a slow first load does. */
function serve(vendor: string, hold?: Promise<void>) {
  const fetch = vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200 });
    if (url.includes("/insight-fleet")) return json(fleet(vendor));
    if (url.includes("/hygiene-summary")) return json({ containers: [], totals: {}, rules: 0, pending: 0, days: 90 });
    if (url === "/api/v2/policy/sources") return json({ sources: [{ sourceId: "s1", sourceName: "MGR-BRAVO-01", vendor }], canCollect: false });
    if (url === "/api/v2/policy/devices") return json({ policies: [policy(vendor)], devices: [] });
    if (url.includes("/insights?")) { await hold; return json(insights(vendor)); }
    return json({});
  });
  vi.stubGlobal("fetch", fetch);
  return fetch;
}
/** The screen with the app shell's link handling, as App wraps it. */
const mount = () => render(<ThemeProvider theme={m3Theme}><div onClick={event => { handleInAppLinkClick(event); }}><PolicyScreen /></div></ThemeProvider>);
const fleetTable = () => screen.findByRole("table", { name: "Packages ranked by stored insight counts" });
const query = () => new URLSearchParams(window.location.search);
const card = (slug: string) => document.querySelector(`[data-queue-card=${slug}]`);
const insightTable = () => screen.findByRole("table", { name: "Policy insights" });

it.each(["CP", "PAN"])("one click on a count opens that package on that queue in place, shows loading, and Back returns to the table (%s)", async vendor => {
  let release: () => void = () => {};
  serve(vendor, new Promise<void>(resolve => { release = resolve; }));
  mount();
  fireEvent.click(within(await fleetTable()).getByRole("link", { name: "1 Disabled: Open in Insights" }));
  expect(query().get("policy_id")).toBe("p1");
  expect(query().get("queue")).toBe("disabled");
  expect(await screen.findByText("Loading insights…")).toBeInTheDocument();
  await act(async () => { release(); });
  const list = await insightTable();
  expect(within(list).getAllByText(/RULE-DISABLED-03/).length).toBeGreaterThan(0);
  expect(within(list).queryByText(/RULE-SHADOW-05/)).toBeNull();
  expect(card("disabled")).toHaveAttribute("aria-pressed", "true");
  expect(document.querySelector("[data-queue-count-note]")).not.toBeNull();
  await waitFor(() => expect(scrolled).toHaveBeenCalled());
  act(() => { window.history.back(); });
  expect(await fleetTable()).toBeInTheDocument();
  expect(query().get("policy_id")).toBeNull();
});

it("a link reaches a mounted Insights tab, a card click rewrites the address without reloading, and the address reopens the queue", async () => {
  const fetch = serve("CP");
  const view = mount();
  fireEvent.click(within(await fleetTable()).getByRole("link", { name: "1 Shadowed: Open in Insights" }));
  await insightTable();
  expect(card("shadowed")).toHaveAttribute("aria-pressed", "true");
  act(() => { navigateTo(insightsLink("p1", { queue: "disabled" })); });
  await waitFor(() => expect(card("disabled")).toHaveAttribute("aria-pressed", "true"));
  const reads = () => fetch.mock.calls.filter(([url]) => String(url).includes("/insights?")).length;
  await insightTable();
  const before = reads();
  fireEvent.click(card("shadowed")!);
  expect(query().get("queue")).toBe("shadowed");
  expect(card("shadowed")).toHaveAttribute("aria-pressed", "true");
  expect(reads()).toBe(before);
  view.unmount();
  mount();
  await insightTable();
  expect(card("shadowed")).toHaveAttribute("aria-pressed", "true");
});

it("'+N not evaluable' opens the queue on its not-evaluable rows", async () => {
  serve("CP");
  mount();
  fireEvent.click(within(await fleetTable()).getByRole("link", { name: "+1 not evaluable Disabled: Open in Insights" }));
  expect(query().get("insightShow")).toBe("not_evaluable");
  const list = await insightTable();
  expect(within(list).getAllByText(/RULE-NE-04/).length).toBeGreaterThan(0);
  expect(within(list).queryByText(/RULE-DISABLED-03/)).toBeNull();
  expect(document.querySelector("[data-subfilter=not_evaluable]")).toHaveAttribute("aria-pressed", "true");
  fireEvent.click(document.querySelector("[data-subfilter=all]")!);
  expect(query().get("insightShow")).toBeNull();
  expect(parseInsightsShow("NOT_EVALUABLE")).toBe("");
});

it("in the hygiene table a count link leaves the row's own open alone and is not swallowed", () => {
  const open = vi.fn(), bubbled = vi.fn();
  const row = { sourceId: "s1", sourceName: "MGR-BRAVO-01", vendor: "CP", containerId: "c1", containerName: "DOM-TANGO-01", snapshotAt: AT, state: "READY" as const, rules: 9,
    counts: { shadowed: 0, conflict: 0, disabled: 2, unused: 0, expired: 0, broad: 0, unknown: 0 } };
  const summary: PolicyHygieneSummaryWithHa = { containers: [row], totals: row.counts, rules: 9, pending: 0, days: 90 };
  render(<div onClick={event => { event.preventDefault(); bubbled(); }}><PolicyHygieneSummaryTable summary={summary} open={open} policyIdOf={() => "p1"} /></div>);
  fireEvent.click(screen.getByRole("link", { name: "2 disabled: Open in Insights" }));
  expect(bubbled).toHaveBeenCalledTimes(1);
  expect(open).not.toHaveBeenCalled();
  expect(screen.queryByRole("link", { name: /^0 / })).toBeNull();
  fireEvent.click(screen.getByText("DOM-TANGO-01"));
  expect(open).toHaveBeenCalledWith("c1", "s1");
});
