import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyInsightsTab } from "../src/product-modules/policy/PolicyInsightsTab";
import { insightPaging, insightSeed, loadInsightPages, mergedInsights, missingInsightPages } from "../src/product-modules/policy/insightPages";
import type { PolicyInsight, PolicyInsightCounts, PolicyInsightsPage } from "../src/auth/adminApi";

// The insight list in pages: read one after another, a busy page asked for again, and a list with pages missing never shown as complete.

const counts: PolicyInsightCounts = {
  rules: 10, decided: 4, upToWithLogs: 7, logResolvable: 3, collectionResolvable: 1, notResolvable: 2, notReadable: 0, waiting: 0,
  notDecidable: [], waitingRules: [], hitsCollected: 10, hitsMissing: 0, disabledRules: 0, outsideSecurityRules: 0,
};
const finding = (n: number, insightType: "I1" | "I6" | "I10"): PolicyInsight => ({
  insightId: `id-${n}`, insightType, evidenceGrade: "PROVEN", insightScope: "package",
  rules: [{ ruleId: `r${n}`, number: n, name: `RULE-ALPHA-0${n}`, insightRole: "subject" }], objectIds: [],
  raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NONE" }, insightCaveats: [], evidence: ["Stored evidence."], counter: {},
});
// Two shadowed findings on page 0, two broad ones on page 1, one unused on page 2.
const PAGES = [[finding(1, "I1"), finding(2, "I1")], [finding(3, "I6"), finding(4, "I6")], [finding(5, "I10")]];
const body = (page: number, rows: PolicyInsight[] = PAGES[page] ?? [], total = 5): PolicyInsightsPage => ({
  vendor: "CP", supported: true, insights: rows, counts, total, page, pageSize: 2, days: 90, complete: true, collectedAt: "2026-11-23T08:00:00Z",
  byType: total === 5 ? { I1: 2, I6: 2, I10: 1 } : { I1: total }, byGrade: { PROVEN: total, SUPPORTED: 0, INDICATED: 0, NOT_ESTABLISHED: 0, NOT_EVALUABLE: 0 },
});
const ok = (value: unknown) => new Response(JSON.stringify(value), { status: 200 });
const busy = () => new Response(JSON.stringify({ error: "POLICY_BUSY" }), { status: 503 });
const listCalls = (mock: { mock: { calls: unknown[][] } }) => mock.mock.calls.map(c => String(c[0])).filter(u => u.includes("/insights?page="));
const pageOf = (url: string) => Number(new URL(url, "http://localhost").searchParams.get("page"));

function stub(answer: (page: number, url: string) => Response | Promise<Response>) {
  const fetchMock = vi.fn(async (url: string) => String(url).includes("/insights?page=") ? answer(pageOf(String(url)), String(url)) : ok(body(0)));
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}
const tab = (policy: string) => <ThemeProvider theme={m3Theme}><PolicyInsightsTab policy={policy} openRule={vi.fn()} /></ThemeProvider>;
const card = (slug: string) => document.querySelector<HTMLElement>(`[data-queue-card="${slug}"]`)!;
const notice = () => document.querySelector("[data-insights-incomplete]");

const waitMs = insightPaging.busyWaitMs;
beforeEach(() => { insightPaging.busyWaitMs = 1; });
afterEach(() => { insightPaging.busyWaitMs = waitMs; vi.unstubAllGlobals(); vi.restoreAllMocks(); window.localStorage.clear(); });

it("asks for a busy page again and the broad queue then lists its rows", async () => {
  let refusals = 2;
  const fetchMock = stub(page => page === 1 && refusals-- > 0 ? busy() : ok(body(page)));
  render(tab("p1"));
  await screen.findByRole("region", { name: "Action queues" });
  fireEvent.click(card("broad"));
  await waitFor(() => expect(card("unused")).toHaveTextContent(/d1by/));
  expect(within(screen.getByRole("table", { name: "Policy insights" })).getByText(/RULE-ALPHA-03/)).toBeInTheDocument();
  expect(card("broad")).toHaveTextContent("Broad scope2");
  expect(listCalls(fetchMock).map(pageOf)).toEqual([0, 1, 1, 1, 2]);
  expect(notice()).toBeNull();
});

it("reads the further pages one at a time", async () => {
  let running = 0, most = 0;
  const fetchMock = stub(async page => {
    running += 1; most = Math.max(most, running);
    await new Promise(resolve => setTimeout(resolve, 5));
    running -= 1;
    return ok(body(page));
  });
  render(tab("p1"));
  await screen.findByRole("region", { name: "Action queues" });
  await waitFor(() => expect(listCalls(fetchMock)).toHaveLength(3));
  expect(most).toBe(1);
});

it("says the list is incomplete when a page stays busy, shows no false zero and loads only the rest on request", async () => {
  let open = false;
  const fetchMock = stub(page => page > 0 && !open ? busy() : ok(body(page)));
  render(tab("p1"));
  await waitFor(() => expect(notice()).not.toBeNull());
  const alert = notice() as HTMLElement;
  expect(alert).toHaveAttribute("role", "alert");
  expect(alert).toHaveTextContent("Only 2 of 5 findings are loaded, so the counts are not complete.");
  // The server's own totals give these numbers; the rows behind them are not here.
  expect(card("all")).toHaveTextContent("All insights5");
  expect(card("broad")).toHaveTextContent("Broad scope2breakdown not complete");
  fireEvent.click(card("broad"));
  expect(document.querySelector('[data-subfilter="all_broad"]')).toHaveTextContent("All broad scope · UNKNOWN");
  expect(screen.queryByText("No insight matches this queue and sub-filter.")).toBeNull();
  expect(screen.getByText("No loaded finding matches this queue and sub-filter. The list is not complete.")).toBeInTheDocument();
  // One read and three retries of page 1, then the run stops: page 2 is not asked for.
  expect(listCalls(fetchMock).map(pageOf)).toEqual([0, 1, 1, 1, 1]);

  open = true;
  fireEvent.click(within(alert).getByRole("button", { name: "Load the rest" }));
  await waitFor(() => expect(document.querySelector('[data-subfilter="all_broad"]')).toHaveTextContent("All broad scope · 2"));
  await waitFor(() => expect(card("unused")).toHaveTextContent(/d1by/));
  expect(notice()).toBeNull();
  expect(listCalls(fetchMock).map(pageOf).slice(5)).toEqual([1, 2]);
});

it("keeps the other pages when one page fails for another reason", async () => {
  const fetchMock = stub(page => page === 1 ? new Response(JSON.stringify({ error: "INTERNAL" }), { status: 500 }) : ok(body(page)));
  render(tab("p1"));
  await waitFor(() => expect(notice()).toHaveTextContent("Only 3 of 5 findings are loaded"));
  expect(card("unused")).toHaveTextContent(/d1by/);
  expect(listCalls(fetchMock).map(pageOf)).toEqual([0, 1, 2]);
});

it("goes on reading the report when the type filter changes while pages are loading", async () => {
  let release: (() => void) | null = null;
  const fetchMock = stub(async page => {
    if (page === 1 && !release) await new Promise<void>(resolve => { release = resolve; });
    return ok(body(page));
  });
  render(tab("p1"));
  await screen.findByRole("region", { name: "Action queues" });
  await waitFor(() => expect(release).not.toBeNull());
  fireEvent.click(screen.getByText(/I1 Fully shadowed, same action: 2/));
  await waitFor(() => expect(listCalls(fetchMock).some(u => u.includes("type=I1&"))).toBe(true));
  release!();
  await waitFor(() => expect(card("unused")).toHaveTextContent(/d1by/));
  expect(notice()).toBeNull();
});

it("drops the running read when the package changes and mixes no rows", async () => {
  let release: (() => void) | null = null;
  const other = [{ ...finding(9, "I1"), insightId: "id-other" }];
  const fetchMock = stub(async (page, url) => {
    if (url.includes("/policies/p2/")) return ok(body(0, other, 1));
    if (page === 1) await new Promise<void>(resolve => { release = resolve; });
    return ok(body(page));
  });
  const view = render(tab("p1"));
  await screen.findByRole("region", { name: "Action queues" });
  await waitFor(() => expect(release).not.toBeNull());
  view.rerender(tab("p2"));
  await waitFor(() => expect(card("all")).toHaveTextContent("All insights1"));
  release!();
  await new Promise(resolve => setTimeout(resolve, 20));
  expect(card("all")).toHaveTextContent("All insights1");
  expect(card("broad")).toHaveTextContent("Broad scope0");
  expect(listCalls(fetchMock).filter(u => u.includes("/policies/p1/")).map(pageOf)).toEqual([0, 1]);
  expect(notice()).toBeNull();
});

it("waits the server's five seconds between tries, keeps what it read and removes duplicates", async () => {
  insightPaging.busyWaitMs = waitMs;
  const seed = insightSeed("k", "p1", 90, body(0));
  const waits: number[] = [];
  let refusals = 1;
  await loadInsightPages(seed, async page => {
    if (page === 2 && refusals-- > 0) throw { status: 503, body: { error: "POLICY_BUSY" } };
    return body(page, page === 2 ? [PAGES[0][0], PAGES[2][0]] : PAGES[page]);
  }, new AbortController().signal, () => {}, async ms => { waits.push(ms); });
  expect(waits).toEqual([5000]);
  expect(missingInsightPages(seed)).toEqual([]);
  expect(mergedInsights(seed).map(i => i.insightId)).toEqual(["id-1", "id-2", "id-3", "id-4", "id-5"]);
});

it("asks for nothing more once aborted", async () => {
  const seed = insightSeed("k", "p1", 90, body(0));
  const controller = new AbortController();
  const read = vi.fn(async (page: number) => { controller.abort(); return body(page); });
  await loadInsightPages(seed, read, controller.signal, () => {});
  expect(read).toHaveBeenCalledTimes(1);
  expect(missingInsightPages(seed)).toEqual([1, 2]);
});
