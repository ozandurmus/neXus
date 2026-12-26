import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyInsightsTab } from "../src/product-modules/policy/PolicyInsightsTab";
import { queueOfView, type InsightsViewSlug } from "../src/product-modules/policy/policyInsightActions";
import { parseInsightsQueue } from "../src/product-modules/policy/policyInsightsDeepLink";
import type { PolicyInsight, PolicyInsightCounts, PolicyInsightsPage } from "../src/auth/adminApi";

/** The layout of the Insights tab: warnings, the cards, one view for the chosen card, the explanations closed at the bottom. */
beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date("2026-12-01T10:00:00Z")); });
afterEach(() => { cleanup(); vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); window.localStorage.clear(); });

const counts: PolicyInsightCounts = { rules: 10, decided: 4, upToWithLogs: 7, logResolvable: 3, collectionResolvable: 1, notResolvable: 2, notReadable: 4, waiting: 2,
  notDecidable: [], waitingRules: [], hitsCollected: 6, hitsMissing: 4, disabledRules: 1, outsideSecurityRules: 2 };
const disabled: PolicyInsight = { insightId: "22222222-2222-2222-2222-222222222222", insightType: "I8", evidenceGrade: "PROVEN", insightScope: "package",
  rules: [{ ruleId: "r3", number: 3, name: "RULE-ALPHA-03", insightRole: "subject" }], objectIds: [],
  raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NONE" }, insightCaveats: [], evidence: ["Rule is disabled."], counter: {} };
const page = (over: Partial<PolicyInsightsPage> = {}): PolicyInsightsPage => ({ vendor: "CP", supported: true, insights: [disabled], counts, total: 1, page: 0, pageSize: 200, days: 90,
  complete: true, collectedAt: "2026-12-01T08:00:00Z", byType: { I8: 1 }, byGrade: { PROVEN: 1 }, ...over } as unknown as PolicyInsightsPage);

type Risky = { broad: number; anySource: number } | "failure" | "loading";

function mount({ risky = { broad: 68, anySource: 63 } as Risky, over = {} as Partial<PolicyInsightsPage>, initialQueue = undefined as InsightsViewSlug | undefined, onQueueChange = vi.fn() } = {}) {
  const urls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), "http://localhost");
    urls.push(`${url.pathname}${url.search} ${String(init?.body ?? "")}`);
    if (url.pathname.endsWith("/risky-rules")) {
      if (risky === "loading") return new Promise<Response>(() => {});
      if (risky === "failure") return new Response(JSON.stringify({ error: "failed" }), { status: 500 });
      return new Response(JSON.stringify({
        vendor: "CP", supported: true, complete: true, assessed: 90, notAssessed: 0,
        lists: ["ANY_SOURCE", "ANY_DESTINATION", "ANY_SERVICE", "ANY_ALL", "BROAD_ACCESS", "HIGH_RISK_SERVICE"]
          .map(id => ({ id, notEvaluable: 0, count: id === "BROAD_ACCESS" ? risky.broad : id === "ANY_SOURCE" ? risky.anySource : 0 })),
        riskList: url.searchParams.get("list"), riskState: url.searchParams.get("state"), page: 0, pageSize: 100, total: 0, rows: [], objects: [],
      }), { status: 200 });
    }
    if (url.pathname.endsWith("/proposals")) return new Response(JSON.stringify({ proposals: [] }), { status: 200 });
    return new Response(JSON.stringify(page(over)), { status: 200 });
  }));
  render(<ThemeProvider theme={m3Theme}><PolicyInsightsTab policy="p1" openRule={vi.fn()} initialQueue={initialQueue} onQueueChange={onQueueChange} /></ThemeProvider>);
  return { urls, onQueueChange };
}

const card = (slug: string) => document.querySelector<HTMLElement>(`[data-queue-card="${slug}"]`)!;
const riskyView = () => document.querySelector<HTMLElement>("[data-risky-view]")!;
const strip = () => screen.findByRole("region", { name: "Action queues" });
const riskyRequests = (urls: string[]) => urls.filter(url => url.includes("/risky-rules?")).length;

it("draws the cards in the agreed order and says All insights is every finding", async () => {
  mount();
  const cards = (await strip()).querySelectorAll("[data-queue-card]");
  expect([...cards].map(el => el.getAttribute("data-queue-card"))).toEqual(
    ["decisions", "all", "risky", "broad", "expired", "disabled", "shadowed", "unused", "reorder", "objects", "not-evaluated", "proposals"]);
  expect(card("all")).toHaveTextContent("every finding");
  expect(card("all")).not.toHaveTextContent("sum of the cards");
});

it("shows one view at a time and keeps the risky list's tab across a card change", async () => {
  const { urls, onQueueChange } = mount();
  await strip();
  await waitFor(() => expect(card("risky")).toHaveTextContent("68 broad"));
  expect(card("risky")).toHaveTextContent("63 any source · by risk mark");
  expect(riskyView()).not.toBeVisible();
  expect(await screen.findByRole("table", { name: "Policy insights" })).toBeVisible();

  fireEvent.click(card("risky"));
  expect(onQueueChange).toHaveBeenLastCalledWith("risky");
  expect(card("risky")).toHaveAttribute("aria-pressed", "true");
  expect(riskyView()).toBeVisible();
  expect(screen.queryByRole("table", { name: "Policy insights" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Cleanup runs" })).toBeNull();
  fireEvent.click(screen.getByRole("tab", { name: "Broad access (68)" }));
  await waitFor(() => expect(urls.some(url => url.includes("list=BROAD_ACCESS"))).toBe(true));
  const asked = riskyRequests(urls);

  fireEvent.click(card("all"));
  expect(riskyView()).not.toBeVisible();
  expect(await screen.findByRole("table", { name: "Policy insights" })).toBeVisible();
  fireEvent.click(card("risky"));
  expect(screen.getByRole("tab", { name: "Broad access (68)" })).toHaveAttribute("aria-selected", "true");
  expect(riskyRequests(urls)).toBe(asked);
  expect(urls.some(url => url.includes("queue=risky") || url.includes('"risky"'))).toBe(false);
});

it("shows a true zero as zero", async () => {
  mount({ risky: { broad: 0, anySource: 0 } });
  await strip();
  await waitFor(() => expect(card("risky")).toHaveTextContent("0 broad"));
  expect(card("risky")).toHaveTextContent("0 any source");
  expect(card("risky")).not.toHaveTextContent("UNKNOWN");
});

it.each(["loading", "failure"] as const)("shows UNKNOWN on the risky card for a %s read, never zero", async (risky) => {
  mount({ risky });
  await strip();
  if (risky === "failure") await waitFor(() => expect(riskyView()).toHaveTextContent("Retry risky rules"));
  expect(card("risky")).toHaveTextContent("UNKNOWN any source · by risk mark");
  expect(card("risky")).not.toHaveTextContent("0 broad");
  expect(card("risky")).not.toHaveTextContent("0 any source");
});

it("opens on the risky rules from the address and asks for no risky queue", async () => {
  expect(parseInsightsQueue("risky")).toBe("risky");
  expect(queueOfView("risky")).toBeNull();
  const { urls } = mount({ initialQueue: "risky" });
  await strip();
  expect(card("risky")).toHaveAttribute("aria-pressed", "true");
  await waitFor(() => expect(riskyRequests(urls)).toBe(1));
  expect(riskyView()).toBeVisible();
  expect(screen.queryByRole("table", { name: "Policy insights" })).toBeNull();
  expect(urls.some(url => url.includes("queue=risky"))).toBe(false);
});

it("keeps the explanations present but closed", async () => {
  mount();
  await strip();
  const details = document.querySelector("[data-insights-explanations]")!;
  expect(details).not.toHaveAttribute("open");
  expect(details.querySelector("summary")).toHaveTextContent("How these results were calculated");
  expect(details).toContainElement(screen.getByLabelText("Package counts"));
  expect(screen.getByLabelText("Package counts")).not.toBeVisible();
  expect(details).toHaveTextContent("Each insight carries an evidence grade");
  expect(document.querySelector("[data-insights-intro=short]")).toBeVisible();
});

it("says an incomplete snapshot and old object evidence outside the closed section, once", async () => {
  mount({ over: { vendor: "PAN", complete: false,
    panObjects: { countsNote: "Objects counted.", scopes: [], oldestCollectedAt: "2026-11-01T10:00:00Z" } } as Partial<PolicyInsightsPage> });
  await strip();
  const incomplete = document.querySelector("[data-insights-snapshot-incomplete]")!;
  expect(incomplete).toBeVisible();
  expect(incomplete).toHaveTextContent("Snapshot incomplete");
  const stale = document.querySelector("[data-insights-stale]")!;
  expect(stale).toBeVisible();
  expect(stale).toHaveTextContent("Snapshot is 30 days old");
  expect(screen.getAllByText(/Snapshot is 30 days old/)).toHaveLength(1);
  expect(screen.getAllByText("Snapshot incomplete")).toHaveLength(1);
});
