import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyInsightTrend, buildQueueChart, earlierLabel, flattenPages } from "../src/product-modules/policy/PolicyInsightTrend";
import type {
  InsightCountsAnswer, TrendPoint, TrendQueue, TrendQueueCount, TrendUnknownReason,
} from "../src/product-modules/policy/policyInsightTrendApi";
import { TREND_QUEUES } from "../src/product-modules/policy/policyInsightTrendApi";

// Ages are printed, so the clock is pinned (only Date is faked: waitFor keeps its real timers).
beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date("2026-12-17T12:00:00Z")); });
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

const T = (hours: number) => new Date(Date.parse("2026-12-15T00:00:00Z") + hours * 3_600_000).toISOString();

function queues(values: Partial<Record<TrendQueue, number | { unknown: TrendUnknownReason }>>, fill = 0): TrendQueueCount[] {
  return TREND_QUEUES.map(findingQueue => {
    const v = values[findingQueue] ?? fill;
    return typeof v === "number" ? { findingQueue, count: v, unknownReason: null } : { findingQueue, count: null, unknownReason: v.unknown };
  });
}

function point(at: string, values: Partial<Record<TrendQueue, number | { unknown: TrendUnknownReason }>>, extra: Partial<TrendPoint> = {}): TrendPoint {
  return {
    snapshotCollectedAt: at, countState: "COUNTED", notCountedReason: null, unusedDays: 180, expiringHorizonDays: 14, underCurrentSettings: true,
    seriesIndex: 0, seriesBreak: null, queues: queues(values), countedUnderOtherThresholds: [], ...extra,
  };
}

function gap(at: string, reason: "COLLECTION_INCOMPLETE" | "ENGINE_FAILED"): TrendPoint {
  return point(at, {}, { countState: "NOT_COUNTED", notCountedReason: reason, queues: [] });
}

function answer(points: TrendPoint[], extra: Partial<InsightCountsAnswer> = {}, trendExtra: Record<string, unknown> = {}): InsightCountsAnswer {
  return {
    policyId: "p1", vendor: "CP", supported: true, countStatus: "CURRENT", unusedDays: 180, expiringHorizonDays: 14, moreEarlier: false, nextBefore: null,
    trend: { trendNote: "note", pointCount: points.length, seriesCount: 1, points, series: [], earlierCollections: 0, earlierCapped: false, earlierDefinitionVersionHeaders: 0, ...trendExtra },
    ...extra,
  } as InsightCountsAnswer;
}

function mount(responses: InsightCountsAnswer[] | (() => Response)) {
  let call = 0;
  const fetchMock = vi.fn(async () => typeof responses === "function" ? responses() : new Response(JSON.stringify(responses[Math.min(call++, responses.length - 1)]), { status: 200 }));
  vi.stubGlobal("fetch", fetchMock);
  render(<ThemeProvider theme={m3Theme}><PolicyInsightTrend policy="p1" /></ThemeProvider>);
  return fetchMock;
}

const open = async () => { fireEvent.click(screen.getByRole("button", { name: /Trend over collections/ })); return screen.findByLabelText("Insights per queue at each collection").catch(() => null); };
const chart = (queue: TrendQueue) => document.querySelector(`[data-trend-chart=${queue}]`) as SVGElement;

it("is collapsed and reads nothing until it is opened", async () => {
  const fetchMock = mount([answer([point(T(0), { expired: 2 })])]);
  const toggle = screen.getByRole("button", { name: /Trend over collections/ });
  expect(toggle).toHaveAttribute("aria-expanded", "false");
  expect(fetchMock).not.toHaveBeenCalled();
  expect(screen.queryByLabelText("Insights per queue at each collection")).toBeNull();
  await open();
  expect(toggle).toHaveAttribute("aria-expanded", "true");
  expect(fetchMock).toHaveBeenCalledTimes(1);
  expect(String((fetchMock.mock.calls[0] as unknown[])[0])).toBe("/api/v2/policy/policies/p1/insight-counts");
});

it("prints as of on each point, the age of the newest collection and what the numbers count", async () => {
  mount([answer([point(T(0), { expired: 5, shadowed: 3 }), point(T(54), { expired: 4, shadowed: 3 })])]);
  const table = await open();
  expect(table).not.toBeNull();
  const rows = document.querySelectorAll("[data-trend-point]");
  expect(rows.length).toBe(2);
  expect(rows[0]).toHaveTextContent("as of 2026-12-15 03:00 GMT+3");
  expect(rows[1]).toHaveTextContent("as of 2026-12-17 09:00 GMT+3");
  // The newest point is 2026-12-17T06:00Z; the pinned clock is 12:00Z.
  expect(document.querySelector("[data-trend-newest]")).toHaveTextContent("6 h ago, the age of that collection");
  expect(screen.getByText(/Each number is the count of insights in that queue, as counted at that collection/)).toBeInTheDocument();
  const first = rows[0] as HTMLElement;
  expect(within(first).getByText("5")).toBeInTheDocument();
  expect(first.querySelector("[data-trend-cell=shadowed]")).toHaveTextContent("3");
});

it("gives each queue an accessible chart naming the first and last value and the number of collections", async () => {
  mount([answer([point(T(0), { expired: 5 }), point(T(6), { expired: 4 }), point(T(12), { expired: 1 })])]);
  await open();
  const label = chart("expired").getAttribute("aria-label") ?? "";
  expect(chart("expired")).toHaveAttribute("role", "img");
  expect(label).toContain("first value 5 as of 2026-12-15 03:00 GMT+3");
  expect(label).toContain("last value 1 as of 2026-12-15 15:00 GMT+3");
  expect(label).toContain("across 3 collections");
  expect(label).toContain("as counted at each collection");
  expect(document.querySelectorAll("[data-trend-chart]").length).toBe(6);
  expect(chart("expired").querySelectorAll("polyline").length).toBe(1);
  expect(chart("expired").querySelectorAll("circle").length).toBe(3);
});

it("draws a gap and a threshold break as visible breaks with their reason words and no line across them", async () => {
  const broken = point(T(24), { expired: 2 }, {
    unusedDays: 90, seriesIndex: 1, seriesBreak: { breakReason: "THRESHOLDS_CHANGED", before: { unusedDays: 180, expiringHorizonDays: 14 }, after: { unusedDays: 90, expiringHorizonDays: 14 } },
  });
  mount([answer([
    point(T(0), { expired: 5 }), point(T(6), { expired: 4 }), gap(T(12), "COLLECTION_INCOMPLETE"), point(T(18), { expired: 3 }),
    broken, point(T(30), { expired: 1 }, { unusedDays: 90, seriesIndex: 1 }),
  ])]);
  await open();
  const gapCell = document.querySelector("[data-trend-gap=COLLECTION_INCOMPLETE]") as HTMLElement;
  expect(gapCell).toHaveTextContent("NOT_COUNTED · COLLECTION_INCOMPLETE");
  expect(gapCell).toHaveTextContent("it is not zero");
  const breakRow = document.querySelector("[data-trend-break=THRESHOLDS_CHANGED]") as HTMLElement;
  expect(breakRow).toHaveTextContent("THRESHOLDS_CHANGED");
  expect(breakRow).toHaveTextContent("unused after 180 d · expiring within 14 d");
  expect(breakRow).toHaveTextContent("unused after 90 d · expiring within 14 d");
  expect(breakRow).toHaveTextContent("no line is drawn across this break");
  const svg = chart("expired");
  // Segments: [T0, T6] | gap | [T18] | break | [T24, T30]: two lines and the lone point is a dot only.
  expect(svg.querySelectorAll("[data-trend-segment]").length).toBe(3);
  expect(svg.querySelectorAll("polyline").length).toBe(2);
  expect(svg.querySelectorAll("circle").length).toBe(5);
  const gapMarker = svg.querySelector("[data-trend-marker=gap]") as SVGElement;
  expect(gapMarker.getAttribute("data-trend-reason")).toBe("COLLECTION_INCOMPLETE");
  expect(gapMarker).toHaveTextContent("COLLECTION_INCOMPLETE");
  const breakMarker = svg.querySelector("[data-trend-marker=break]") as SVGElement;
  expect(breakMarker).toHaveTextContent("THRESHOLDS_CHANGED");
  expect(chart("expired").getAttribute("aria-label")).toContain("2 breaks drawn");
});

it("never shows UNKNOWN as 0: the cell says UNKNOWN with its reason and the chart draws a break, not a dot", async () => {
  mount([answer([
    point(T(0), { unused: 4, expired: 1 }), point(T(6), { unused: { unknown: "NO_COUNTER_RETURNED" }, expired: { unknown: "NOT_EVALUABLE_FOR_PACKAGE" } }),
    point(T(12), { unused: 2, expired: 0 }),
  ])]);
  await open();
  const unknownCell = document.querySelectorAll("[data-trend-point]")[1].querySelector("[data-trend-cell=unused]") as HTMLElement;
  expect(unknownCell).toHaveTextContent("UNKNOWN");
  expect(unknownCell).toHaveTextContent("no hit counter returned");
  expect(unknownCell.textContent).not.toMatch(/(^|\D)0(\D|$)/);
  expect(unknownCell.querySelector("[data-trend-unknown=NO_COUNTER_RETURNED]")).not.toBeNull();
  const unusedSvg = chart("unused");
  expect(unusedSvg.querySelector("[data-trend-marker=unknown]")?.getAttribute("data-trend-reason")).toBe("NO_COUNTER_RETURNED");
  expect(unusedSvg.querySelectorAll("circle").length).toBe(2);
  expect(unusedSvg.querySelectorAll("polyline").length).toBe(0);
  // A genuine zero stays a zero, drawn as a point.
  const zeroCell = document.querySelectorAll("[data-trend-point]")[2].querySelector("[data-trend-cell=expired]") as HTMLElement;
  expect(zeroCell.textContent).toBe("0");
  expect(chart("expired").querySelectorAll("circle").length).toBe(2);
});

it("lists headers counted under other thresholds beside the point, never inside its numbers", async () => {
  const p = point(T(0), { expired: 5 }, { countedUnderOtherThresholds: [
    { unusedDays: 90, expiringHorizonDays: 14, countState: "COUNTED", notCountedReason: null },
    { unusedDays: 365, expiringHorizonDays: 30, countState: "NOT_COUNTED", notCountedReason: "ENGINE_FAILED" },
  ] });
  mount([answer([p])]);
  await open();
  const other = document.querySelector("[data-trend-other-thresholds]") as HTMLElement;
  expect(other).toHaveTextContent("counted under other thresholds: unused after 90 d · expiring within 14 d | unused after 365 d · expiring within 30 d (NOT_COUNTED, ENGINE_FAILED)");
  expect(document.querySelector("[data-trend-point]")?.querySelector("[data-trend-cell=expired]")).toHaveTextContent("5");
});

it("loads the next page with the before cursor when +N earlier is pressed and marks a break at the page boundary", async () => {
  const newestPage = answer([point(T(30), { expired: 2 }, { unusedDays: 90 }), point(T(36), { expired: 1 }, { unusedDays: 90 })],
    { moreEarlier: true, nextBefore: T(30) }, { earlierCollections: 2, earlierDefinitionVersionHeaders: 4 });
  const olderPage = answer([point(T(0), { expired: 9 }), point(T(6), { expired: 8 })], { moreEarlier: false, nextBefore: null });
  const fetchMock = mount([newestPage, olderPage]);
  await open();
  const button = await screen.findByRole("button", { name: "+2 earlier" });
  expect(document.querySelectorAll("[data-trend-point]").length).toBe(2);
  expect(screen.getByText(/4 earlier counts were made under an older counting definition and are not joined into this trend/)).toBeInTheDocument();
  fireEvent.click(button);
  await waitFor(() => expect(document.querySelectorAll("[data-trend-point]").length).toBe(4));
  expect(String((fetchMock.mock.calls[1] as unknown[])[0])).toBe(`/api/v2/policy/policies/p1/insight-counts?before=${encodeURIComponent(T(30))}`);
  const stamps = Array.from(document.querySelectorAll("[data-trend-point]")).map(r => r.getAttribute("data-trend-point"));
  expect(stamps).toEqual([T(0), T(6), T(30), T(36)]);
  expect(document.querySelectorAll("[data-trend-break=THRESHOLDS_CHANGED]").length).toBe(1);
  expect(screen.queryByRole("button", { name: /earlier$/ })).toBeNull();
  expect(chart("expired").getAttribute("aria-label")).toContain("across 4 collections");
});

it("says how many earlier collections exist and 'or more' when the server stopped counting", () => {
  expect(earlierLabel(3, false)).toBe("+3 earlier");
  expect(earlierLabel(400, true)).toBe("+400 or more earlier");
});

it("prints NOT_COUNTED_YET in words and draws no chart for a package never counted", async () => {
  mount([answer([], { countStatus: "NOT_COUNTED_YET" }, { pointCount: 0, seriesCount: 0 })]);
  await open();
  const empty = await screen.findByText(/NOT_COUNTED_YET: no collection of this package has been counted yet/);
  expect(empty).toHaveTextContent("an empty chart would read as no insights, and that is not known");
  expect(document.querySelector("svg")).toBeNull();
  expect(screen.queryByLabelText("Insights per queue at each collection")).toBeNull();
});

it("says NOT_COVERED for a vendor whose counts are not stored, and shows an error rather than an empty trend", async () => {
  mount([{ policyId: "p1", vendor: "ASA", supported: false, countStatus: "NOT_COVERED" } as InsightCountsAnswer]);
  await open();
  expect(await screen.findByText(/NOT_COVERED: stored counts are kept for Check Point and Palo Alto packages only/)).toBeInTheDocument();
  expect(document.querySelector("svg")).toBeNull();
});

it("shows a load failure as a failure, not as an empty trend", async () => {
  mount(() => new Response("{}", { status: 500 }));
  await open();
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent("The trend could not be loaded");
  expect(alert).toHaveTextContent("not a result of no change");
  expect(document.querySelector("svg")).toBeNull();
});

it("states when the current collection is not counted yet or the last count failed", async () => {
  mount([answer([point(T(0), { expired: 1 })], { countStatus: "OLDER_COLLECTION" })]);
  await open();
  expect(await screen.findByText(/The current collection of this package is not counted yet; the newest point is an earlier collection/)).toBeInTheDocument();
});

it("derives the chart segments from consecutive counted points of one series only", () => {
  const pages = [answer([point(T(0), { expired: 1 }), gap(T(6), "ENGINE_FAILED"), point(T(12), { expired: 3 }, { unusedDays: 30 })])];
  const flat = flattenPages(pages);
  expect(flat.map(p => p.breakBefore?.breakReason ?? null)).toEqual([null, null, "THRESHOLDS_CHANGED"]);
  const built = buildQueueChart(flat, "expired");
  expect(built.segments.map(s => s.length)).toEqual([1, 1]);
  expect(built.markers.map(m => m.kind)).toEqual(["gap", "break"]);
  expect(built.max).toBe(3);
  expect(buildQueueChart(flattenPages([answer([point(T(0), {})])]), "expired").max).toBe(1);
});
