import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import {
  FLEET_QUEUE_TITLES, HYGIENE_TABLE_ANCHOR, PolicyInsightFleetOverview, countsAsOf, isFleetAnswer, statusSentence, unknownReasonWords,
} from "../src/product-modules/policy/PolicyInsightFleetOverview";
import { PolicyHygieneFleet } from "../src/product-modules/policy/PolicyHygieneFleet";
import { ACTION_QUEUE_ORDER, type ActionQueueSlug } from "../src/product-modules/policy/policyInsightActions";
import { insightsLink } from "../src/product-modules/policy/policyInsightsDeepLink";
import type { PolicyInsightFleet, PolicyInsightFleetPackage } from "../src/auth/adminApi";
import type { ContainerSummary } from "../src/product-modules/policy/PolicyScreen";

// Ages are printed ("as of collection, 3 h ago"): the clock is pinned, only Date is faked so the polling helpers keep their real timers.
const NOW = "2026-12-01T12:00:00Z";
beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date(NOW)); });
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

const CURRENT_AT = "2026-12-01T09:00:00Z";   // 3 h before NOW
const OLDER_AT = "2026-11-30T06:00:00Z";     // 2026-11-30 09:00 GMT+3, 30 h before NOW

type Counts = Partial<Record<ActionQueueSlug, number | null>>;
function pkg(id: string, name: string, countStatus: string, snapshotCollectedAt: string | null, counts: Counts, extra: Partial<PolicyInsightFleetPackage> = {}): PolicyInsightFleetPackage {
  const reasonForNull = snapshotCollectedAt ? "NOT_EVALUABLE_FOR_PACKAGE" : (countStatus === "COUNT_FAILED" ? "ENGINE_FAILED" : countStatus === "LAST_COLLECTION_INCOMPLETE" ? "COLLECTION_INCOMPLETE" : "NOT_COUNTED_YET");
  return {
    policyId: id, policyName: name, vendor: "CP", sourceId: "src-1", sourceName: "MGR-BRAVO-01", containerId: "dom-1", containerName: "DOM-TANGO-01",
    countStatus, unknownReason: snapshotCollectedAt ? null : reasonForNull, collectedAt: CURRENT_AT, snapshotCollectedAt,
    cards: ACTION_QUEUE_ORDER.map(queue => {
      const count = counts[queue] === undefined ? (snapshotCollectedAt ? 0 : null) : counts[queue] as number | null;
      return { findingQueue: queue, count, notEvaluableCount: null, unknownReason: count === null ? reasonForNull : null };
    }),
    ...extra,
  };
}
function answer(packages: PolicyInsightFleetPackage[], more: Partial<PolicyInsightFleet> = {}): PolicyInsightFleet {
  return { insightFleetNote: "note", findingQueue: "shadowed", page: 0, pageSize: 50, total: packages.length, listed: packages.length, moreCount: 0, packages, notCovered: [], ...more };
}
function stubFleet(body: unknown, status = 200) {
  const fetchMock = vi.fn(async (_url: RequestInfo | URL) => new Response(JSON.stringify(body), { status }));
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}
const mount = () => render(<ThemeProvider theme={m3Theme}><PolicyInsightFleetOverview now={new Date()} /></ThemeProvider>);
const table = () => screen.findByRole("table", { name: "Packages ranked by stored insight counts" });
const rowOf = (t: HTMLElement, name: string) => within(t).getByText(name).closest("tr") as HTMLElement;

it("asks for the first queue, the first page and the contract page size, and prints one row per package in the order the server ranked them", async () => {
  const fetchMock = stubFleet(answer([
    pkg("p-b", "PKG-BRAVO-02", "CURRENT", CURRENT_AT, { shadowed: 9 }),
    pkg("p-a", "PKG-ALPHA-01", "CURRENT", CURRENT_AT, { shadowed: 5 }),
    pkg("p-c", "PKG-CHARLIE-03", "CURRENT", CURRENT_AT, { shadowed: 5 }),
  ]));
  mount();
  const t = await table();
  expect(String(fetchMock.mock.calls[0][0])).toBe("/api/v2/policy/insight-fleet?queue=expired&page=0&pageSize=50");
  const names = within(t).getAllByRole("row").slice(1).map(r => within(r).getAllByRole("cell")[0].textContent ?? "");
  expect(names.map(n => n.split("Check Point")[0])).toEqual(["PKG-BRAVO-02", "PKG-ALPHA-01", "PKG-CHARLIE-03"]);
  expect(screen.getByLabelText("Rank packages by")).toBeInTheDocument();
  // The six card queues are the columns, in the product's queue order.
  expect(within(t).getAllByRole("columnheader").map(h => h.textContent)).toEqual(["Package", "Counts are", ...ACTION_QUEUE_ORDER.map(q => FLEET_QUEUE_TITLES[q]), "Counts as of"]);
});

it("choosing another queue asks the server to rank by it and returns to the first page", async () => {
  const fetchMock = stubFleet(answer([pkg("p-a", "PKG-ALPHA-01", "CURRENT", CURRENT_AT, { shadowed: 5 })]));
  mount();
  await table();
  fireEvent.click(screen.getByRole("button", { name: "Shadowed" }));
  await waitFor(() => expect(fetchMock.mock.calls.map(([url]) => String(url))).toContain("/api/v2/policy/insight-fleet?queue=shadowed&page=0&pageSize=50"));
});

it("prints every status word with a sentence, and labels the numbers of an older, incomplete or failed package as of their collection time", async () => {
  stubFleet(answer([
    pkg("p-cur", "PKG-CURRENT", "CURRENT", CURRENT_AT, { shadowed: 4 }),
    pkg("p-old", "PKG-OLDER", "OLDER_COLLECTION", OLDER_AT, { shadowed: 3 }),
    pkg("p-inc", "PKG-INCOMPLETE", "LAST_COLLECTION_INCOMPLETE", OLDER_AT, { shadowed: 2 }),
    pkg("p-inc0", "PKG-INCOMPLETE-NONE", "LAST_COLLECTION_INCOMPLETE", null, {}),
    pkg("p-fail", "PKG-FAILED", "COUNT_FAILED", OLDER_AT, { shadowed: 1 }),
    pkg("p-new", "PKG-NEW", "NOT_COUNTED_YET", null, {}),
  ]));
  mount();
  const t = await table();
  expect(within(rowOf(t, "PKG-CURRENT")).getByText("Current")).toBeInTheDocument();
  expect(within(rowOf(t, "PKG-OLDER")).getByText("Older collection")).toBeInTheDocument();
  expect(within(rowOf(t, "PKG-INCOMPLETE")).getByText("Last collection incomplete")).toBeInTheDocument();
  expect(within(rowOf(t, "PKG-FAILED")).getByText("Count failed")).toBeInTheDocument();
  expect(within(rowOf(t, "PKG-NEW")).getByText("Not counted yet")).toBeInTheDocument();
  // Current: the age of the collection. Every other status: the collection time itself, and it says so in words.
  expect(rowOf(t, "PKG-CURRENT")).toHaveTextContent("as of collection, 3 h ago");
  expect(rowOf(t, "PKG-OLDER")).toHaveTextContent("as of 2026-11-30 09:00 GMT+3 (30 h ago)");
  expect(rowOf(t, "PKG-OLDER")).toHaveTextContent("Counts are from an older collection (as of 2026-11-30 09:00 GMT+3); the current collection is not counted yet.");
  expect(rowOf(t, "PKG-INCOMPLETE")).toHaveTextContent("The last collection was incomplete and is not counted. Numbers shown are as of 2026-11-30 09:00 GMT+3.");
  expect(rowOf(t, "PKG-INCOMPLETE-NONE")).toHaveTextContent("No earlier collection is counted: counts are UNKNOWN.");
  expect(rowOf(t, "PKG-FAILED")).toHaveTextContent("Counting the last collection failed. Numbers shown are as of 2026-11-30 09:00 GMT+3.");
  expect(rowOf(t, "PKG-NEW")).toHaveTextContent("No collection of this package is counted yet: counts are UNKNOWN.");
  expect(rowOf(t, "PKG-NEW")).toHaveTextContent("UNKNOWN");
});

it("prints UNKNOWN with its reason for a count nobody made, never 0, and prints a counted zero as 0", async () => {
  stubFleet(answer([
    pkg("p-a", "PKG-ALPHA-01", "CURRENT", CURRENT_AT, { shadowed: 0, unused: null }),
    pkg("p-n", "PKG-NEVER", "NOT_COUNTED_YET", null, {}),
  ]));
  mount();
  const t = await table();
  const alpha = rowOf(t, "PKG-ALPHA-01");
  const unused = alpha.querySelector('[data-queue="unused"]') as HTMLElement;
  expect(unused).toHaveTextContent("UNKNOWN");
  expect(unused).not.toHaveTextContent("0");
  expect(unused).toHaveAttribute("title", "UNKNOWN: the stored evidence cannot decide this queue for the whole package");
  expect(unused.querySelector("a")).toBeNull();
  const zero = alpha.querySelector('[data-queue="shadowed"]') as HTMLElement;
  expect(zero).toHaveTextContent("0");
  // A zero has no rules to open, so it is plain text.
  expect(zero.querySelector("a")).toBeNull();
  const never = rowOf(t, "PKG-NEVER");
  for (const slug of ACTION_QUEUE_ORDER) {
    const cell = never.querySelector(`[data-queue="${slug}"]`) as HTMLElement;
    expect(cell.textContent).toBe("UNKNOWN");
    expect(cell).toHaveAttribute("title", "UNKNOWN: no collection of this package is counted yet");
  }
  expect(unknownReasonWords("A_NEW_REASON")).toBe("A_NEW_REASON");
  expect(unknownReasonWords(null)).toBe("the stored evidence gives no count");
});

it("each count links to the package's Insights tab on that queue, and a not-evaluable remainder is stated beside it", async () => {
  const withNe = pkg("p-ne", "PKG-WITH-NE", "CURRENT", CURRENT_AT, { expired: 2, disabled: 1, shadowed: 7, unused: 3, broad: 4, reorder: 6 });
  withNe.cards[2] = { ...withNe.cards[2], notEvaluableCount: 5 };
  stubFleet(answer([withNe]));
  mount();
  const t = await table();
  const row = rowOf(t, "PKG-WITH-NE");
  for (const slug of ACTION_QUEUE_ORDER) {
    const link = (row.querySelector(`[data-queue="${slug}"]`) as HTMLElement).querySelector("a") as HTMLAnchorElement;
    expect(link.getAttribute("href")).toBe(insightsLink("p-ne", { queue: slug }));
    expect(link.getAttribute("href")).toContain(`queue=${slug}`);
  }
  expect(row.querySelector('[data-queue="shadowed"]')).toHaveTextContent("+5 not evaluable");
  expect(row.querySelector('[data-queue="expired"]')).not.toHaveTextContent("not evaluable");
  // No row count from the service: the remainder has nothing to open and stays plain text.
  expect(row.querySelector('[data-queue="shadowed"]')!.querySelectorAll("a")).toHaveLength(1);
});

it("'+N not evaluable' opens its rows when the queue can list some, and stays plain text when it can list none", async () => {
  const withNe = pkg("p-ne", "PKG-WITH-NE", "CURRENT", CURRENT_AT, { disabled: 0, shadowed: 7, unused: 3 });
  withNe.cards[1] = { ...withNe.cards[1], notEvaluableCount: 2, notEvaluableRows: 2 };
  withNe.cards[2] = { ...withNe.cards[2], notEvaluableCount: 5, notEvaluableRows: 3 };
  withNe.cards[3] = { ...withNe.cards[3], notEvaluableCount: 4, notEvaluableRows: 0 };
  stubFleet(answer([withNe]));
  mount();
  const row = rowOf(await table(), "PKG-WITH-NE");
  const cell = (slug: string) => row.querySelector(`[data-queue="${slug}"]`) as HTMLElement;
  const hrefs = (slug: string) => [...cell(slug).querySelectorAll("a")].map(a => a.getAttribute("href"));
  expect(hrefs("disabled")).toEqual([insightsLink("p-ne", { queue: "disabled", show: "not_evaluable" })]);
  expect(hrefs("shadowed")).toEqual([insightsLink("p-ne", { queue: "shadowed" }), "?screen=policy&tab=insights&policy_id=p-ne&queue=shadowed&insightShow=not_evaluable"]);
  expect(hrefs("unused")).toEqual([insightsLink("p-ne", { queue: "unused" })]);
  expect(cell("unused")).toHaveTextContent("+4 not evaluable");
});

it("prints '+N more' and pages forward and back with the page index, nothing summed", async () => {
  const first = answer([pkg("p-a", "PKG-ALPHA-01", "CURRENT", CURRENT_AT, { expired: 3 })], { total: 120, listed: 50, moreCount: 70, pageSize: 50 });
  const fetchMock = vi.fn(async (url: RequestInfo | URL) => new Response(JSON.stringify(String(url).includes("page=1")
    ? answer([pkg("p-z", "PKG-ZULU-26", "CURRENT", CURRENT_AT, { expired: 1 })], { total: 120, page: 1, listed: 50, moreCount: 20, pageSize: 50 })
    : first), { status: 200 }));
  vi.stubGlobal("fetch", fetchMock);
  mount();
  await table();
  expect(screen.getByText("+70 more")).toBeInTheDocument();
  expect(screen.getByText(/Showing 1–50 of 120 packages/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Next 50" }));
  await screen.findByText("PKG-ZULU-26");
  expect(String(fetchMock.mock.calls[fetchMock.mock.calls.length - 1][0])).toContain("page=1&pageSize=50");
  expect(screen.getByText("+20 more")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Previous 50" })).toBeInTheDocument();
  expect(screen.queryByText(/total findings|fleet total/i)).toBeNull();
});

it("lists other vendors as not covered with a link to the fleet hygiene table, never as zeros", async () => {
  stubFleet(answer([pkg("p-a", "PKG-ALPHA-01", "CURRENT", CURRENT_AT, { expired: 3 })], { notCovered: [{ vendor: "FGT", packages: 2, countStatus: "NOT_COVERED" }] }));
  const { container } = mount();
  await table();
  expect(container).toHaveTextContent("Cisco ASA and FortiGate policies are not counted by Insights");
  expect(container).toHaveTextContent("FortiGate 2 packages (NOT_COVERED)");
  const link = screen.getByRole("link", { name: "fleet hygiene table below" });
  expect(link.getAttribute("href")).toBe(`#${HYGIENE_TABLE_ANCHOR}`);
});

it("says the counts cannot be read (UNKNOWN) on an error or an answer it cannot parse, and shows no table", async () => {
  stubFleet({ error: "SERVICE_UNAVAILABLE" }, 503);
  const first = mount();
  await waitFor(() => expect(first.container).toHaveTextContent("The stored counts could not be read (UNKNOWN). Nothing is shown as zero."));
  expect(screen.queryByRole("table")).toBeNull();
  first.unmount();
  stubFleet({ containers: [] });
  const second = mount();
  await waitFor(() => expect(second.container).toHaveTextContent("could not be read (UNKNOWN)"));
  expect(isFleetAnswer({ containers: [] })).toBe(false);
  expect(isFleetAnswer(null)).toBe(false);
  expect(isFleetAnswer(answer([]))).toBe(true);
});

it("the sentences and ages come from the evidence times alone (pinned clock)", () => {
  expect(countsAsOf({ countStatus: "CURRENT", snapshotCollectedAt: CURRENT_AT }, new Date())).toBe("as of collection, 3 h ago");
  expect(countsAsOf({ countStatus: "OLDER_COLLECTION", snapshotCollectedAt: OLDER_AT }, new Date())).toBe("as of 2026-11-30 09:00 GMT+3 (30 h ago)");
  expect(countsAsOf({ countStatus: "NOT_COUNTED_YET", snapshotCollectedAt: null }, new Date())).toBe("UNKNOWN");
  expect(statusSentence({ countStatus: "A_NEW_STATUS", snapshotCollectedAt: null })).toBe("A_NEW_STATUS");
});

it("is the block under the KPI row of the fleet hygiene view, with the hygiene table anchor for the not-covered link", async () => {
  const counts = { shadowed: 0, conflict: 0, disabled: 1, unused: 0, expired: 0, broad: 0, unknown: 0 };
  const summary = { containers: [{ sourceId: "s1", sourceName: "MGR-BRAVO-01", vendor: "ASA", containerId: "c1", containerName: "DOM-TANGO-01", snapshotAt: CURRENT_AT, state: "READY", rules: 9, counts }], totals: counts, rules: 9, pending: 0, days: 90 };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => new Response(JSON.stringify(String(url).includes("insight-fleet")
    ? answer([pkg("p-a", "PKG-ALPHA-01", "CURRENT", CURRENT_AT, { expired: 3 })]) : summary), { status: 200 })));
  const rows = [{ sourceId: "s1", sourceName: "MGR-BRAVO-01", vendor: "ASA", containerId: "c1", containerName: "DOM-TANGO-01", collectedAt: CURRENT_AT, policyIds: ["p1"], gateways: ["FW-TANGO-04"] }] as unknown as ContainerSummary[];
  const { container } = render(<ThemeProvider theme={m3Theme}><PolicyHygieneFleet rows={rows} now={new Date()} /></ThemeProvider>);
  const section = await screen.findByRole("region", { name: "Where to start: stored insight counts per package" });
  await screen.findByRole("table", { name: "Packages ranked by stored insight counts" });
  const fleet = screen.getByLabelText("Hygiene fleet summary");
  expect(fleet.contains(section)).toBe(true);
  // Below the KPI row, above the hygiene table.
  const kpi = fleet.querySelector('[data-kpi="Containers"]') as HTMLElement;
  expect(kpi.compareDocumentPosition(section) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  await screen.findByRole("table", { name: "Hygiene findings per container" });
  const anchor = container.querySelector(`#${HYGIENE_TABLE_ANCHOR}`) as HTMLElement;
  expect(anchor).not.toBeNull();
  expect(section.compareDocumentPosition(anchor) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
});
