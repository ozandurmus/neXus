import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { resetSharedApiCache } from "../src/auth/apiClient";
import { PolicyInsightsTab } from "../src/product-modules/policy/PolicyInsightsTab";
import { LOG_EVIDENCE_UNAVAILABLE, NOT_SEEN_SENTENCE } from "../src/product-modules/policy/ruleLedgerWords";
import type { PolicyInsight, PolicyInsightCounts, PolicyInsightsPage, RuleLedgerEntry } from "../src/auth/adminApi";

/**
 * Policy Insights, Unused queue (Part R section 2.2 row 4): every row shows what the usage ledger holds for the rule, beside the
 * manager's hit counters and never merged with them. Synthetic masked names only (RULE-ALPHA-*, PKG-ALPHA-01).
 */
const SNAPSHOT_AT = "2026-12-07T09:00:00Z";
const counts: PolicyInsightCounts = {
  rules: 40, decided: 30, upToWithLogs: 35, logResolvable: 3, collectionResolvable: 1, notResolvable: 1, notReadable: 5, waiting: 0,
  notDecidable: [], waitingRules: [], hitsCollected: 40, hitsMissing: 0, disabledRules: 0, outsideSecurityRules: 0,
};
// Collection time and the clock are pinned; the zero-hit rows carry no last-hit date, so nothing here depends on today's date.
const unusedInsight = (ruleId: string, number: number): PolicyInsight => ({
  insightId: `i10-${ruleId}`, insightType: "I10", evidenceGrade: "SUPPORTED", insightScope: "package",
  rules: [{ ruleId, number, name: `RULE-ALPHA-${number}`, insightRole: "subject" }], objectIds: [],
  raiseTo: { evidenceGrade: "SUPPORTED", insightNeeds: "NONE" }, insightCaveats: [],
  evidence: ["The manager reports zero hits and no last-hit date."],
  counter: { hits: 0, firstHit: null, lastHit: null, hitSource: "mds", hitsCollectedAt: SNAPSHOT_AT, level: "zero", thresholdDays: 180 },
});
const insights = [601, 602, 603, 604, 605].map(n => unusedInsight(`r${n}`, n));
const shadowed: PolicyInsight = { insightId: "i1-r700", insightType: "I1", evidenceGrade: "PROVEN", insightScope: "package",
  rules: [{ ruleId: "r700", number: 700, name: "RULE-ALPHA-700", insightRole: "subject" }, { ruleId: "r1", number: 1, name: "RULE-ALPHA-001", insightRole: "covering" }], objectIds: [],
  raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NONE" }, insightCaveats: ["INSTALL_STATE_NOT_VERIFIED"],
  evidence: ["Earlier enabled rule fully covers this match with the same action."], counter: {} };
const rows = [...insights, shadowed];
const page: PolicyInsightsPage = { vendor: "CP", supported: true, insights: rows, counts, total: rows.length, page: 0, pageSize: 2, days: 180, complete: true,
  collectedAt: SNAPSHOT_AT, byType: { I1: 1, I2: 0, I3: 0, I8: 0, I9: 0, I10: 5, I11: 0, I12: 0 }, byGrade: { PROVEN: 1, SUPPORTED: 5, INDICATED: 0, NOT_ESTABLISHED: 0, NOT_EVALUABLE: 0 } };

const entry = (ruleId: string, over: Partial<RuleLedgerEntry> = {}): RuleLedgerEntry => ({ ruleId, state: "SEEN", reason: null, lastSeen: "2026-11-20T09:15:00Z", firstSeen: "2026-10-01T01:00:00Z",
  flowCount: 1234, daysSeen: 6, coveredDays: 12, calendarSpanDays: 20, latestCoverageWord: "COVERED", latestCoverageDay: "2026-11-30", missingGateways: 0, identityFallback: false, neverInExport: false, ...over });

type LedgerMode = "ok" | "reject" | "malformed";
function mount(opts: { mode?: LedgerMode; entries?: (id: string) => RuleLedgerEntry; gate?: Promise<void> } = {}) {
  const ledgerUrls: URL[] = [];
  const fetchMock = vi.fn(async (rawUrl: string) => {
    const u = new URL(String(rawUrl), "http://localhost");
    if (u.pathname.endsWith("/rule-usage-ledger/rules")) {
      ledgerUrls.push(u);
      if (opts.gate) await opts.gate;
      if (opts.mode === "reject") return new Response(JSON.stringify({ error: "LEDGER_DOWN" }), { status: 500 });
      if (opts.mode === "malformed") return new Response(JSON.stringify({ unexpected: true }), { status: 200 });
      const ids = u.searchParams.getAll("rule");
      return new Response(JSON.stringify({ rules: ids.map(id => (opts.entries ?? (x => entry(x)))(id)), countedWords: [] }), { status: 200 });
    }
    return new Response(JSON.stringify(page), { status: 200 });
  });
  vi.stubGlobal("fetch", fetchMock);
  render(<ThemeProvider theme={m3Theme}><PolicyInsightsTab policy="pol-1" policyName="PKG-ALPHA-01" openRule={vi.fn()} /></ThemeProvider>);
  return { ledgerUrls };
}
const openUnused = async () => {
  await screen.findByRole("region", { name: "Action queues" });
  fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="unused"]')!);
  return screen.findByRole("table", { name: /insights/i });
};
const rowOf = (table: HTMLElement, name: string) => within(table).getAllByRole("row").find(r => r.textContent?.includes(name))!;

beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date("2026-12-08T10:00:00Z")); });
afterEach(() => { cleanup(); resetSharedApiCache(); vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); window.localStorage.clear(); });

describe("Policy Insights Unused queue: log coverage from the usage ledger", () => {
  it("says the covered days of a seen rule beside the manager's counters, without changing the grade or the link", async () => {
    mount();
    const table = await openUnused();
    const row = rowOf(table, "RULE-ALPHA-601");
    await waitFor(() => expect(row.querySelector("[data-unused-ledger]")).toHaveAttribute("data-unused-ledger", "SEEN"));
    expect(row).toHaveTextContent("12 covered days");
    expect(row).toHaveTextContent("Last seen 2026-11-20");
    expect(row).toHaveTextContent("Hits: 0");
    expect(row).toHaveTextContent("SUPPORTED");
    expect(within(row).getByRole("link", { name: "Rule usage" })).toHaveAttribute("href", "?screen=rule_usage&policy_id=pol-1&rule=r601");
    expect(row.textContent).not.toMatch(/\blog d\b/);
  });

  it("shows the not-seen sentence for a not-seen rule and never words the ledger part as unused cell or safe", async () => {
    mount({ entries: id => id === "r601" ? entry(id, { state: "NOT_SEEN_IN_COVERED_PERIOD", lastSeen: null, firstSeen: null, daysSeen: 0, flowCount: 0, coveredDays: 9 }) : entry(id) });
    const table = await openUnused();
    const row = rowOf(table, "RULE-ALPHA-601");
    await waitFor(() => expect(row.querySelector("[data-unused-ledger]")).toHaveAttribute("data-unused-ledger", "NOT_SEEN_IN_COVERED_PERIOD"));
    const ledger = row.querySelector<HTMLElement>("[data-unused-ledger]")!;
    expect(ledger).toHaveTextContent(NOT_SEEN_SENTENCE);
    expect(ledger).toHaveTextContent("9 covered days");
    expect(ledger.textContent).not.toMatch(/unused cell|safe|healthy|\bok\b/i);
    // The neighbouring rule keeps its own words.
    expect(rowOf(table, "RULE-ALPHA-602").querySelector("[data-unused-ledger]")).toHaveAttribute("data-unused-ledger", "SEEN");
  });

  it("uses the ledger's own words for a rule that cannot be judged and for a rule with no log days", async () => {
    mount({ entries: id => id === "r601" ? entry(id, { state: "NOT_EVALUABLE", latestCoverageWord: "PARTIAL_GATEWAYS", missingGateways: 2 })
      : entry(id, { state: "NO_LEDGER_DAYS", lastSeen: null, firstSeen: null, daysSeen: 0, flowCount: 0, coveredDays: 0, calendarSpanDays: 0, latestCoverageWord: null, latestCoverageDay: null }) });
    const table = await openUnused();
    await waitFor(() => expect(rowOf(table, "RULE-ALPHA-601").querySelector("[data-unused-ledger]")).toHaveAttribute("data-unused-ledger", "NOT_EVALUABLE"));
    expect(rowOf(table, "RULE-ALPHA-601")).toHaveTextContent("Partial: 2 gateways missing");
    expect(rowOf(table, "RULE-ALPHA-601")).toHaveTextContent("Not evaluable");
    expect(rowOf(table, "RULE-ALPHA-602")).toHaveTextContent("No log days uploaded");
    expect(rowOf(table, "RULE-ALPHA-602")).toHaveTextContent("UNKNOWN");
  });

  it("reads quietly while the ledger answer is on its way", async () => {
    let release = () => {};
    mount({ gate: new Promise<void>(resolve => { release = resolve; }) });
    const table = await openUnused();
    expect(rowOf(table, "RULE-ALPHA-601").querySelector("[data-unused-ledger]")).toHaveTextContent("Reading log evidence…");
    release();
    await waitFor(() => expect(rowOf(table, "RULE-ALPHA-601").querySelector("[data-unused-ledger]")).toHaveAttribute("data-unused-ledger", "SEEN"));
  });

  it.each<LedgerMode>(["reject", "malformed"])("says Log evidence unavailable for a %s ledger answer and keeps the row, the grade chip and the Rule usage link", async mode => {
    mount({ mode });
    const table = await openUnused();
    const row = rowOf(table, "RULE-ALPHA-601");
    await waitFor(() => expect(row.querySelector("[data-unused-ledger]")).toHaveAttribute("data-unused-ledger", "UNAVAILABLE"));
    expect(row).toHaveTextContent(LOG_EVIDENCE_UNAVAILABLE);
    expect(row).toHaveTextContent("Hits: 0");
    expect(row).toHaveTextContent("SUPPORTED");
    expect(within(row).getByRole("link", { name: "Rule usage" })).toBeInTheDocument();
    expect(within(table).getAllByRole("row")).toHaveLength(3);
  });

  it("asks the ledger for exactly the ids of the visible page and makes no call while another queue is active", async () => {
    const { ledgerUrls } = mount();
    await screen.findByRole("region", { name: "Action queues" });
    // All insights and a non-Unused queue: no ledger call.
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="shadowed"]')!);
    await screen.findByRole("table", { name: /insights/i });
    expect(ledgerUrls).toHaveLength(0);

    const table = await (async () => { fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="unused"]')!); return screen.findByRole("table", { name: /insights/i }); })();
    await waitFor(() => expect(ledgerUrls).toHaveLength(1));
    expect(ledgerUrls[0].searchParams.getAll("rule")).toEqual(["r601", "r602"]);
    await waitFor(() => expect(rowOf(table, "RULE-ALPHA-601").querySelector("[data-unused-ledger]")).toHaveAttribute("data-unused-ledger", "SEEN"));

    await waitFor(() => expect(screen.getByRole("button", { name: "Next insights page" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Next insights page" }));
    await waitFor(() => expect(ledgerUrls).toHaveLength(2));
    expect(ledgerUrls[1].searchParams.getAll("rule")).toEqual(["r603", "r604"]);
    const second = screen.getByRole("table", { name: /insights/i });
    await waitFor(() => expect(rowOf(second, "RULE-ALPHA-603").querySelector("[data-unused-ledger]")).toHaveAttribute("data-unused-ledger", "SEEN"));

    // Leaving the Unused queue makes no further call.
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="shadowed"]')!);
    await screen.findByRole("table", { name: /insights/i });
    expect(ledgerUrls).toHaveLength(2);
  });
});
