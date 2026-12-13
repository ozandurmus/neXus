import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { resetSharedApiCache } from "../src/auth/apiClient";
import { PolicyInsightsTab } from "../src/product-modules/policy/PolicyInsightsTab";
import { buildBasketItem, expiredQueueScheduleText } from "../src/product-modules/policy/policyInsightActions";
import type { PolicyInsight, PolicyInsightCounts, PolicyInsightsPage } from "../src/auth/adminApi";

/**
 * Policy Insights Expired queue row (POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md section 2.2 row `expired`): the cell words the
 * schedule state, the end and the time-zone caveat from the stored facts of the row, never from the vendor, and says when the
 * schedules were evaluated. Every date below is a fixed string and no clock is read by the code under test; the clock is still
 * pinned so a stray `new Date()` could not change the words. Synthetic names only (FW-TANGO-04, RULE-ALPHA-*, 192.0.2.x).
 */
const EVALUATED = "2026-12-01T12:00:00Z";
const counts: PolicyInsightCounts = { rules: 10, decided: 4, upToWithLogs: 7, logResolvable: 3, collectionResolvable: 1, notResolvable: 2, notReadable: 4,
  waiting: 2, notDecidable: [], waitingRules: [], hitsCollected: 6, hitsMissing: 4, disabledRules: 1, outsideSecurityRules: 2 };

function row(id: string, num: number, grade: PolicyInsight["evidenceGrade"], evidence: string[], counter: PolicyInsight["counter"]): PolicyInsight {
  return { insightId: id, insightType: "I9", evidenceGrade: grade, insightScope: "package",
    rules: [{ ruleId: `r${num}`, number: num, name: `RULE-ALPHA-${num}`, insightRole: "subject" }], objectIds: [],
    raiseTo: { evidenceGrade: grade, insightNeeds: "NONE" }, insightCaveats: [], evidence, counter: { sectionName: "SEC-ALPHA-01", ...counter } };
}
const ended = (id: string, num: number, extra: PolicyInsight["counter"]) => row(id, num, "PROVEN", ["Stored schedule has expired."],
  { scheduleSubKind: "EXPIRED", scheduleName: "SCHED-Q3-WINDOW", scheduleEnd: "2026-11-28T00:00:00Z", ...extra });
const endedZoneKnown = ended("ended-known", 11, { timezoneKnown: true, expiryMarginHours: 0 });
const endedZoneUnknown = ended("ended-unknown", 12, { timezoneKnown: false, expiryMarginHours: 26 });
const endedNoFact = ended("ended-nofact", 13, {});
const expiring = row("expiring", 14, "PROVEN", ["Stored schedule expires within 14 days."],
  { scheduleSubKind: "EXPIRING_14D", scheduleName: "SCHED-Q4-WINDOW", scheduleEnd: "2026-12-20T00:00:00Z", expiringHorizonDays: 14, timezoneKnown: true, expiryMarginHours: 0 });
const unknown = row("unknown", 15, "NOT_EVALUABLE", ["Schedule evidence is incomplete."],
  { scheduleSubKind: "SCHEDULE_UNKNOWN", scheduleName: "SCHED-Q5-WINDOW", timezoneKnown: false, expiryMarginHours: 26 });

function mount(insights: PolicyInsight[], vendor: string, schedulesAsOf?: string | null) {
  const page = { vendor, supported: true, insights, counts, total: insights.length, page: 0, pageSize: 200, days: 180, complete: true,
    collectedAt: "2026-12-01T10:00:00Z", byType: { I9: insights.length }, byGrade: { PROVEN: insights.length },
    ...(schedulesAsOf === undefined ? {} : { schedulesAsOf }) } as PolicyInsightsPage;
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    const path = new URL(String(url), "http://localhost").pathname;
    if (path === "/session/status") return new Response(JSON.stringify({ csrf_token: "csrf-synth" }), { status: 200 });
    if (path.endsWith("/proposals")) return new Response(JSON.stringify({ proposals: [], proposalsNote: "", may_write: false, may_approve: false }), { status: 200 });
    return new Response(JSON.stringify(page), { status: 200 });
  }));
  render(<ThemeProvider theme={m3Theme}><PolicyInsightsTab policy="pol-1" policyName="PKG-ALPHA-01" openRule={vi.fn()} /></ThemeProvider>);
}
async function cellOf(insightId: string, subFilter?: string): Promise<HTMLElement> {
  await screen.findByRole("region", { name: "Action queues" });
  fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="expired"]')!);
  if (subFilter) fireEvent.click(document.querySelector<HTMLElement>(`[data-subfilter="${subFilter}"]`)!);
  await waitFor(() => expect(document.querySelector(`tr[data-insight-id="${insightId}"]`)).not.toBeNull());
  return document.querySelector(`tr[data-insight-id="${insightId}"]`)!.querySelector<HTMLElement>('[data-field="queueScheduleState"]')!;
}
const ZONE = "time zone unknown, ended only once 26 h have passed";

afterEach(() => { cleanup(); resetSharedApiCache(); vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); window.localStorage.clear(); });

describe("Policy Insights Expired queue row words", () => {
  it("an ended schedule with a known zone reads Ended <date>, names the evaluation instant and carries no buffer note (Check Point)", async () => {
    vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date("2026-12-09T09:00:00Z"));
    mount([endedZoneKnown], "CP", EVALUATED);
    const cell = await cellOf("ended-known");
    expect(cell.querySelector("p")?.textContent).toBe("SCHED-Q3-WINDOW · Ended 28 Nov 2026 · Stored schedule has expired.");
    expect(cell.querySelector('[data-field="queueScheduleZone"]')).toBeNull();
    expect(cell.textContent).not.toMatch(/26 h|buffer|time zone/);
    expect(cell.querySelector('[data-field="queueScheduleEvaluated"]')?.textContent).toBe("Schedules evaluated as of 1 Dec 2026 12:00 UTC");
    expect(cell.textContent).not.toContain("9 Dec");
  });

  it("an ended schedule with an unknown zone reads the stored margin, for Check Point and for Palo Alto alike", async () => {
    mount([endedZoneUnknown], "CP", EVALUATED);
    expect((await cellOf("ended-unknown")).querySelector('[data-field="queueScheduleZone"]')?.textContent).toBe(ZONE);
    cleanup(); resetSharedApiCache(); vi.unstubAllGlobals();
    mount([endedZoneUnknown], "PAN", EVALUATED);
    const cell = await cellOf("ended-unknown");
    expect(cell.querySelector('[data-field="queueScheduleZone"]')?.textContent).toBe(ZONE);
    expect(cell.querySelector("p")?.textContent).toContain("Ended 28 Nov 2026");
  });

  it("the stored margin is the number printed, never a constant", () => {
    const text = expiredQueueScheduleText(ended("m", 16, { timezoneKnown: false, expiryMarginHours: 12 }), EVALUATED);
    expect(text?.zone).toBe("time zone unknown, ended only once 12 h have passed");
  });

  it("a row whose counter does not carry the zone fact gets no caption, whatever the vendor", async () => {
    mount([endedNoFact], "CP", EVALUATED);
    const cell = await cellOf("ended-nofact");
    expect(cell.querySelector('[data-field="queueScheduleZone"]')).toBeNull();
    expect(cell.textContent).not.toMatch(/26 h|buffer/);
    expect(cell.querySelector("p")?.textContent).toContain("Ended 28 Nov 2026");
  });

  it("an expiring schedule reads Expiring within 14 days and its end date, and never Ended", async () => {
    mount([expiring], "CP", EVALUATED);
    const cell = await cellOf("expiring");
    expect(cell.querySelector("p")?.textContent).toBe("SCHED-Q4-WINDOW · Expiring within 14 days · ends 20 Dec 2026 · Stored schedule expires within 14 days.");
    expect(cell.textContent).not.toContain("Ended");
  });

  it("an unknown schedule reads the UNKNOWN word, no end date and no Ended, and no zone caption", async () => {
    mount([unknown], "PAN", EVALUATED);
    const cell = await cellOf("unknown", "schedule_unknown");
    expect(cell.querySelector("p")?.textContent).toBe("SCHED-Q5-WINDOW · UNKNOWN: not collected or end not provable · Schedule evidence is incomplete.");
    expect(cell.textContent).not.toMatch(/Ended|ends |26 h/);
    expect(cell.querySelector('[data-field="queueScheduleZone"]')).toBeNull();
  });

  it("says the evaluation time is not recorded when the answer has none, and never prints the browser clock", async () => {
    vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date("2026-12-09T09:00:00Z"));
    mount([endedZoneKnown], "CP");
    const cell = await cellOf("ended-known");
    expect(cell.querySelector('[data-field="queueScheduleEvaluated"]')?.textContent).toBe("Schedules: evaluation time not recorded");
    expect(cell.textContent).not.toContain("2026-12-09");
    expect(cell.textContent).not.toContain("9 Dec");
  });

  it("the basket caveat of an I9 proposal follows the stored zone fact too, not the vendor", () => {
    const opts = { snapshotAt: EVALUATED, queue: "expired" as const };
    expect(buildBasketItem(endedZoneUnknown, "DISABLE_RULE", { ...opts, vendor: "PAN" }).caveat).toBe(`Schedule expiry: ${ZONE}.`);
    expect(buildBasketItem(endedZoneKnown, "DISABLE_RULE", { ...opts, vendor: "CP" }).caveat).not.toMatch(/26 h|buffer/);
    expect(buildBasketItem(endedNoFact, "DISABLE_RULE", { ...opts, vendor: "CP" }).caveat).not.toMatch(/26 h|buffer/);
  });
});
