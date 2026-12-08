import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyInsightsTab } from "../src/product-modules/policy/PolicyInsightsTab";
import { i9ScheduleStateWords } from "../src/product-modules/policy/policyInsightActions";
import type { PolicyInsight, PolicyInsightDetail, PolicyInsightsPage } from "../src/auth/adminApi";

/**
 * Policy Insights I9: the detail says in words whether the schedule has ended, is about to end or cannot be told, with the end
 * date, the zone caveat and the instant the schedules were evaluated at. The clock is pinned: a date is never taken from the
 * browser. Synthetic masked fixtures only.
 */
const EVALUATED = "2026-12-01T12:00:00Z";
const ID = "99999999-9999-9999-9999-999999999999";
const subject = { ruleId: "r3", number: 3, name: "RULE-ALPHA-03", insightRole: "subject" as const };
const i9 = (counter: PolicyInsight["counter"], evidence: string[], grade: PolicyInsight["evidenceGrade"] = "PROVEN"): PolicyInsight => ({
  insightId: ID, insightType: "I9", evidenceGrade: grade, insightScope: "package", rules: [subject], objectIds: [],
  raiseTo: { evidenceGrade: grade, insightNeeds: "NONE" }, insightCaveats: [], evidence, counter });
const cell = (...refs: string[]) => ({ refs, negated: false });
const ruleRow = { id: "r3", uuid: "r3", number: 3, name: "RULE-ALPHA-03", enabled: true, action: "Accept", log: "Log", comment: "Withheld in AIView",
  extras: { "install-on": ["gw"] }, source: cell("host"), destination: cell("any"), service: cell("https"), application: cell(),
  schedules: [{ kind: "one-time", start: "2026-01-01T00:00", end: "2026-11-28T00:00", windows: [], timezone: "UTC", timezoneKnown: true }] };
const objects = [{ id: "any", name: "ANY", type: "any", status: "RESOLVED" }, { id: "host", name: "OBJ-HOST-07", type: "host", status: "RESOLVED" },
  { id: "https", name: "OBJ-SVC-02", type: "service-tcp", status: "RESOLVED" }, { id: "gw", name: "FW-TANGO-04", type: "simple-gateway", status: "RESOLVED" }];
const counts = { rules: 10, decided: 4, upToWithLogs: 7, logResolvable: 3, collectionResolvable: 1, notResolvable: 2, notReadable: 4, waiting: 2, notDecidable: [], waitingRules: [], hitsCollected: 6, hitsMissing: 4, disabledRules: 1, outsideSecurityRules: 2 };

function mount(insight: PolicyInsight, schedulesAsOf?: string | null) {
  const detail = { insight, rules: [ruleRow], objects: [], ruleObjects: objects, days: 90, collectedAt: "2026-11-23T08:00:00Z", ...(schedulesAsOf === undefined ? {} : { schedulesAsOf }) } as unknown as PolicyInsightDetail;
  const page = { vendor: "CP", supported: true, insights: [insight], counts, total: 1, page: 0, pageSize: 200, days: 90, complete: true, collectedAt: "2026-11-23T08:00:00Z" } as PolicyInsightsPage;
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    const id = new URL(String(url), "http://localhost").searchParams.get("insightId");
    return new Response(JSON.stringify(id ? detail : page), { status: 200 });
  }));
  render(<ThemeProvider theme={m3Theme}><PolicyInsightsTab policy="p1" policyName="PKG-ALPHA-01" openRule={vi.fn()} openObject={vi.fn()} /></ThemeProvider>);
}
async function openState() {
  await screen.findByRole("table", { name: "Policy insights" });
  fireEvent.click(document.querySelector<HTMLElement>(`tr[data-insight-id="${ID}"]`)!);
  const dialog = await screen.findByRole("dialog", { name: "Insight detail" });
  await within(dialog).findByLabelText("Suggested actions");
  return { dialog, state: within(dialog).getByTestId("i9-schedule-state") };
}
beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date("2026-12-09T09:00:00Z")); });
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); vi.clearAllMocks(); window.localStorage.clear(); });

it("says an ended schedule is Ended, with its end date and the evaluation instant, above the schedule row", async () => {
  mount(i9({ scheduleSubKind: "EXPIRED", scheduleEnd: "2026-11-28T00:00:00Z", timezoneKnown: true, expiryMarginHours: 0, expiringHorizonDays: null }, ["Stored schedule has expired."]), EVALUATED);
  const { dialog, state } = await openState();
  expect(state.textContent).toContain("Ended");
  expect(state.textContent).toContain("Ended 28 Nov 2026");
  expect(state.textContent).not.toContain("time zone unknown");
  expect(state.textContent).toContain("Schedules evaluated as of 1 Dec 2026 12:00 UTC");
  expect(state.textContent).not.toContain("9 Dec");
  expect(state.textContent).not.toMatch(/EXPIRED|EXPIRING_14D|SCHEDULE_UNKNOWN/);
  const fields = [...dialog.querySelectorAll("td[data-field]")].map(td => td.getAttribute("data-field"));
  expect(fields.indexOf("scheduleState")).toBeGreaterThan(-1);
  expect(fields.indexOf("scheduleState")).toBe(fields.indexOf("schedule") - 1);
  expect(within(dialog).getByText(/Until 28 Nov 2026/)).toBeTruthy();   // the per-schedule label stays
});

it("names the stored 30-day horizon of an expiring schedule, never a fixed 14", async () => {
  mount(i9({ scheduleSubKind: "EXPIRING_14D", scheduleEnd: "2026-12-20T00:00:00Z", timezoneKnown: true, expiryMarginHours: 0, expiringHorizonDays: 30 }, ["Stored schedule expires within 30 days."]), EVALUATED);
  const { state } = await openState();
  expect(state.textContent).toContain("Expiring within 30 days");
  expect(state.textContent).toContain("Ends 20 Dec 2026");
  expect(state.textContent).not.toContain("14");
  expect(state.textContent).not.toContain("EXPIRING_14D");
});

it("says the 26 h rule when the time zone is unknown, from the stored margin", async () => {
  mount(i9({ scheduleSubKind: "EXPIRED", scheduleEnd: "2026-11-28T00:00:00Z", timezoneKnown: false, expiryMarginHours: 26, expiringHorizonDays: null }, ["Stored schedule has expired."]), EVALUATED);
  const { state } = await openState();
  expect(state.textContent).toContain("Ended 28 Nov 2026 (time zone unknown, ended only once 26 h have passed)");
});

it("says an incomplete schedule is UNKNOWN, claims no end and is never shown as ended", async () => {
  mount(i9({ scheduleSubKind: "SCHEDULE_UNKNOWN", scheduleEnd: null, timezoneKnown: null, expiryMarginHours: null, expiringHorizonDays: null }, ["Schedule evidence is incomplete."], "NOT_EVALUABLE"), EVALUATED);
  const { state } = await openState();
  expect(state.textContent).toContain("UNKNOWN: not collected or end not provable");
  expect(state.textContent).not.toMatch(/Ended|Ends /);
});

it("says the evaluation time is not recorded when the response carries none, and never prints the browser clock", async () => {
  mount(i9({ scheduleSubKind: "EXPIRED", scheduleEnd: "2026-11-28T00:00:00Z", timezoneKnown: true, expiryMarginHours: 0 }, ["Stored schedule has expired."]), null);
  const { state } = await openState();
  expect(state.textContent).toContain("evaluation time not recorded");
  expect(state.textContent).not.toContain("2026 09:00");
  expect(state.textContent).not.toContain("9 Dec");
});

it("words the same state without a component: another type has none, an unreadable instant is not a date", () => {
  expect(i9ScheduleStateWords({ ...i9({}, []), insightType: "I10" }, EVALUATED)).toBeNull();
  const words = i9ScheduleStateWords(i9({ scheduleSubKind: "EXPIRING_14D", scheduleEnd: "2026-12-20T00:00:00Z", expiringHorizonDays: 1 }, []), "not a time");
  expect(words?.state).toBe("Expiring within 1 day");
  expect(words?.evaluated).toBe("Schedules: evaluation time not recorded");
});
