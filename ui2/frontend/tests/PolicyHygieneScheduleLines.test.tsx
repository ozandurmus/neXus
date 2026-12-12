import { render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyHygieneTab } from "../src/product-modules/policy/PolicyHygieneTab";
import type { PolicyHygieneAssessment, PolicyHygienePage, PolicySchedule, PolicyScheduleState } from "../src/auth/adminApi";

const PINNED = "2026-12-01T12:00:00Z";
const day = 86_400_000;
/** "2026-11-29T12:00" style stored end, `days` from the pinned clock. */
const stored = (days: number) => new Date(Date.now() + days * day).toISOString().slice(0, 16);
const oneTime = (days: number, timezoneKnown = true): PolicySchedule =>
  ({ kind: "one-time", start: "2026-01-01T00:00", end: stored(days), windows: [], timezone: timezoneKnown ? "UTC" : "UNKNOWN", timezoneKnown });
const state = (over: Partial<PolicyScheduleState>): PolicyScheduleState =>
  ({ status: "expired", expiring: false, daysLeft: null, timezoneKnown: true, asOf: PINNED, expiringHorizonDays: 14, recurring: false, statusBasis: null, ...over });
const assessment = (evidence: string, timeStatus: string): PolicyHygieneAssessment => ({ shadowStatus: "NOT_SHADOWED", shadowReason: null, coveringRuleId: null,
  findings: [{ findingClass: "expired", severity: "LOW", evidence }], permissiveness: { level: "Low", score: 1, reasons: [] },
  timeStatus, expiring: false, counterWindow: "Counter window unknown.", hitSource: "device", hitsCollectedAt: PINNED });
const row = (id: string, number: number, evidence: string, timeStatus: string, extra: object = {}) => ({ ruleId: id, number, name: `RULE-BRAVO-0${number}`, sectionId: "s1",
  findings: assessment(evidence, timeStatus).findings, hygiene: assessment(evidence, timeStatus), ...extra });
const counts = { shadowed: 0, conflict: 0, disabled: 0, unused: 0, expired: 4, broad: 0, unknown: 0 };
const page = (rows: PolicyHygienePage["rows"]): PolicyHygienePage => ({ rows, counts, total: rows.length, page: 0, pageSize: 200, budgetReached: false, days: 90, schedulesAsOf: PINNED });
const mount = (body: PolicyHygienePage) => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(body), { status: 200 })));
  return render(<ThemeProvider theme={m3Theme}><PolicyHygieneTab openObject={vi.fn()} policy="p1" openRule={vi.fn()} /></ThemeProvider>);
};
const rowOf = (name: string) => screen.getByRole("button", { name: new RegExp(name) }).closest("tr") as HTMLElement;

beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date(PINNED)); });
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

it("an expired row prints the schedule line with its end date, its state and the instant it was judged at", async () => {
  mount(page([row("r1", 1, "Stored schedule has expired.", "expired", { schedules: [oneTime(-2)], scheduleStates: [state({ status: "expired" })] })]));
  await screen.findByRole("button", { name: /RULE-BRAVO-01/ });
  const cell = rowOf("RULE-BRAVO-01");
  expect(within(cell).getByText(/Stored schedule has expired\./)).toBeInTheDocument();
  expect(within(cell).getByText(/Until 29 Nov 2026 12:00 · UTC/)).toBeInTheDocument();
  expect(within(cell).getByText(/Expired 29 Nov 2026/)).toBeInTheDocument();
  expect(within(cell).getByText(/as of 1 Dec 2026 12:00 UTC/)).toBeInTheDocument();
});

it("an expiring row says it expires in days; one line per schedule alternative", async () => {
  mount(page([row("r2", 2, "Stored schedule expires within 14 days.", "active", { schedules: [oneTime(-2), oneTime(3)],
    scheduleStates: [state({ status: "expired" }), state({ status: "active", expiring: true, daysLeft: 3 })] })]));
  await screen.findByRole("button", { name: /RULE-BRAVO-02/ });
  const cell = rowOf("RULE-BRAVO-02");
  expect(cell.querySelectorAll("[data-field='hygiene-schedule']")).toHaveLength(2);
  expect(within(cell).getByText(/Active now · Expires in 3 days/)).toBeInTheDocument();
});

it("an unknown time zone is never drawn as expired inside the margin, and says why", async () => {
  mount(page([row("r3", 3, "Hit counts were not collected or are invalid.", "unknown", { schedules: [oneTime(-0.5, false)],
    scheduleStates: [state({ status: "unknown", statusBasis: "ZONE_UNKNOWN", timezoneKnown: false })] })]));
  await screen.findByRole("button", { name: /RULE-BRAVO-03/ });
  const cell = rowOf("RULE-BRAVO-03");
  expect(within(cell).getByText("Unknown (time zone unknown)")).toBeInTheDocument();
  expect(within(cell).queryByText(/Expired/)).toBeNull();
  expect(within(cell).queryByText(/Active now/)).toBeNull();
  expect(within(cell).getByText(/time zone unknown: expiry is shown only 26 h after the end/)).toBeInTheDocument();
});

it("a row from an older answer without the keys prints only the old sentence", async () => {
  mount(page([row("r4", 4, "Stored schedule has expired.", "expired")]));
  await screen.findByRole("button", { name: /RULE-BRAVO-04/ });
  const cell = rowOf("RULE-BRAVO-04");
  expect(within(cell).getByText(/Stored schedule has expired\./)).toBeInTheDocument();
  expect(cell.querySelector("[data-field='hygiene-schedule']")).toBeNull();
  expect(within(cell).queryByText(/as of/)).toBeNull();
});
