import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { PolicyLookupTab } from "../src/product-modules/policy/PolicyLookupTab";
import { lookupRuleTimeLine } from "../src/product-modules/policy/policyRuleTime";
import type { PolicyLookupResult, PolicyLookupRule, PolicyMetadata, PolicySchedule, PolicyScheduleState } from "../src/auth/adminApi";

const AS_OF = "2026-12-01T12:00:00Z";
const AS_OF_TEXT = "2026-12-01 15:00 GMT+3 (UTC 2026-12-01 12:00)";
const policy: PolicyMetadata = { id: "p1", sourceId: "s1", sourceName: "MGR-ALPHA", vendor: "PAN", containerId: "c1", containerName: "DOM-ALPHA", name: "POL-ALPHA", collectedAt: "2026-11-30T12:00:00Z", artefactRef: "a1", targets: [] };
const base: PolicyLookupRule = { ruleId: "r2", number: 2, name: "RULE-BRAVO", sectionId: "s2", sectionName: "SECTION-BRAVO", action: "allow" };
const schedule = (over: Partial<PolicySchedule>): PolicySchedule => ({ kind: "one-time", start: null, end: null, windows: [], timezone: "UTC", timezoneKnown: true, ...over });
const recurringState = (recurring: boolean | null | undefined, status: PolicyScheduleState["status"] = "active"): PolicyScheduleState =>
  ({ status, expiring: false, timezoneKnown: true, asOf: AS_OF, ...(recurring === undefined ? {} : { recurring }) });
const result = (decidingRule: PolicyLookupRule | null, undecidableRules: PolicyLookupRule[] = []): PolicyLookupResult => ({
  policyId: "p1", collectedAt: policy.collectedAt, verdict: decidingRule && undecidableRules.length === 0 ? "ALLOWED" : "UNKNOWN", lookupReason: "first matching rule",
  decidingRule, undecidableRules, schedulesAsOf: AS_OF, skippedExpiredRules: [], skippedExpiredTotal: 0,
  query: { querySource: "192.0.2.8", queryDestination: "198.51.100.8", queryService: "tcp/443" }, parts: [], limitations: "Policy intent only." });

beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date("2026-12-01T12:30:00Z")); });
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

async function lookup(answer: PolicyLookupResult) {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(answer), { status: 200 })));
  render(<PolicyLookupTab policies={[policy]} policy="p1" selectPolicy={vi.fn()} openRule={vi.fn()} />);
  fireEvent.change(screen.getByLabelText(/^Source\s*\*?$/), { target: { value: "192.0.2.8" } });
  fireEvent.change(screen.getByLabelText(/^Destination\s*\*?$/), { target: { value: "198.51.100.8" } });
  fireEvent.click(screen.getByRole("button", { name: "Look up policy intent" }));
  // Real timers are not needed: the mocked fetch resolves in microtasks.
  return await screen.findByLabelText("Lookup result 1");
}
const timeLines = (card: HTMLElement) => Array.from(card.querySelectorAll<HTMLElement>('[data-testid="lookup-rule-time"]'));

it("prints the state, the end, the zone and the as-of instant under a deciding rule that is active now", async () => {
  const card = await lookup(result({ ...base, timeStatus: "active", expiring: false,
    schedules: [schedule({ start: "2026-11-01T00:00", end: "2026-12-20T18:30", timezone: "Europe/Istanbul" })] }));
  const [line] = timeLines(card);
  expect(line.textContent).toBe(`Active now · ends 20 Dec 2026 18:30 · Europe/Istanbul · as of ${AS_OF_TEXT}`);
  expect(line).toHaveAttribute("data-time-state", "active");
});
it("says Ends soon for an expiring rule, with its end and the as-of instant", async () => {
  const card = await lookup(result({ ...base, timeStatus: "active", expiring: true, schedules: [schedule({ end: "2026-12-05T09:00" })] }));
  expect(timeLines(card)[0].textContent).toBe(`Ends soon · ends 5 Dec 2026 09:00 · UTC · as of ${AS_OF_TEXT}`);
});
it("says Ended for an ended rule and names its recurring window as active without inventing an end", async () => {
  const ended = await lookup(result({ ...base, timeStatus: "expired", expiring: false, schedules: [schedule({ end: "2026-11-30T12:00" })] }));
  expect(timeLines(ended)[0].textContent).toBe(`Ended · ended 30 Nov 2026 12:00 · UTC · as of ${AS_OF_TEXT}`);
});
it("prints a recurring window as active with no end line, on an undecidable row", async () => {
  const recurring = schedule({ kind: "recurring", windows: [{ days: [2], monthDays: [], start: "08:00", end: "18:00" }] });
  const card = await lookup(result(null, [{ ...base, ruleId: "r1", number: 1, lookupReason: "time or content constraint", timeStatus: "active", expiring: false, schedules: [recurring] }]));
  expect(within(card).getByText(/UNKNOWN: rule 1 could match/)).toBeInTheDocument();
  expect(timeLines(card)[0].textContent).toBe(`Active now · as of ${AS_OF_TEXT}`);
});
it("words an unknown state as UNKNOWN, with the 26 h sentence when only the device time zone is missing, and never as unlimited", async () => {
  const zone = await lookup(result(null, [{ ...base, timeStatus: "unknown", expiring: false, timeStatusReason: "TIMEZONE_UNKNOWN",
    schedules: [schedule({ end: "2026-11-30T20:00", timezone: "UNKNOWN", timezoneKnown: false })] }]));
  const text = timeLines(zone)[0].textContent!;
  expect(text).toBe(`UNKNOWN · time zone unknown: expiry is shown only 26 h after the end · as of ${AS_OF_TEXT}`);
  expect(text).not.toMatch(/Always|No time limit|Active now/);
  expect(lookupRuleTimeLine({ timeStatus: "unknown", schedules: [] }, null)).toBe("UNKNOWN");
});
it("prints nothing for a rule with no time limit or from a server that sent no time state, and no line under an untouched row", async () => {
  const card = await lookup(result({ ...base }));
  expect(timeLines(card)).toHaveLength(0);
  expect(card.textContent).toContain("Deciding rule");
  expect(lookupRuleTimeLine({}, AS_OF_TEXT)).toBeNull();
  expect(lookupRuleTimeLine({ timeStatus: "always" }, AS_OF_TEXT)).toBeNull();
});
it("gives each part of a partial answer its own rule line with the result's as-of instant", async () => {
  const answer = { ...result(null), verdict: "PARTIAL" as const, lookupReason: "partial query coverage", parts: [
    { querySource: "192.0.2.8", queryDestination: "198.51.100.8", verdict: "ALLOWED" as const, lookupReason: "first matching rule", undecidableRules: [],
      decidingRule: { ...base, timeStatus: "upcoming", expiring: false, schedules: [schedule({ start: "2027-01-10T08:00", end: "2027-02-01T08:00" })] } },
  ] };
  const card = await lookup(answer);
  expect(timeLines(card)[0].textContent).toBe(`Not yet active · ends 1 Feb 2027 08:00 · UTC · as of ${AS_OF_TEXT}`);
});
it("words a recurring rule as recurring on the lookup line, inside and outside its window, and still ends with the as-of instant", async () => {
  const recurring = schedule({ kind: "recurring", windows: [{ days: [2], monthDays: [], start: "08:00", end: "18:00" }] });
  const inside = await lookup(result(null, [{ ...base, ruleId: "r1", number: 1, lookupReason: "time or content constraint", timeStatus: "active", expiring: false, schedules: [recurring], scheduleStates: [recurringState(true)] }]));
  expect(timeLines(inside)[0].textContent).toBe(`Active now · recurring · as of ${AS_OF_TEXT}`);
});
it("prints 'Not active now (outside its window) · recurring' for a recurring rule outside its window and keeps Not yet active for a one-time one", () => {
  const recurring = schedule({ kind: "recurring", windows: [{ days: [2], monthDays: [], start: "08:00", end: "18:00" }] });
  const outside = lookupRuleTimeLine({ timeStatus: "upcoming", expiring: false, schedules: [recurring], scheduleStates: [recurringState(true, "upcoming")] }, AS_OF_TEXT)!;
  expect(outside).toBe(`Not active now (outside its window) · recurring · as of ${AS_OF_TEXT}`);
  expect(outside).not.toContain("Not yet active");
  expect(outside.endsWith(`as of ${AS_OF_TEXT}`)).toBe(true);
  const oneTime = lookupRuleTimeLine({ timeStatus: "upcoming", expiring: false, schedules: [schedule({ start: "2027-01-10T08:00", end: "2027-02-01T08:00" })], scheduleStates: [recurringState(false, "upcoming")] }, AS_OF_TEXT);
  expect(oneTime).toBe(`Not yet active · ends 1 Feb 2027 08:00 · UTC · as of ${AS_OF_TEXT}`);
  // A mix, a null flag or a server that sent no states keeps the old words.
  for (const scheduleStates of [[recurringState(true, "upcoming"), recurringState(false, "upcoming")], [recurringState(null, "upcoming")], undefined]) {
    expect(lookupRuleTimeLine({ timeStatus: "upcoming", expiring: false, schedules: [recurring, recurring], scheduleStates }, null)).toBe("Not yet active");
  }
});
