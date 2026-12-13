import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyRuleTable } from "../src/product-modules/policy/PolicyRuleViewer";
import { ruleTimeWords } from "../src/product-modules/policy/policyRuleTime";
import { useServerTableSort } from "../src/ui-kit/tableSort";
import type { PolicyMetadata, PolicyObject, PolicyRule, PolicySchedule, PolicyScheduleState, PolicySection } from "../src/auth/adminApi";

const metadata: PolicyMetadata = { id: "policy-1", name: "OBJ-POLICY-01", sourceId: "source-1", sourceName: "MGR-BRAVO-01", vendor: "PAN", containerId: "domain-1", containerName: "DOM-TANGO-01", collectedAt: "2026-12-01T00:00:00Z", artefactRef: "artifact-1", targets: [] };
const objects = new Map<string, PolicyObject>();
const empty = { refs: [], negated: false };
const schedule = (over: Partial<PolicySchedule>): PolicySchedule => ({ kind: "one-time", start: null, end: null, windows: [], timezone: "UTC", timezoneKnown: true, ...over });
/** One server-evaluated state; only the recurring flag matters to the words. */
const state = (recurring: boolean | null | undefined, over: Partial<PolicyScheduleState> = {}): PolicyScheduleState =>
  ({ status: "active", expiring: false, timezoneKnown: true, asOf: "2026-12-05T10:00:00Z", ...(recurring === undefined ? {} : { recurring }), ...over });
const windows = [{ days: [1], monthDays: [], start: "08:00", end: "18:00" }];
const rule = (number: number, over: Partial<PolicyRule>): PolicyRule => ({ id: `rule-${number}`, uuid: `uuid-${number}`, name: `OBJ-RULE-${number}`, number, enabled: true, source: empty, destination: empty, service: empty,
  application: empty, action: "Accept", comment: "", log: "Log", extras: {}, ...over } as PolicyRule);
const rules: PolicyRule[] = [
  rule(1, { timeStatus: "active", expiring: false, schedules: [schedule({ start: "2026-11-01T00:00", end: "2026-12-20T18:30", timezone: "Europe/Istanbul" })] }),
  rule(2, { timeStatus: "upcoming", expiring: false, schedules: [schedule({ start: "2027-01-10T08:00", end: "2027-02-01T08:00" })] }),
  rule(3, { timeStatus: "expired", expiring: false, schedules: [schedule({ end: "2026-11-30T12:00" })] }),
  rule(4, { timeStatus: "always", expiring: false, schedules: [] }),
  rule(5, { timeStatus: "unknown", expiring: false, schedules: [] }),
  rule(6, { timeStatus: "expired", expiring: false, schedules: [schedule({ end: "2026-11-29T12:00", timezoneKnown: false })] }),
  rule(7, { timeStatus: "active", expiring: true, schedules: [schedule({ end: "2026-12-08T09:00" }), schedule({ end: "2026-12-12T17:45" })] }),
  rule(8, { timeStatus: "active", expiring: false, schedules: [schedule({ kind: "recurring", windows: [{ days: [1], monthDays: [], start: "08:00", end: "18:00" }] })] }),
  rule(9, { timeStatus: "active", expiring: false, schedules: [schedule({ kind: "recurring", windows })], scheduleStates: [state(true)] }),
  rule(10, { timeStatus: "upcoming", expiring: false, schedules: [schedule({ kind: "recurring", windows })], scheduleStates: [state(true, { status: "upcoming" })] }),
  rule(11, { timeStatus: "upcoming", expiring: false, schedules: [schedule({ start: "2027-01-10T08:00", end: "2027-02-01T08:00" })], scheduleStates: [state(false, { status: "upcoming" })] }),
];
const section: PolicySection = { id: "section-1", name: "OBJ-SECTION-01", source: "PAN pre rules", parentRuleId: null, rules, total: rules.length };

beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date("2026-12-05T10:00:00Z")); });
afterEach(() => { vi.useRealTimers(); });

function Harness({ onSort }: { onSort: (sort: unknown) => void }) {
  const sort = useServerTableSort();
  onSort(sort.sort);
  return <PolicyRuleTable sections={[section]} collapsed={new Set()} scrollTop={0} toggle={vi.fn()} objects={objects} metadata={metadata} openObject={vi.fn()} selected={new Set()} onSelect={vi.fn()} sort={sort} />;
}
const mount = (onSort: (sort: unknown) => void = () => {}) => render(<ThemeProvider theme={m3Theme}><Harness onSort={onSort} /></ThemeProvider>);
const cell = (number: number) => {
  const row = screen.getByRole("row", { name: new RegExp(`^Rule ${number}:`) });
  return row.querySelector<HTMLElement>('[data-column="time"]')!;
};

it("has a sortable Time header: a click requests sort=time, asc then desc then cleared, and the notice names Time", () => {
  const seen: unknown[] = [];
  mount(s => seen.push(s));
  const header = () => screen.getByRole("columnheader", { name: "Time" });
  const button = () => within(header()).getByRole("button");
  expect(button()).toHaveAttribute("title", expect.stringContaining("ends soonest first"));
  fireEvent.click(button());
  expect(seen.at(-1)).toEqual({ key: "time", direction: "asc" });
  expect(screen.getByText("sorted by Time, not evaluation order")).toBeInTheDocument();
  fireEvent.click(button());
  expect(seen.at(-1)).toEqual({ key: "time", direction: "desc" });
  fireEvent.click(button());
  expect(seen.at(-1)).toBeNull();
  expect(screen.queryByText(/not evaluation order/)).toBeNull();
});

it("prints the state word and the end of the window in the rule's own zone, with the zone caveat", () => {
  mount();
  expect(cell(1).textContent).toBe("Active nowends 20 Dec 2026 18:30 · Europe/Istanbul");
  expect(cell(2).textContent).toBe("Not yet activeends 1 Feb 2027 08:00 · UTC");
  expect(cell(3).textContent).toBe("Endedended 30 Nov 2026 12:00 · UTC");
  expect(cell(6).textContent).toBe("Endedended 29 Nov 2026 12:00 · time zone unknown");
  // Two alternatives: the later end is the one that closes the rule.
  expect(cell(7).textContent).toBe("Ends soonends 12 Dec 2026 17:45 · UTC");
});

it("says No time limit only for always, never for UNKNOWN, and prints no end for a window without one", () => {
  mount();
  expect(cell(4).textContent).toBe("AlwaysNo time limit");
  expect(cell(5).textContent).toBe("UNKNOWN");
  expect(cell(5).textContent).not.toContain("No time limit");
  expect(cell(8).textContent).toBe("Active now");
});

it("words a recurring schedule as recurring in the table: inside its window, outside it, and a one-time upcoming rule keeps Not yet active", () => {
  mount();
  expect(cell(9).textContent).toBe("Active now · recurring");
  expect(cell(9).firstElementChild!.getAttribute("data-time-state")).toBe("active");
  expect(cell(10).textContent).toBe("Not active now (outside its window) · recurring");
  expect(cell(10).textContent).not.toContain("Not yet active");
  expect(cell(10).firstElementChild!.getAttribute("data-time-state")).toBe("upcoming");
  expect(cell(11).textContent).toBe("Not yet activeends 1 Feb 2027 08:00 · UTC");
  // The long label wraps to two lines inside the row instead of widening the column; its full text is in the title.
  const label = cell(10).querySelector<HTMLElement>('[data-field="timeState"]')!;
  expect(label).toHaveStyle({ whiteSpace: "normal" });
  expect(cell(1).querySelector<HTMLElement>('[data-field="timeState"]')).toHaveStyle({ whiteSpace: "nowrap" });
});

it("adds ' · recurring' only when every alternative is recurring: a mix, false, null or a missing flag keep the old words", () => {
  const upcoming = (states: PolicyScheduleState[] | undefined, status = "upcoming", expiring = false) =>
    ruleTimeWords({ timeStatus: status, expiring, schedules: [schedule({ kind: "recurring", windows })], scheduleStates: states });
  expect(upcoming([state(true), state(true)]).label).toBe("Not active now (outside its window) · recurring");
  const mixed = upcoming([state(true), state(false)]);
  expect(mixed.label).toBe("Not yet active");
  expect(mixed.title).toContain("Some of this rule's schedule alternatives repeat and others do not.");
  expect(upcoming([state(true), state(null)]).label).toBe("Not yet active");
  expect(upcoming([state(true), state(undefined)]).title).toContain("Some of this rule's schedule alternatives repeat and others do not.");
  for (const states of [[state(false)], [state(null)], [state(undefined)], [], undefined]) {
    const words = upcoming(states);
    expect(words.label).toBe("Not yet active");
    expect(words.title).not.toContain("Some of this rule's schedule alternatives");
    expect(words.recurring).toBe(false);
  }
  const active = (states: PolicyScheduleState[]) => ruleTimeWords({ timeStatus: "active", expiring: false, schedules: [schedule({ kind: "recurring", windows })], scheduleStates: states });
  expect(active([state(true), state(false)]).label).toBe("Active now");
  expect(active([state(true), state(false)]).title).toContain("Some of this rule's schedule alternatives repeat and others do not.");
  expect(active([state(false), state(false)]).title).not.toContain("Some of this rule's");
  expect(ruleTimeWords({ timeStatus: "expired", expiring: false, schedules: [schedule({ end: "2026-11-30T12:00" })], scheduleStates: [state(true, { status: "expired" })] }).label).toBe("Ended · recurring");
});

it("keeps Ends soon for an expiring recurring rule, never says 'not yet' for it, and leaves always and unknown unchanged", () => {
  const soon = ruleTimeWords({ timeStatus: "upcoming", expiring: true, schedules: [schedule({ kind: "recurring", windows, end: "2026-12-10T00:00" })], scheduleStates: [state(true, { status: "upcoming", expiring: true })] });
  expect(soon).toMatchObject({ state: "upcoming", label: "Ends soon · recurring", tone: "warn" });
  expect(soon.label).not.toMatch(/yet/);
  expect(soon.title).toContain("has not started, or the evaluation time is outside its recurring window");
  expect(soon.endLine).toBe("ends 10 Dec 2026 00:00 · UTC");
  const always = ruleTimeWords({ timeStatus: "always", schedules: [], scheduleStates: [state(true)] });
  expect(always).toMatchObject({ label: "Always", recurring: false });
  const unknown = ruleTimeWords({ timeStatus: "unknown", schedules: [], scheduleStates: [state(true)] });
  expect(unknown).toMatchObject({ label: "UNKNOWN", recurring: false });
});

it("reads from the stored schedule as of this page load, with the page's own clock", () => {
  mount();
  expect(cell(1).firstElementChild!.getAttribute("title")).toContain("Read from the stored schedule as of this page load (5 Dec 2026 10:00 UTC)");
  expect(ruleTimeWords({ timeStatus: "always", schedules: [] }).title).toContain("Read from the stored schedule as of this page load.");
});

it("words an end in an unknown zone as time zone unknown, never as UTC or UNKNOWN, and an end in a configured zone by its name", () => {
  const unknownZone = ruleTimeWords({ timeStatus: "expired", schedules: [schedule({ end: "2026-11-29T12:00", timezone: "UNKNOWN", timezoneKnown: false })] }).endLine!;
  expect(unknownZone).toContain("time zone unknown");
  expect(unknownZone).not.toMatch(/UTC|UNKNOWN/);
  expect(ruleTimeWords({ timeStatus: "expired", schedules: [schedule({ end: "2026-11-29T12:00", timezone: "Europe/Istanbul" })] }).endLine).toMatch(/Europe\/Istanbul$/);
});

it("never turns a missing status into an unlimited rule", () => {
  expect(ruleTimeWords({}).label).toBe("UNKNOWN");
  expect(ruleTimeWords({ timeStatus: "something-new", schedules: [] }).endLine).toBeNull();
  // An alternative whose end does not read gives no end line for the rule.
  expect(ruleTimeWords({ timeStatus: "active", schedules: [schedule({ end: "2026-12-12T17:45" }), schedule({ end: null })] }).endLine).toBeNull();
});

it("fitColumns pilot: a compact table keeps the Time column out of the row and lists it in the open rule's detail", () => {
  const original = HTMLElement.prototype.getBoundingClientRect;
  HTMLElement.prototype.getBoundingClientRect = function () { return { width: 900, height: 600, top: 0, left: 0, right: 900, bottom: 600, x: 0, y: 0, toJSON: () => ({}) } as DOMRect; };
  try {
    mount();
    const row = screen.getByRole("row", { name: /^Rule 1:/ });
    expect(row.querySelector('[data-column="time"]')).toBeNull();
    expect(row.querySelector('[data-column="name"]')).not.toBeNull();
    fireEvent.click(row);
    const extra = document.querySelector<HTMLElement>("[data-rule-extra-columns]")!;
    expect(within(extra).getByText("Time")).toBeTruthy();
  } finally { HTMLElement.prototype.getBoundingClientRect = original; }
});

it("words an expiring active or upcoming rule as Ends soon while its state, tone and title stay those of active or upcoming", () => {
  mount();
  const soon = cell(7);
  expect(soon.firstElementChild!.getAttribute("data-time-state")).toBe("active");
  expect(soon.firstElementChild!.getAttribute("title")).toContain("The stored schedule contains the evaluation time.");
  const upcoming = ruleTimeWords({ timeStatus: "upcoming", expiring: true, schedules: [schedule({ start: "2026-12-06T00:00", end: "2026-12-10T00:00" })] });
  expect(upcoming).toMatchObject({ state: "upcoming", label: "Ends soon", tone: "warn" });
  expect(upcoming.title).toContain("has not started");
  expect(ruleTimeWords({ timeStatus: "active", expiring: true, schedules: [] })).toMatchObject({ state: "active", label: "Ends soon", tone: "warn" });
  // Not expiring: the old words. An ended rule is never "Ends soon" even if a stale flag says expiring.
  expect(ruleTimeWords({ timeStatus: "active", expiring: false, schedules: [] }).label).toBe("Active now");
  expect(ruleTimeWords({ timeStatus: "upcoming", expiring: false, schedules: [] }).label).toBe("Not yet active");
  expect(ruleTimeWords({ timeStatus: "expired", expiring: true, schedules: [] }).label).toBe("Ended");
  expect(ruleTimeWords({ timeStatus: "unknown", expiring: true, schedules: [] }).label).toBe("UNKNOWN");
});
