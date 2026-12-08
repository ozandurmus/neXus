import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyRuleTable } from "../src/product-modules/policy/PolicyRuleViewer";
import { ruleTimeWords } from "../src/product-modules/policy/policyRuleTime";
import { useServerTableSort } from "../src/ui-kit/tableSort";
import type { PolicyMetadata, PolicyObject, PolicyRule, PolicySchedule, PolicySection } from "../src/auth/adminApi";

const metadata: PolicyMetadata = { id: "policy-1", name: "OBJ-POLICY-01", sourceId: "source-1", sourceName: "MGR-BRAVO-01", vendor: "PAN", containerId: "domain-1", containerName: "DOM-TANGO-01", collectedAt: "2026-12-01T00:00:00Z", artefactRef: "artifact-1", targets: [] };
const objects = new Map<string, PolicyObject>();
const empty = { refs: [], negated: false };
const schedule = (over: Partial<PolicySchedule>): PolicySchedule => ({ kind: "one-time", start: null, end: null, windows: [], timezone: "UTC", timezoneKnown: true, ...over });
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
