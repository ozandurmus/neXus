import { render } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { RuleDetailPanel } from "../src/product-modules/policy/PolicyRuleViewer";
import { ZONE_UNKNOWN_STATUS_SENTENCE } from "../src/product-modules/policy/scheduleStateWords";
import type { PolicyMetadata, PolicyRule, PolicySchedule, PolicyScheduleState, PolicySection } from "../src/auth/adminApi";

const metadata: PolicyMetadata = { id: "policy-1", name: "OBJ-POLICY-01", sourceId: "source-1", sourceName: "MGR-BRAVO-01", vendor: "CP", containerId: "domain-1", containerName: "DOM-TANGO-01", collectedAt: "2026-12-01T00:00:00Z", artefactRef: "artifact-1", targets: [] };
const empty = { refs: [], negated: false };
const AS_OF = "2026-12-01T12:00:00Z";
const oneTime = (end: string | null, zoneKnown = true): PolicySchedule => ({ kind: "one-time", start: null, end, windows: [], timezone: "UTC", timezoneKnown: zoneKnown });
const state = (over: Partial<PolicyScheduleState>): PolicyScheduleState => ({ status: "active", expiring: false, statusBasis: null, daysLeft: null, timezoneKnown: true, asOf: AS_OF, ...over });
function rule(schedules: PolicySchedule[], scheduleStates?: PolicyScheduleState[]): PolicyRule {
  return { id: "rule-1", uuid: "uuid-1", name: "OBJ-RULE-01", number: 1, enabled: true, source: empty, destination: empty, service: empty, application: empty, action: "Accept", comment: "", log: "Log",
    extras: { "layer-name": ["OBJ-LAYER-01"] }, timeStatus: "active", schedules, scheduleStates };
}
function mount(r: PolicyRule) {
  const section: PolicySection = { id: "section-1", name: "OBJ-SECTION-01", source: "CP access layer", parentRuleId: null, rules: [r], total: 1 };
  return render(<ThemeProvider theme={m3Theme}><RuleDetailPanel rule={r} section={section} metadata={metadata} objects={new Map()} openObject={vi.fn()} /></ThemeProvider>);
}
// Dates in these tests come from the server's answer; the clock is pinned so nothing depends on today.
beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date(AS_OF)); });
afterEach(() => { vi.useRealTimers(); });

it("prints the state of each schedule alternative next to its schedule line, in order", () => {
  mount(rule([oneTime("2026-06-30T00:00"), oneTime("2027-06-30T00:00")], [state({ status: "expired" }), state({ status: "active" })]));
  const lines = Array.from(document.querySelectorAll("[data-schedule-state]"));
  expect(lines.map(l => l.getAttribute("data-schedule-state"))).toEqual(["expired", "active"]);
  expect(lines[0]).toHaveTextContent("Expired 30 Jun 2026");
  expect(lines[1]).toHaveTextContent("Active now");
  expect(lines[0]).toHaveTextContent("as of 1 Dec 2026 12:00 UTC");
});

it("words an expiring alternative with the days it has left", () => {
  mount(rule([oneTime("2026-12-06T00:00")], [state({ status: "active", expiring: true, daysLeft: 5 })]));
  expect(document.querySelector("[data-schedule-state='active']")).toHaveTextContent("Expires in 5 days");
});

it("reads an unknown alternative as unknown with the zone reason sentence, never as active or expired", () => {
  mount(rule([oneTime("2026-12-01T06:00", false)], [state({ status: "unknown", statusBasis: "ZONE_UNKNOWN", timezoneKnown: false })]));
  const line = document.querySelector("[data-schedule-state='unknown']")!;
  expect(line).toHaveTextContent("Unknown (time zone unknown)");
  expect(document.querySelector("[data-field='schedule-zone-unknown']")).toHaveTextContent(ZONE_UNKNOWN_STATUS_SENTENCE);
  expect(line).not.toHaveTextContent(/Active now|Expired/);
  // An unreadable schedule that is not a zone matter says only that it is unknown.
  mount(rule([oneTime(null)], [state({ status: "unknown" })]));
  expect(document.querySelectorAll("[data-schedule-state='unknown']")).toHaveLength(2);
});

it("still renders the schedule lines when an older server sends no states", () => {
  mount(rule([oneTime("2026-06-30T00:00")]));
  expect(document.querySelector("[data-schedule-state]")).toBeNull();
  expect(document.body).toHaveTextContent("Schedule");
});
