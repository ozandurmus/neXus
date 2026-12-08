import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { PolicySchedule, PolicyScheduleState } from "../src/auth/adminApi";
import { SCHEDULE_STATE_FILTERS, ZONE_UNKNOWN_SENTENCE, ZONE_UNKNOWN_STATUS_LABEL, ZONE_UNKNOWN_STATUS_SENTENCE, asOfWord, dateWord, scheduleStateCountSentence, scheduleStateWords } from "../src/product-modules/policy/scheduleStateWords";

const asOf = "2026-12-01T12:00:00Z";
const state = (status: PolicyScheduleState["status"], more: Partial<PolicyScheduleState> = {}): PolicyScheduleState =>
  ({ status, expiring: false, daysLeft: null, timezoneKnown: true, asOf, ...more });
const oneTime = (start: string | null, end: string | null, known = true): PolicySchedule =>
  ({ kind: "one-time", start, end, windows: [], timezone: "UTC", timezoneKnown: known });

describe("scheduleStateWords", () => {
  it("says active, always and the evaluation instant in UTC", () => {
    expect(scheduleStateWords(state("active"), oneTime(null, "2027-02-01T12:00"))).toMatchObject({ label: "Active now", tone: "good", asOf: "as of 1 Dec 2026 12:00 UTC", zoneNote: null });
    expect(scheduleStateWords(state("always"), oneTime(null, null)).label).toBe("Always");
  });
  it("names the start of a schedule that has not started, and says so plainly for a recurring window", () => {
    expect(scheduleStateWords(state("upcoming"), oneTime("2026-12-10T00:00", "2026-12-20T00:00")).label).toBe("Not yet active (starts 10 Dec 2026)");
    const recurring: PolicySchedule = { kind: "recurring", start: null, end: null, windows: [{ days: [], monthDays: [], start: "01:00", end: "02:00" }], timezone: "UTC", timezoneKnown: true };
    expect(scheduleStateWords(state("upcoming"), recurring).label).toBe("Not active now (outside its window)");
    // Between two one-time windows no start is invented from the first, already past, window.
    const windows: PolicySchedule = { ...oneTime("2026-11-01T00:00", "2026-12-20T00:00"), windows: [{ days: [], monthDays: [], start: "2026-11-01T00:00", end: "2026-11-02T00:00" }, { days: [], monthDays: [], start: "2026-12-15T00:00", end: "2026-12-16T00:00" }] };
    expect(scheduleStateWords(state("upcoming"), windows).label).toBe("Not yet active (starts 15 Dec 2026)");
  });
  it("says expired with the end date, and expiring only for a schedule that is not expired", () => {
    expect(scheduleStateWords(state("expired"), oneTime("2026-11-01T00:00", "2026-11-28T12:00"))).toMatchObject({ label: "Expired 28 Nov 2026", tone: "bad" });
    expect(scheduleStateWords(state("active", { expiring: true, daysLeft: 10 }), oneTime(null, "2026-12-11T12:00")).label).toBe("Active now · Expires in 10 days");
    expect(scheduleStateWords(state("active", { expiring: true, daysLeft: 1 }), oneTime(null, "2026-12-02T12:00")).label).toBe("Active now · Expires in 1 day");
    expect(scheduleStateWords(state("active", { expiring: true, daysLeft: 0 }), oneTime(null, "2026-12-01T13:00")).label).toBe("Active now · Expires today");
    expect(scheduleStateWords(state("expired", { expiring: true, daysLeft: 3 }), oneTime(null, "2026-11-28T12:00")).label).not.toMatch(/Expires/);
  });
  it("never shows unknown like active or expired and pins the 26 h sentence for an unknown zone", () => {
    const unknown = scheduleStateWords(state("unknown", { timezoneKnown: false }), oneTime(null, "2026-11-30T11:00", false));
    expect(unknown).toMatchObject({ label: "Unknown schedule", tone: "neutral", zoneNote: ZONE_UNKNOWN_SENTENCE });
    expect(ZONE_UNKNOWN_SENTENCE).toBe("time zone unknown: expiry is shown only 26 h after the end");
    expect(unknown.label).not.toMatch(/Active|Expired/);
    const unreadable = scheduleStateWords(state("unknown"), { kind: "unknown", start: null, end: null, windows: [], timezone: "UTC", timezoneKnown: false });
    expect(unreadable.zoneNote).toBeNull();
    expect(unreadable.tooltip).toMatch(/not shown as active or expired/);
    // A schedule with a stored end and an unknown zone carries the sentence in every state; one with a known zone never does.
    expect(scheduleStateWords(state("expired", { timezoneKnown: false }), oneTime(null, "2026-11-30T09:00", false)).zoneNote).toBe(ZONE_UNKNOWN_SENTENCE);
    expect(scheduleStateWords(state("active"), oneTime(null, "2027-02-01T12:00", true)).zoneNote).toBeNull();
  });
  it("says the time zone is the reason when the server marks an unknown status as zone-only (Q19 option A)", () => {
    const recurring: PolicySchedule = { kind: "recurring", start: null, end: null, windows: [{ days: [], monthDays: [], start: "08:00", end: "18:00" }], timezone: "UTC", timezoneKnown: false };
    const words = scheduleStateWords(state("unknown", { timezoneKnown: false, statusBasis: "ZONE_UNKNOWN" }), recurring);
    expect(words).toMatchObject({ label: "Unknown (time zone unknown)", tone: "neutral", tooltip: ZONE_UNKNOWN_STATUS_SENTENCE });
    expect(ZONE_UNKNOWN_STATUS_LABEL).toBe("Unknown (time zone unknown)");
    expect(ZONE_UNKNOWN_STATUS_SENTENCE).toBe("The device's time zone is not stored, so whether this schedule is active now depends on the zone. The schedule itself was read.");
    expect(words.label).not.toMatch(/Active|Expired|Not yet/);
    // The basis is only a reason for "unknown": an unreadable schedule, an absent basis and a null basis keep the generic words.
    expect(scheduleStateWords(state("unknown", { statusBasis: null }), recurring).label).toBe("Unknown schedule");
    expect(scheduleStateWords(state("unknown"), recurring).label).toBe("Unknown schedule");
    expect(scheduleStateWords(state("active", { statusBasis: "ZONE_UNKNOWN" }), recurring).label).toBe("Active now");
    // Expired keeps its own sentence for an unknown zone.
    expect(scheduleStateWords(state("expired", { timezoneKnown: false }), oneTime(null, "2026-11-30T09:00", false)).zoneNote).toBe(ZONE_UNKNOWN_SENTENCE);
  });
  it("formats dates and instants defensively", () => {
    expect(dateWord("2026-12-01T10:00:00+03:00")).toBe("1 Dec 2026");
    expect(dateWord("not a date")).toBeNull();
    expect(dateWord("2026-13-01")).toBeNull();
    expect(asOfWord("garbage")).toBe("as of an unreadable time");
  });
  it("adds 'recurring' only for a proven recurring schedule; null and a missing key add nothing", () => {
    const recurring: PolicySchedule = { kind: "recurring", start: null, end: null, windows: [{ days: [1], monthDays: [], start: "01:00", end: "02:00" }], timezone: "UTC", timezoneKnown: true };
    expect(scheduleStateWords(state("active", { recurring: true }), recurring).label).toBe("Active now · recurring");
    expect(scheduleStateWords(state("upcoming", { recurring: true }), recurring).label).toBe("Not active now (outside its window) · recurring");
    expect(scheduleStateWords(state("unknown", { recurring: true, statusBasis: "ZONE_UNKNOWN", timezoneKnown: false }), recurring).label).toBe(`${ZONE_UNKNOWN_STATUS_LABEL} · recurring`);
    expect(scheduleStateWords(state("active", { recurring: false }), oneTime(null, "2027-02-01T12:00")).label).toBe("Active now");
    expect(scheduleStateWords(state("unknown", { recurring: null }), null).label).toBe("Unknown schedule");
    // An answer from an older server has no `recurring` key at all.
    expect(scheduleStateWords(state("active"), oneTime(null, "2027-02-01T12:00")).label).toBe("Active now");
  });
  it("offers the Recurring filter word and counts it", () => {
    expect(SCHEDULE_STATE_FILTERS.recurring).toBe("Recurring");
    expect(scheduleStateCountSentence("recurring", 4)).toBe("4 recurring time objects in this container");
    expect(scheduleStateCountSentence("recurring", 1)).toBe("1 recurring time object in this container");
  });
  it("spells the same filter words as the service's PolicyScheduleState.FILTERS (drift test)", () => {
    const source = readFileSync("../service/src/main/java/com/securityexpert/nexus/ui2/service/policy/PolicyScheduleState.java", "utf8");   // vitest runs from ui2/frontend
    const declared = /FILTERS\s*=\s*Set\.of\(([^)]*)\)/.exec(source);
    expect(declared).not.toBeNull();
    const service = [...(declared?.[1] ?? "").matchAll(/"([^"]*)"/g)].map(m => m[1]).sort();
    expect(Object.keys(SCHEDULE_STATE_FILTERS).sort()).toEqual(service);
  });
  it("counts what it counts", () => {
    expect(scheduleStateCountSentence("expired", 3)).toBe("3 expired time objects in this container");
    expect(scheduleStateCountSentence("expired", 1)).toBe("1 expired time object in this container");
    expect(scheduleStateCountSentence("expiring", 2)).toBe("2 time objects expiring within 14 days in this container");
    expect(scheduleStateCountSentence("unknown", 0)).toBe("0 time objects with an unknown schedule state in this container");
    expect(scheduleStateCountSentence("", 5)).toBeNull();
  });
});
