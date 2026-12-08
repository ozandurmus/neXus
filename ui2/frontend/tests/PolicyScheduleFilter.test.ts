import { expect, it } from "vitest";
import { SCHEDULE_PRESETS, SCHEDULE_PRESET_LABELS, SCHEDULE_PRESET_SENTENCES, SCHEDULE_UNKNOWN_SENTENCE, scheduleClause, scheduleNotReadSentence, scheduleNotReadVendorName, withScheduleClause } from "../src/product-modules/policy/policyScheduleFilter";
import { usageRequest } from "../src/product-modules/policy/PolicyScreen";

it.each([
  ["", ""], ["bound", "time='bound'"], ["active", "schedule='active'"], ["upcoming", "schedule='upcoming'"],
  ["expired", "schedule='expired'"], ["expiring", "expiring=true"], ["recurring", "recurring=true"],
] as const)("preset %j is the clause %j", (preset, clause) => {
  expect(scheduleClause(preset)).toBe(clause);
});

it("ANDs the clause to an empty query as the bare clause, and to a typed query in parentheses", () => {
  expect(withScheduleClause("", "expired")).toBe("schedule='expired'");
  expect(withScheduleClause("   ", "expired")).toBe("schedule='expired'");
  expect(withScheduleClause("action='accept'", "expired")).toBe("(action='accept') AND schedule='expired'");
  expect(withScheduleClause("  a OR b  ", "expiring")).toBe("(a OR b) AND expiring=true");
});

it("leaves the typed query byte-identical for All rules", () => {
  expect(withScheduleClause("", "")).toBe("");
  expect(withScheduleClause("  a OR b  ", "")).toBe("  a OR b  ");
});

it("combines with the Hit in last 30 d usage clause", () => {
  const usage = usageRequest("recent30", 90, "action='accept'");
  expect(withScheduleClause(usage.q, "active")).toBe("((action='accept') AND lasthit.days<30) AND schedule='active'");
  expect(withScheduleClause(usageRequest("recent30", 90, "").q, "recurring")).toBe("(lasthit.days<30) AND recurring=true");
});

it("has a label and a sentence for every preset, in menu order", () => {
  expect(SCHEDULE_PRESETS.map(p => SCHEDULE_PRESET_LABELS[p])).toEqual(
    ["All rules", "Time-limited", "Active now", "Not yet active", "Expired", "Expiring within 14 days", "Recurring"]);
  SCHEDULE_PRESETS.forEach(p => expect(SCHEDULE_PRESET_SENTENCES[p].length).toBeGreaterThan(0));
  expect(SCHEDULE_UNKNOWN_SENTENCE).toBe("Rules whose schedule could not be read are not listed by any time filter.");
});

it("names Cisco ASA and FortiGate as not mapped, and nobody else", () => {
  expect(scheduleNotReadVendorName("ASA")).toBe("Cisco ASA");
  expect(scheduleNotReadVendorName("FGT")).toBe("FortiGate");
  expect(scheduleNotReadVendorName("CP")).toBeUndefined();
  expect(scheduleNotReadVendorName("PAN")).toBeUndefined();
  expect(scheduleNotReadVendorName(undefined)).toBeUndefined();
  expect(scheduleNotReadSentence("FortiGate")).toBe("Time objects are not mapped for FortiGate yet, so time filters cannot match");
});
