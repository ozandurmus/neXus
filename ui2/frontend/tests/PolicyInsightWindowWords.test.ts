import { afterEach, describe, expect, it, vi } from "vitest";
import { coverageGapLine, i13WindowLines, i13WindowWords } from "../src/product-modules/policy/policyInsightWindow";
import { insightHeadline } from "../src/product-modules/policy/policyInsightActions";
import type { PolicyInsight } from "../src/auth/adminApi";

/**
 * The counted window of an I13 finding as words (ledger amendment sections 6.8 and 12, row I13; Policy Insights design 3.3).
 * The dates are fixed strings and the clock is pinned; nothing here depends on the real today.
 */
afterEach(() => { vi.useRealTimers(); });

const WINDOW = { rangeStart: "2026-09-01T00:00:00Z", rangeEnd: "2026-11-30T00:00:00Z" };
const NO_YEAR_END = { monthEnd: true, quarterEnd: true, yearEnd: false, spanDays: 91 };
const ALL_THREE = { monthEnd: true, quarterEnd: true, yearEnd: true, spanDays: 91 };
const NONE = { monthEnd: false, quarterEnd: false, yearEnd: false, spanDays: 20 };

describe("I13 window words", () => {
  it("says the window and its span, the calendar facts and the no-year-end sentence", () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-13T08:00:00Z"));
    expect(i13WindowWords({ ...WINDOW, calendarFacts: NO_YEAR_END })).toEqual({
      window: "2026-09-01 - 2026-11-30, 91 calendar days",
      facts: "contains a month end, a quarter end; no year end",
      noYearEnd: "This window does not contain a year end; a yearly job would not show in it.",
      gaps: "",
    });
  });

  it("a window with a year end carries no no-year-end sentence", () => {
    const words = i13WindowWords({ rangeStart: "2026-11-16T00:00:00Z", rangeEnd: "2027-02-14T00:00:00Z", calendarFacts: ALL_THREE });
    expect(words.facts).toBe("contains a month end, a quarter end, a year end");
    expect(words.noYearEnd).toBe("");
  });

  it("a window with no calendar end says so in words, and still carries the no-year-end sentence", () => {
    const words = i13WindowWords({ ...WINDOW, calendarFacts: NONE });
    expect(words.facts).toBe("no month end, quarter end, year end");
    expect(words.noYearEnd).not.toBe("");
  });

  it("prints nothing extra when the counter has no window or no facts (never 'no year end')", () => {
    expect(i13WindowLines({ notSeenCoveredDays: 90, coveredDays: 90 })).toEqual([]);
    expect(i13WindowLines(null)).toEqual([]);
    // A window without facts: the window line only.
    expect(i13WindowLines(WINDOW)).toEqual(["Counted window: 2026-09-01 - 2026-11-30"]);
    // Facts without a window, and a window that is not a ledger day: nothing.
    expect(i13WindowLines({ calendarFacts: NO_YEAR_END })).toEqual([]);
    expect(i13WindowLines({ rangeStart: "2026-09-01T13:00:00Z", rangeEnd: "yesterday", calendarFacts: NO_YEAR_END })).toEqual([]);
    // Facts that are not the closed shape are ignored.
    expect(i13WindowLines({ ...WINDOW, calendarFacts: { monthEnd: "yes", quarterEnd: true, yearEnd: false, spanDays: 91 } })).toEqual(["Counted window: 2026-09-01 - 2026-11-30"]);
  });

  it("words the coverage gaps per closed word, most days first, three words and '+N more'", () => {
    expect(coverageGapLine({ PARTIAL_GATEWAYS: 10 })).toBe("10 days not counted: partial gateways");
    expect(coverageGapLine({ RULE_CHANGED: 1 })).toBe("1 day not counted: rule changed");
    expect(coverageGapLine({ PARTIAL_GATEWAYS: 10, RULE_CHANGED: 2, NOT_LOGGED: 3 })).toBe(
      "10 days not counted: partial gateways; 3 days not counted: rule not logging; 2 days not counted: rule changed");
    expect(coverageGapLine({ PARTIAL_GATEWAYS: 10, RULE_CHANGED: 2, NOT_LOGGED: 3, DEGRADED: 1, LOG_UNKNOWN: 1 })).toMatch(/ \+2 more$/);
    expect(coverageGapLine({})).toBe("");
    expect(coverageGapLine({ PARTIAL_GATEWAYS: 0, COVERED: 5 })).toBe("");
    expect(coverageGapLine(null)).toBe("");
    // A word this screen does not know is shown as received and never looks counted.
    expect(coverageGapLine({ MADE_UP: 4 })).toBe("4 days not counted: unknown word MADE_UP");
  });

  it("the detail sentence carries the same lines, and stays as it was without a window", () => {
    const base: PolicyInsight = {
      insightId: "i13-d", insightType: "I13", evidenceGrade: "SUPPORTED", insightScope: "package",
      rules: [{ ruleId: "r3", number: 3, name: "RULE-ALPHA-03", insightRole: "subject" }], objectIds: [],
      raiseTo: { evidenceGrade: "SUPPORTED", insightNeeds: "NONE" }, insightCaveats: [], evidence: [],
      counter: { notSeenCoveredDays: 91, coveredDays: 91 },
    };
    const plain = insightHeadline(base);
    expect(plain).toContain("was not seen for 91 of 91 covered days of the rule. Not seen in the covered period. This is not proof that the object is unused.");
    expect(plain).not.toMatch(/year end|calendar|not counted/);
    const counter = { ...base.counter, ...WINDOW, calendarFacts: NO_YEAR_END, coverageGaps: { PARTIAL_GATEWAYS: 10 } } as unknown as PolicyInsight["counter"];
    const sentence = insightHeadline({ ...base, counter });
    expect(sentence.startsWith(plain)).toBe(true);
    expect(sentence).toContain("Counted window: 2026-09-01 - 2026-11-30, 91 calendar days.");
    expect(sentence).toContain("Calendar facts: contains a month end, a quarter end; no year end.");
    expect(sentence).toContain("This window does not contain a year end; a yearly job would not show in it.");
    expect(sentence).toContain("10 days not counted: partial gateways.");
  });
});
