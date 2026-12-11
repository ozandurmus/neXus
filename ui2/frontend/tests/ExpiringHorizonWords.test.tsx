import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { DEFAULT_EXPIRING_HORIZON_DAYS, expiringHorizonDays, horizonDaysWords } from "../src/auth/policyScheduleSettingsApi";
import { scheduleStateCountSentence, scheduleStateFilters, scheduleStateWords, SCHEDULE_STATE_FILTERS } from "../src/product-modules/policy/scheduleStateWords";
import { SCHEDULE_PRESET_LABELS, SCHEDULE_PRESET_SENTENCES, schedulePresetLabels, schedulePresetSentences } from "../src/product-modules/policy/policyScheduleFilter";
import { HYGIENE_SUMMARY_COLUMN_TITLES, PolicyHygieneSummaryTable, expiredSplit, hygieneSummaryColumnTitles, type PolicyHygieneSummaryWithHa } from "../src/product-modules/policy/PolicyHygieneSummaryTable";
import { PolicyHygieneTab } from "../src/product-modules/policy/PolicyHygieneTab";
import { expiringWithin, insightHeadline, suggestedActions } from "../src/product-modules/policy/policyInsightActions";
import { hygieneBadges } from "../src/product-modules/policy/PolicyRuleViewer";
import type { PolicyHygienePage, PolicyInsight, PolicyRule, PolicyScheduleState } from "../src/auth/adminApi";

/**
 * The expiring horizon is a setting (1 to 90 days, default 14), so every screen that used to print "14 days" prints the number
 * the server answered with and falls back to 14 only when an older answer does not carry it.
 */
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });
const themed = (node: React.ReactNode) => <ThemeProvider theme={m3Theme}>{node}</ThemeProvider>;

describe("the horizon helpers", () => {
  it("read the answer's number and fall back to 14 for anything else", () => {
    expect(expiringHorizonDays({ expiringHorizonDays: 30 })).toBe(30);
    expect(expiringHorizonDays({ expiringHorizonDays: 1 })).toBe(1);
    expect(expiringHorizonDays({ expiringHorizonDays: 90 })).toBe(90);
    for (const bad of [{}, null, undefined, { expiringHorizonDays: 0 }, { expiringHorizonDays: 91 }, { expiringHorizonDays: 2.5 }, { expiringHorizonDays: "30" }]) {
      expect(expiringHorizonDays(bad)).toBe(DEFAULT_EXPIRING_HORIZON_DAYS);
    }
    expect(horizonDaysWords(1)).toBe("1 day");
    expect(horizonDaysWords(14)).toBe("14 days");
  });
});

describe("the object list and filter words", () => {
  const state = (over: Partial<PolicyScheduleState>): PolicyScheduleState => ({ status: "active", expiring: true, daysLeft: null, timezoneKnown: true, asOf: "2026-12-01T12:00:00Z", ...over });
  it.each([[1, "1 day"], [30, "30 days"], [90, "90 days"]])("a state evaluated with %i names %s; the menu and the count sentence follow", (days, words) => {
    expect(scheduleStateWords(state({ expiringHorizonDays: days }), null).label).toBe(`Active now · Expires within ${words}`);
    expect(scheduleStateWords(state({ expiringHorizonDays: days, daysLeft: 3 }), null).label).toBe("Active now · Expires in 3 days");
    expect(scheduleStateFilters(days).expiring).toBe(`Expiring within ${words}`);
    expect(scheduleStateCountSentence("expiring", 2, days)).toBe(`2 time objects expiring within ${words} in this container`);
  });
  it("keeps today's words for the default and for a state without a horizon", () => {
    expect(scheduleStateWords(state({}), null).label).toBe("Active now · Expires within 14 days");
    expect(SCHEDULE_STATE_FILTERS.expiring).toBe("Expiring within 14 days");
    expect(scheduleStateCountSentence("expiring", 1)).toBe("1 time object expiring within 14 days in this container");
  });
  it("renames the rules table's Time objects preset and its sentence", () => {
    expect(schedulePresetLabels(45).expiring).toBe("Expiring within 45 days");
    expect(schedulePresetSentences(45).expiring).toBe("Rules whose time window ends within 45 days.");
    expect(SCHEDULE_PRESET_LABELS.expiring).toBe("Expiring within 14 days");
    expect(SCHEDULE_PRESET_SENTENCES.expiring).toBe("Rules whose time window ends within 14 days.");
    expect(schedulePresetLabels(45).expired).toBe("Expired");
  });
});

describe("the hygiene words", () => {
  const counts = { shadowed: 0, conflict: 0, disabled: 0, unused: 0, expired: 12, broad: 0, unknown: 0 };
  const summary = (horizon?: number): PolicyHygieneSummaryWithHa => ({ containers: [{ sourceId: "s1", sourceName: "MGR-BRAVO-01", vendor: "ASA", containerId: "c1", containerName: "FW-TANGO-04",
    snapshotAt: "2026-11-30T08:00:00Z", state: "READY", rules: 40, accessRules: 34, inlineLayerRules: 0, natRules: 6, otherRules: 0, counts, ...(horizon ? { expiredDetail: { ended: 5, expiring: 7, asOf: "2026-12-01T10:00:00Z", expiringHorizonDays: horizon } } : {}) }],
    totals: counts, rules: 40, pending: 0, days: 90, ...(horizon ? { expiredDetailTotals: { ended: 5, expiring: 7, asOf: "2026-12-01T10:00:00Z", expiringHorizonDays: horizon } } : {}) });
  it("the summary column title and the split hover name the horizon of the answer", () => {
    expect(hygieneSummaryColumnTitles(30).expired).toBe("Rules whose stored schedule has ended, and rules whose schedule ends within 30 days. A rule counted here may still be active.");
    expect(HYGIENE_SUMMARY_COLUMN_TITLES.expired).toContain("within 14 days");
    expect(expiredSplit({ ended: 5, expiring: 7, asOf: "2026-12-01T10:00:00Z", expiringHorizonDays: 1 })?.title).toContain("ends within 1 day;");
    expect(expiredSplit({ ended: 5, expiring: 7, asOf: "2026-12-01T10:00:00Z" })?.title).toContain("ends within 14 days;");
    render(themed(<PolicyHygieneSummaryTable summary={summary(60)} />));
    expect(screen.getByRole("columnheader", { name: "Expired or expiring" })).toHaveAttribute("title", expect.stringContaining("within 60 days"));
    expect(screen.getByText("FW-TANGO-04").closest("tr")?.querySelector("td[title]")?.getAttribute("title")).toContain("within 60 days");
  });
  it("the Hygiene tab chip and class menu print the horizon of the page", async () => {
    const page: PolicyHygienePage = { rows: [], counts, total: 0, page: 0, pageSize: 200, budgetReached: false, days: 90, expiringHorizonDays: 7 };
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(page), { status: 200 })));
    render(themed(<PolicyHygieneTab openObject={vi.fn()} policy="p1" openRule={vi.fn()} />));
    expect(await screen.findByRole("button", { name: "expired or expiring (schedule ended or ends within 7 days): 12" })).toBeInTheDocument();
    expect(screen.queryByText(/within 14 days/)).toBeNull();
  });
});

describe("the rule viewer and the insight words", () => {
  const rule = (over: Record<string, unknown>) => ({ id: "r1", number: 1, name: "RULE-ALPHA-01", enabled: true, timeStatus: "active", expiring: true, hygiene: undefined, ...over }) as unknown as PolicyRule;
  it("the Expiring badge falls back to the horizon of the rule's own answer", () => {
    expect(hygieneBadges(rule({ expiringHorizonDays: 30 })).find(b => b.key === "expired")?.tip).toBe("Stored schedule expires within 30 days.");
    expect(hygieneBadges(rule({})).find(b => b.key === "expired")?.tip).toBe("Stored schedule expires within 14 days.");
  });
  it("matches the finding sentence for any number of days", () => {
    expect(expiringWithin(["Stored schedule expires within 30 days."])).toBe("30 days");
    expect(expiringWithin(["Stored schedule expires within 1 day."])).toBe("1 day");
    expect(expiringWithin(["Stored schedule expires within 90 days."])).toBe("90 days");
    expect(expiringWithin(["Stored schedule has expired."])).toBeNull();
    expect(expiringWithin(["Stored schedule expires within 0 days.", "Stored schedule expires within 91 days."])).toBeNull();
    expect(expiringWithin([])).toBeNull();
  });
  it("the I9 headline and the suggested action say the number the server used", () => {
    const make = (evidence: string[]) => ({ insightId: "99999999-9999-9999-9999-999999999999", insightType: "I9", evidenceGrade: "PROVEN", insightScope: "package",
      rules: [{ ruleId: "r3", number: 3, name: "RULE-ALPHA-03", insightRole: "subject" }], objectIds: [], raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NONE" },
      insightCaveats: [], evidence, counter: {} }) as unknown as PolicyInsight;
    expect(insightHeadline(make(["Stored schedule expires within 30 days."]))).toBe("Rule #3 (RULE-ALPHA-03) is limited to a schedule that ends within 30 days.");
    expect(insightHeadline(make(["Stored schedule expires within 1 day."]))).toBe("Rule #3 (RULE-ALPHA-03) is limited to a schedule that ends within 1 day.");
    expect(insightHeadline(make(["Stored schedule has expired."]))).toBe("Rule #3 (RULE-ALPHA-03) is limited to a schedule that has already ended.");
    const [remove] = suggestedActions(make(["Stored schedule expires within 30 days."]));
    expect(remove.plan).toBe("Remove rule #3 (RULE-ALPHA-03) once its schedule has ended.");
  });
});

