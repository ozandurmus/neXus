import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { resetSharedApiCache } from "../src/auth/apiClient";
import { PolicyInsightsTab } from "../src/product-modules/policy/PolicyInsightsTab";
import {
  SCHEDULE_EXTENSION_NOTICE, i9SubKind, matchesQueueSubFilter, queueSubFilters, scheduleBoundWord, scheduleUsedByWords, shadowedButHit,
  unusedObservationSentence,
} from "../src/product-modules/policy/policyInsightActions";
import type { PolicyInsight, PolicyInsightCounts, PolicyInsightsPage } from "../src/auth/adminApi";

/**
 * Policy Insights cleanup workflows, delivery step 1 (design 2026-12-18 sections 4.2 and 9, Q19, Q20, Q23, Q26): the read-only timed-rule
 * inventory sub-filters, the closing-bound and shared-schedule words, the future-release notice on a schedule-extension request, the
 * Unused observation sentence and the "shadowed but hit" flag. Synthetic names only (RULE-ALPHA-*, PKG-ALPHA-01).
 */
const counts: PolicyInsightCounts = { rules: 10, decided: 4, upToWithLogs: 7, logResolvable: 3, collectionResolvable: 1, notResolvable: 2, notReadable: 4,
  waiting: 2, notDecidable: [], waitingRules: [], hitsCollected: 6, hitsMissing: 4, disabledRules: 1, outsideSecurityRules: 2 };

function row(id: string, num: number, type: PolicyInsight["insightType"], counter: PolicyInsight["counter"], evidence: string[] = ["Stored schedule has expired."]): PolicyInsight {
  return { insightId: id, insightType: type, evidenceGrade: "PROVEN", insightScope: "package",
    rules: [{ ruleId: `r${num}`, number: num, name: `RULE-ALPHA-${num}`, insightRole: "subject" }], objectIds: [],
    raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NONE" }, insightCaveats: [], evidence, counter: { sectionName: "SEC-ALPHA-01", ...counter } };
}
const ended = row("ended", 1, "I9", { scheduleSubKind: "EXPIRED", scheduleEnd: "2026-11-28T00:00:00Z", scheduleBound: "BOUNDED_ONE_TIME", usedByRules: 1, usedByScope: "PACKAGE" });
const bounded = row("bounded", 2, "I9", { scheduleSubKind: "BOUNDED", scheduleEnd: "2027-03-01T00:00:00Z", scheduleBound: "BOUNDED_RECURRING_HOURS", usedByRules: 2, usedByScope: "PACKAGE", timezoneKnown: true, expiryMarginHours: 0 },
  ["The schedule ends more than the expiring horizon from now."]);
const open = row("open", 3, "I9", { scheduleSubKind: "OPEN_ENDED_RECURRING", scheduleEnd: null, scheduleBound: "OPEN_ENDED", usedByRules: 1, usedByScope: "PACKAGE" },
  ["The schedule has no end date."]);

function page(extra: Partial<PolicyInsightsPage> = {}): PolicyInsightsPage {
  return { vendor: "CP", supported: true, insights: [ended], counts, total: 1, page: 0, pageSize: 200, days: 180, complete: true,
    collectedAt: "2026-12-01T10:00:00Z", byType: { I9: 1 }, byGrade: { PROVEN: 1 }, timedInventory: [bounded, open], ...extra } as PolicyInsightsPage;
}
function mount(p: PolicyInsightsPage) {
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    const path = new URL(String(url), "http://localhost").pathname;
    if (path === "/session/status") return new Response(JSON.stringify({ csrf_token: "csrf-synth" }), { status: 200 });
    if (path.endsWith("/proposals")) return new Response(JSON.stringify({ proposals: [], proposalsNote: "", may_write: false, may_approve: false }), { status: 200 });
    return new Response(JSON.stringify(p), { status: 200 });
  }));
  render(<ThemeProvider theme={m3Theme}><PolicyInsightsTab policy="pol-1" policyName="PKG-ALPHA-01" openRule={vi.fn()} /></ThemeProvider>);
}
afterEach(() => { cleanup(); resetSharedApiCache(); vi.unstubAllGlobals(); vi.restoreAllMocks(); window.localStorage.clear(); });

describe("timed-rule inventory sub-filters", () => {
  it("the inventory kinds are their own sub-kinds and never part of the default expired or expiring view", () => {
    expect(i9SubKind(bounded)).toBe("BOUNDED");
    expect(i9SubKind(open)).toBe("OPEN_ENDED_RECURRING");
    expect(matchesQueueSubFilter(bounded, "expired", "bounded", null)).toBe(true);
    expect(matchesQueueSubFilter(open, "expired", "open_ended", null)).toBe(true);
    expect(matchesQueueSubFilter(bounded, "expired", "all", null)).toBe(false);
    expect(matchesQueueSubFilter(open, "expired", "all", null)).toBe(false);
    expect(matchesQueueSubFilter(ended, "expired", "all", null)).toBe(true);
  });

  it("the sub-filter options count the inventory from the page and say what they count", () => {
    const options = queueSubFilters("expired", [ended], page());
    const byId = Object.fromEntries(options.map(o => [o.id, o]));
    expect(byId.bounded.count).toBe(1);
    expect(byId.open_ended.count).toBe(1);
    expect(byId.bounded.whatItCounts).toMatch(/not findings/);
    expect(byId.all.count).toBe(1);
    const older = queueSubFilters("expired", [ended], page({ timedInventory: undefined }));
    expect(older.find(o => o.id === "bounded")).toBeUndefined();
    expect(older.map(o => o.id)).toEqual(["expired", "expiring_14d", "schedule_unknown", "all"]);
  });

  it("the closing bound and the shared-schedule count are worded, and an uncounted schedule says nothing", () => {
    expect(scheduleBoundWord(bounded)).toBe("Bounded · daily or repeating hours");
    expect(scheduleBoundWord(open)).toBe("Open-ended · no end date");
    expect(scheduleBoundWord(row("x", 9, "I9", { scheduleBound: "LEAK" }))).toBe("UNKNOWN: closing bound not provable");
    expect(scheduleUsedByWords(bounded)).toBe("Schedule used by 2 rules in this package");
    expect(scheduleUsedByWords(open)).toBe("Schedule used by 1 rule in this package");
    expect(scheduleUsedByWords(row("x", 9, "I9", {}))).toBeNull();
    expect(scheduleUsedByWords(row("x", 9, "I10", { usedByRules: 3 }))).toBeNull();
  });

  it("lists the bounded rules read-only, with the closing bound, the shared count and the future-release notice on an extension request", async () => {
    mount(page());
    await screen.findByRole("region", { name: "Action queues" });
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="expired"]')!);
    fireEvent.click(document.querySelector<HTMLElement>('[data-subfilter="bounded"]')!);
    await waitFor(() => expect(document.querySelector('tr[data-insight-id="bounded"]')).not.toBeNull());
    expect(document.querySelector('tr[data-insight-id="open"]')).toBeNull();
    const tr = document.querySelector('tr[data-insight-id="bounded"]')!;
    expect(tr.querySelector('[data-field="queueScheduleBound"]')?.textContent).toBe("Bounded · daily or repeating hours");
    expect(tr.querySelector('[data-field="queueScheduleUsedBy"]')?.textContent).toBe("Schedule used by 2 rules in this package");
    expect(tr.querySelector('[data-field="extensionNotice"]')).toBeNull();
    fireEvent.click(tr.querySelector<HTMLElement>('[data-field="requestExtension"]')!);
    expect(tr.querySelector('[data-field="extensionNotice"]')?.textContent).toBe(SCHEDULE_EXTENSION_NOTICE);
  });
});

describe("Unused observation gate words and the shadowed-but-hit flag", () => {
  it("prints the window, the package age and what each count counts; an unprovable age reads UNKNOWN, never zero", () => {
    const base = { requiredDays: 90, packageObservedDays: 120, packageObservationStart: "2026-08-03T00:00:00Z", offered: 4, underObservation: 1, unproven: 0, readable: true,
      offeredByLastHit: 2, offeredByVendorDate: 1, offeredByObservation: 1 };
    const text = unusedObservationSentence(page({ unusedObservation: base }));
    expect(text).toContain("Unused window: 90 days. 4 rules offered for cleanup: 2 because the last hit on the management server is older than 90 days");
    expect(text).toContain("1 with no hit recorded because a management server date shows the rule is older than 90 days");
    expect(text).toContain("1 with no hit recorded and no such date because Overwatch has watched them for 90 days.");
    expect(text).toContain("1 rule held: no hit is recorded and no management server date shows the age. 1 watched for fewer than 90 days");
    expect(text).toContain("package watched 120 days at the snapshot");
    expect(unusedObservationSentence(page({ unusedObservation: { ...base, underObservation: 0 } }))).toContain("No rule is held.");
    const unknown = unusedObservationSentence(page({ unusedObservation: { ...base, packageObservedDays: null, readable: false } }));
    expect(unknown).toContain("package watched UNKNOWN days");
    expect(unknown).toContain("The stored watch history could not be read.");
    expect(unusedObservationSentence(page({ unusedObservation: null }))).toBeNull();
    expect(unusedObservationSentence(null)).toBeNull();
  });

  it("flags a shadowed rule with hits, keeps no-hit false and no-counter unknown", () => {
    expect(shadowedButHit(row("a", 1, "I1", { shadowedButHit: true }))).toBe(true);
    expect(shadowedButHit(row("a", 1, "I2", { shadowedButHit: false }))).toBe(false);
    expect(shadowedButHit(row("a", 1, "I1", { shadowedButHit: null }))).toBeNull();
    expect(shadowedButHit(row("a", 1, "I10", { shadowedButHit: true }))).toBeNull();
  });
});
