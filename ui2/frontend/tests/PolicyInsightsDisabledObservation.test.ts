import { describe, expect, it } from "vitest";
import { disabledObservation, matchesQueueSubFilter, queueSubFilters } from "../src/product-modules/policy/policyInsightActions";
import type { PolicyInsight, PolicyInsightsPage } from "../src/auth/adminApi";

/**
 * The Disabled queue (I8) reads the keys the server writes into the I8 counter (PolicyInsights.disabledRule):
 * disabledSinceState, observedDisabledSince, observedDisabledDays, firstCollectionAt, attributionState, actorName.
 * The Java contract test PolicyInsightsI8WireKeysTest pins the same names on the server side.
 * Synthetic data only; the snapshot time is passed explicitly, never the wall clock.
 */
const SNAPSHOT_AT = "2026-12-07T10:00:00Z";
const DAY = 86_400_000;

function i8(id: string, counter: PolicyInsight["counter"], grade: PolicyInsight["evidenceGrade"] = "PROVEN"): PolicyInsight {
  return {
    insightId: id, insightType: "I8", evidenceGrade: grade, insightScope: "package",
    rules: [{ ruleId: `r-${id}`, number: 1, name: "RULE-ALPHA-001", insightRole: "subject" }],
    objectIds: [], raiseTo: { evidenceGrade: grade, insightNeeds: "NONE" }, insightCaveats: [], evidence: ["Rule is disabled."], counter,
  };
}
const sinceDaysAgo = (n: number) => new Date(Date.parse(SNAPSHOT_AT) - n * DAY).toISOString();
const observed = (id: string, days: number | null, since: string, extra: PolicyInsight["counter"] = {}) =>
  i8(id, { disabledSinceState: "OBSERVED", observedDisabledSince: since, observedDisabledDays: days, firstCollectionAt: null, disabledSinceMarker: null,
    attributionState: "UNKNOWN", actorName: null, actorReason: "NO_LINK_RECORDED", ...extra });
const firstCollection = (id: string) =>
  i8(id, { disabledSinceState: "FIRST_COLLECTION", observedDisabledSince: null, observedDisabledDays: null, firstCollectionAt: "2026-05-20T06:15:00Z",
    disabledSinceMarker: "Disabled at first collection 2026-05-20", attributionState: "UNKNOWN", actorName: null, actorReason: "NO_LINK_RECORDED" });
const unknown = (id: string) =>
  i8(id, { disabledSinceState: "UNKNOWN", observedDisabledSince: null, observedDisabledDays: null, firstCollectionAt: null, disabledSinceMarker: null,
    attributionState: "UNKNOWN", actorName: null, actorReason: "NO_LINK_RECORDED" });

describe("disabledObservation reads the wire keys of the I8 counter", () => {
  it("OBSERVED with the server's day count: days and since", () => {
    const o = disabledObservation(observed("a", 97, "2026-09-01T12:00:00Z"), SNAPSHOT_AT);
    expect(o).toMatchObject({ kind: "TRANSITION", days: 97, since: "2026-09-01T12:00:00Z" });
    expect(o.label).toMatch(/^Observed disabled 97 d \(since /);
  });

  it("OBSERVED with a null day count: computed from the passed snapshot time", () => {
    const o = disabledObservation(observed("b", null, "2026-09-03T10:00:00Z"), SNAPSHOT_AT);
    expect(o).toMatchObject({ kind: "TRANSITION", days: 95 });
    expect(o.label).toMatch(/^Observed disabled 95 d \(since /);
  });

  it("OBSERVED with a null day count and no snapshot time: since only, no invented number", () => {
    const o = disabledObservation(observed("c", null, "2026-09-03T10:00:00Z"));
    expect(o.kind).toBe("TRANSITION");
    expect(o.days).toBeNull();
    expect(o.label).toMatch(/^Observed disabled since /);
  });

  it("FIRST_COLLECTION: the first-collection date, never a day count", () => {
    const o = disabledObservation(firstCollection("d"), SNAPSHOT_AT);
    expect(o).toMatchObject({ kind: "FIRST_COLLECTION", days: null, since: "2026-05-20T06:15:00Z" });
    expect(o.label).toMatch(/^Disabled at first collection /);
  });

  it("FIRST_COLLECTION never gets days even when a stray day count is present", () => {
    const o = disabledObservation(i8("e", { disabledSinceState: "FIRST_COLLECTION", firstCollectionAt: "2026-05-20T06:15:00Z", observedDisabledDays: 200 }), SNAPSHOT_AT);
    expect(o.days).toBeNull();
  });

  it("UNKNOWN: reads UNKNOWN with no date and no days", () => {
    const o = disabledObservation(unknown("f"), SNAPSHOT_AT);
    expect(o).toMatchObject({ kind: "UNKNOWN", days: null, since: null, label: "Observed disabled since: UNKNOWN" });
  });

  it("a counter without the state word, or with a made-up one, is UNKNOWN even beside a date", () => {
    expect(disabledObservation(i8("g", { observedDisabledSince: "2026-09-03T10:00:00Z", observedDisabledDays: 95 }), SNAPSHOT_AT).kind).toBe("UNKNOWN");
    expect(disabledObservation(i8("h", { disabledSinceState: "MADE_UP", observedDisabledSince: "2026-09-03T10:00:00Z" }), SNAPSHOT_AT).kind).toBe("UNKNOWN");
    expect(disabledObservation(i8("i", {}), SNAPSHOT_AT).kind).toBe("UNKNOWN");
  });

  it("each attribution word is shown, and a made-up word reads UNKNOWN", () => {
    for (const word of ["VENDOR_STAMPED", "MATCHED", "AMBIGUOUS", "UNKNOWN"]) {
      expect(disabledObservation(observed("j", 40, sinceDaysAgo(40), { attributionState: word }), SNAPSHOT_AT).attribution).toBe(word);
    }
    for (const bad of ["TRUSTED", "matched", "", "UNSUPPORTED"]) {
      expect(disabledObservation(observed("k", 40, sinceDaysAgo(40), { attributionState: bad }), SNAPSHOT_AT).attribution).toBe("UNKNOWN");
    }
    expect(disabledObservation(observed("l", 40, sinceDaysAgo(40), { attributionState: 7 as unknown as string }), SNAPSHOT_AT).attribution).toBe("UNKNOWN");
  });

  it("the actor name is shown only beside VENDOR_STAMPED or MATCHED", () => {
    const named = (word: string) => disabledObservation(observed("m", 40, sinceDaysAgo(40), { attributionState: word, actorName: "USR-ALPHA-01" }), SNAPSHOT_AT).actorName;
    expect(named("VENDOR_STAMPED")).toBe("USR-ALPHA-01");
    expect(named("MATCHED")).toBe("USR-ALPHA-01");
    expect(named("AMBIGUOUS")).toBeNull();
    expect(named("UNKNOWN")).toBeNull();
    expect(named("MADE_UP")).toBeNull();
  });
});

describe("the 30 / 90 / 180 d pills count the right rules", () => {
  const insights: PolicyInsight[] = [
    observed("d29", 29, sinceDaysAgo(29)),
    observed("d30", 30, sinceDaysAgo(30)),
    observed("d90", 90, sinceDaysAgo(90)),
    observed("d180", null, sinceDaysAgo(180)), // days computed from the snapshot time
    firstCollection("first"),
    unknown("unk"),
  ];
  const page = { collectedAt: SNAPSHOT_AT } as PolicyInsightsPage;

  it("counts by the observed days; first-collection and unknown rules are in no age pill", () => {
    const pills = Object.fromEntries(queueSubFilters("disabled", insights, page).map(p => [p.id, p.count]));
    expect(pills).toMatchObject({ all: 6, gte_30d: 3, gte_90d: 2, gte_180d: 1 });
  });

  it("the row filter agrees with the pill for each rule", () => {
    const keep = (sub: string) => insights.filter(i => matchesQueueSubFilter(i, "disabled", sub, SNAPSHOT_AT)).map(i => i.insightId);
    expect(keep("gte_30d")).toEqual(["d30", "d90", "d180"]);
    expect(keep("gte_90d")).toEqual(["d90", "d180"]);
    expect(keep("gte_180d")).toEqual(["d180"]);
  });
});
