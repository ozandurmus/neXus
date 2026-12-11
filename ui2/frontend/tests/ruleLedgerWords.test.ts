import { expect, it } from "vitest";
import type { RuleCoverageWord, RuleLedgerEntry } from "../src/auth/adminApi";
import { LEDGER_LOADING, LEDGER_UNAVAILABLE, NEVER_IN_EXPORT_SUB, NOT_SEEN_SENTENCE, coverageWordText, coveredDaysText, evidenceAge, ledgerDate, parseRuleLedger, ruleLedgerFacts, ruleLedgerWords, type RuleLedgerLoad } from "../src/product-modules/policy/ruleLedgerWords";

const entry = (over: Partial<RuleLedgerEntry> = {}): RuleLedgerEntry => ({ ruleId: "rule-1", state: "SEEN", reason: null, lastSeen: "2026-10-02T09:15:00Z", firstSeen: "2026-09-20T01:00:00Z",
  flowCount: 1234, daysSeen: 6, coveredDays: 3, calendarSpanDays: 5, latestCoverageWord: "COVERED", latestCoverageDay: "2026-11-30", missingGateways: 0, identityFallback: false, neverInExport: false, ...over });
const ready = (e: RuleLedgerEntry): RuleLedgerLoad => ({ status: "ready", entries: new Map([[e.ruleId, e]]) });
const all = (e: RuleLedgerEntry) => { const w = ruleLedgerWords(ready(e), e.ruleId); return `${w.head} ${w.sub} ${w.detail}`; };

it("a seen rule shows its last day, the age of that evidence and the covered days, each saying what it counts", () => {
  const words = ruleLedgerWords(ready(entry()), "rule-1");
  expect(words).toMatchObject({ kind: "SEEN", head: "Last seen 2026-10-02", tone: "seen", coveredDays: "3 covered days" });
  expect(words.sub).toBe("59 days before the newest log day (2026-11-30) · 3 covered days");
  expect(words.detail).toContain("3 covered days of 5 calendar days (COVERED days only)");
  expect(ruleLedgerWords(ready(entry({ lastSeen: "2026-11-30T23:59:00Z", coveredDays: 1 })), "rule-1").sub).toBe("on the newest log day (2026-11-30) · 1 covered day");
  expect(evidenceAge("2026-11-29T00:00:00Z", "2026-11-30")).toBe("1 day before the newest log day (2026-11-30)");
  expect(evidenceAge("2026-12-05T00:00:00Z", "2026-11-30")).toBe("newest log day unknown");
  expect(evidenceAge("2026-10-02T00:00:00Z", null)).toBe("newest log day unknown");
});
it("the facts of a seen rule add the first seen day, the days seen and the flow count", () => {
  expect(ruleLedgerFacts(ready(entry()), "rule-1")).toEqual([
    { label: "Last seen in logs", value: "2026-10-02" }, { label: "First seen in logs", value: "2026-09-20" },
    { label: "Days seen", value: "6 days" }, { label: "Flow count", value: "1,234 flows" },
    { label: "Covered days", value: "3 covered days of 5 calendar days" }, { label: "Latest coverage", value: "Covered (2026-11-30)" },
  ]);
  expect(ruleLedgerFacts(ready(entry({ daysSeen: 1, flowCount: 1 })), "rule-1").map(fact => fact.value)).toContain("1 flow");
  expect(ruleLedgerFacts(LEDGER_UNAVAILABLE, "rule-1")).toEqual([]);
});
it("a rule not seen in a covered period carries the contract sentence and never says unused as a finding", () => {
  const e = entry({ state: "NOT_SEEN_IN_COVERED_PERIOD", lastSeen: null, firstSeen: null, flowCount: 0, daysSeen: 0, coveredDays: 4, calendarSpanDays: 6 });
  const words = ruleLedgerWords(ready(e), "rule-1");
  expect(words).toMatchObject({ kind: "NOT_SEEN_IN_COVERED_PERIOD", head: "Not seen in the covered period", sub: "4 covered days", tone: "neutral" });
  expect(words.detail).toContain(NOT_SEEN_SENTENCE);
  expect(NOT_SEEN_SENTENCE).toBe("Not seen in the covered period. This is not proof that the object is unused.");
  expect(`${words.head} ${words.sub}`).not.toMatch(/unused/i);
  expect(ruleLedgerFacts(ready(e), "rule-1").map(fact => fact.label)).toEqual(["Covered days", "Latest coverage"]);
});
it("every coverage word that does not make a rule evaluable is said in words and is never an unused verdict", () => {
  const expected: Array<[RuleCoverageWord, number, string]> = [
    ["NOT_LOGGED", 0, "Not logged by this rule"], ["LOG_UNKNOWN", 0, "Log setting unknown"], ["PARTIAL_GATEWAYS", 2, "Partial: 2 gateways missing"],
    ["PARTIAL_GATEWAYS", 1, "Partial: 1 gateway missing"], ["RULE_CHANGED", 0, "Rule changed that day"], ["DEGRADED", 0, "Degraded"],
    ["COUNTER_COVERED", 0, "Covered by counters"], ["LOG_COUNTER_MISMATCH", 0, "Logs and counters disagree"],
  ];
  for (const [word, missing, text] of expected) {
    const e = entry({ state: "NOT_EVALUABLE", lastSeen: null, firstSeen: null, flowCount: 0, daysSeen: 0, coveredDays: 0, latestCoverageWord: word, missingGateways: missing });
    const words = ruleLedgerWords(ready(e), "rule-1");
    expect(words.head).toBe(text);
    expect(words).toMatchObject({ kind: "NOT_EVALUABLE", sub: "Not evaluable", tone: "warn" });
    expect(`${words.head} ${words.sub}`).not.toMatch(/unused/i);
    expect(words.detail).toContain("This does not show the rule was unused.");
    expect(all(e)).not.toMatch(/\b(safe|ok|healthy)\b/i);
  }
  expect(ruleLedgerWords(ready(entry({ state: "NOT_EVALUABLE", latestCoverageWord: "PARTIAL_GATEWAYS", missingGateways: 2, coveredDays: 2 })), "rule-1").sub).toBe("Not evaluable · 2 covered days");
  expect(coverageWordText(null)).toBe("Coverage unknown");
  expect(coverageWordText("PARTIAL_GATEWAYS", 0)).toBe("Partial: gateways missing");
});
it("a rule with no ledger rows reads No log days uploaded, as UNKNOWN", () => {
  const words = ruleLedgerWords(ready(entry({ state: "NO_LEDGER_DAYS", lastSeen: null, firstSeen: null, flowCount: 0, daysSeen: 0, coveredDays: 0, calendarSpanDays: 0, latestCoverageWord: null, latestCoverageDay: null })), "rule-1");
  expect(words).toMatchObject({ kind: "NO_LEDGER_DAYS", head: "No log days uploaded", sub: "UNKNOWN", coveredDays: "" });
  expect(`${words.head} ${words.sub}`).not.toMatch(/unused/i);
});
it("an UNKNOWN rule says why, never No log days uploaded", () => {
  const reasons = { LEDGER_UNREADABLE: "the ledger could not be read", SNAPSHOT_UNREADABLE: "the stored policy could not be read", RULE_NOT_IN_SNAPSHOT: "the rule is not in the stored policy",
    NO_LEDGER_KEY: "the rule has no stable identity the ledger can use", SHARED_LEDGER_KEY: "the rule shares its identity with another rule" } as const;
  for (const [reason, text] of Object.entries(reasons)) {
    const words = ruleLedgerWords(ready(entry({ state: "UNKNOWN", reason: reason as keyof typeof reasons, lastSeen: null, coveredDays: 0 })), "rule-1");
    expect(words).toMatchObject({ kind: "UNKNOWN", head: "Log evidence UNKNOWN", sub: text });
    expect(words.head).not.toContain("No log days");
  }
});
it("a name-identified rule says a rename starts a new history", () => {
  expect(ruleLedgerWords(ready(entry({ identityFallback: true })), "rule-1").detail).toContain("identified by name only");
  expect(ruleLedgerWords(ready(entry()), "rule-1").detail).not.toContain("identified by name only");
});
it("a loading, failed or missing answer says so and keeps counter evidence out of it", () => {
  expect(ruleLedgerWords(LEDGER_LOADING, "rule-1")).toMatchObject({ kind: "LOADING", head: "Loading log evidence…" });
  for (const load of [LEDGER_UNAVAILABLE, undefined, ready(entry({ ruleId: "other" }))]) {
    const words = ruleLedgerWords(load, "rule-1");
    expect(words).toMatchObject({ kind: "UNAVAILABLE", head: "Log evidence unavailable", sub: "" });
    expect(words.detail).toContain("says nothing about whether the rule was seen");
  }
});
it("parses only the closed shape the route sends", () => {
  const good = { rules: [entry(), entry({ ruleId: "rule-2", state: "NO_LEDGER_DAYS", lastSeen: null, firstSeen: null, latestCoverageWord: null, latestCoverageDay: null })], countedWords: ["COVERED"] };
  expect([...parseRuleLedger(good)!.keys()]).toEqual(["rule-1", "rule-2"]);
  expect(parseRuleLedger({ sections: [] })).toBeNull();
  expect(parseRuleLedger(null)).toBeNull();
  expect(parseRuleLedger({ rules: [{ ...entry(), state: "UNUSED" }] })).toBeNull();
  expect(parseRuleLedger({ rules: [{ ...entry(), lastSeen: "not-a-date" }] })).toBeNull();
  expect(parseRuleLedger({ rules: [{ ...entry(), coveredDays: -1 }] })).toBeNull();
  expect(parseRuleLedger({ rules: [{ ...entry(), latestCoverageWord: "SAFE" }] })).toBeNull();
  expect(parseRuleLedger({ rules: [null] })).toBeNull();
});
// ---- never in an upload (amendment 6.5, last paragraph)
const notSeen = (over: Partial<RuleLedgerEntry> = {}) => entry({ state: "NOT_SEEN_IN_COVERED_PERIOD", lastSeen: null, firstSeen: null, flowCount: 0, daysSeen: 0, coveredDays: 90, calendarSpanDays: 90, ...over });
it("a not-seen rule flagged never in an upload keeps its head and says to check the export query, with the covered days it counts", () => {
  const words = ruleLedgerWords(ready(notSeen({ neverInExport: true })), "rule-1");
  expect(words).toMatchObject({ kind: "NOT_SEEN_IN_COVERED_PERIOD", head: "Not seen in the covered period", tone: "neutral", neverInExport: true, coveredDays: "90 covered days" });
  expect(words.sub).toBe("Never in an upload: check that the export query includes this rule's traffic · 90 covered days");
  expect(words.sub).toContain(NEVER_IN_EXPORT_SUB);
  expect(words.detail).toContain(NOT_SEEN_SENTENCE);
  expect(words.detail).toContain("Check that the export query includes this rule's traffic.");
  expect(ruleLedgerFacts(ready(notSeen({ neverInExport: true })), "rule-1").map(fact => fact.label)).toEqual(["Uploads", "Covered days", "Latest coverage"]);
});
it("the never-in-an-upload words never say unused, safe, ok or healthy outside the contract sentence", () => {
  const words = ruleLedgerWords(ready(notSeen({ neverInExport: true })), "rule-1");
  const free = `${words.head} ${words.sub} ${words.detail.replace(NOT_SEEN_SENTENCE, "")} ${ruleLedgerFacts(ready(notSeen({ neverInExport: true })), "rule-1").map(f => f.value).join(" ")}`;
  expect(free).not.toMatch(/unused|\b(safe|ok|healthy)\b/i);
  expect(`${words.head} ${words.sub}`).not.toMatch(/unused/i);
});
it("a not-seen rule that is not flagged keeps the unchanged cell", () => {
  const words = ruleLedgerWords(ready(notSeen({ coveredDays: 89, calendarSpanDays: 89 })), "rule-1");
  expect(words).toMatchObject({ head: "Not seen in the covered period", sub: "89 covered days", neverInExport: false });
  expect(words.detail).not.toContain("export query");
  expect(ruleLedgerFacts(ready(notSeen({ coveredDays: 89 })), "rule-1").map(fact => fact.label)).toEqual(["Covered days", "Latest coverage"]);
});
it("the flag is honoured for the not-seen state only", () => {
  for (const state of ["SEEN", "NOT_EVALUABLE", "NO_LEDGER_DAYS", "UNKNOWN"] as const) {
    const words = ruleLedgerWords(ready(entry({ state, neverInExport: true, reason: state === "UNKNOWN" ? "NO_LEDGER_KEY" : null })), "rule-1");
    expect(words.neverInExport, state).toBe(false);
    expect(`${words.sub} ${words.detail}`, state).not.toContain("export query");
  }
});
it("a body without the field reads as false and a field that is not a boolean makes the body unreadable", () => {
  const { neverInExport: _dropped, ...bare } = entry({ state: "NOT_SEEN_IN_COVERED_PERIOD", lastSeen: null });
  expect(parseRuleLedger({ rules: [bare] })!.get("rule-1")!.neverInExport).toBe(false);
  expect(parseRuleLedger({ rules: [{ ...bare, neverInExport: true }] })!.get("rule-1")!.neverInExport).toBe(true);
  for (const wrong of ["yes", 1, null, {}, []]) expect(parseRuleLedger({ rules: [{ ...bare, neverInExport: wrong }] }), String(wrong)).toBeNull();
});
it("dates and counts are plain words", () => {
  expect(ledgerDate("2026-10-02T09:15:00Z")).toBe("2026-10-02");
  expect(ledgerDate(null)).toBe("UNKNOWN");
  expect(ledgerDate("garbage")).toBe("UNKNOWN");
  expect(coveredDaysText({ coveredDays: 1 })).toBe("1 covered day");
  expect(coveredDaysText({ coveredDays: 0 })).toBe("0 covered days");
});

import { chunkRuleIds, LEDGER_QUERY_BUDGET, LEDGER_RULE_CHUNK } from "../src/product-modules/policy/useRuleLedger";
it("chunks ids under the id count and the query length budget, losing none", () => {
    const ids = Array.from({ length: 1000 }, (_, i) => `rule-${String(i).padStart(4, "0")}-${"x".repeat(36)}`);
    const chunks = chunkRuleIds(ids);
    expect(chunks.flat()).toEqual(ids);
    for (const chunk of chunks) {
      expect(chunk.length).toBeLessThanOrEqual(LEDGER_RULE_CHUNK);
      expect(chunk.map(id => `&rule=${encodeURIComponent(id)}`).join("").length).toBeLessThanOrEqual(LEDGER_QUERY_BUDGET);
    }
    expect(chunks.length).toBeGreaterThan(5);
  });
