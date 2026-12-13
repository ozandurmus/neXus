import { expect, it, vi } from "vitest";
import {
  RULE_USAGE_REMOVED_CSV_HEADER, removedRulesExportable, ruleUsageLedgerRemovedRulesCsv, ruleUsageLedgerRemovedRulesFileName,
} from "../src/product-modules/policy/ruleUsageLedgerRemovedRulesCsv";
import { NO_RULE_NAME, removedRuleDaysSeen, removedRuleFlows, removedRuleKept, removedRuleSeen } from "../src/product-modules/policy/ruleUsageLedgerWords";
import { toCsv } from "../src/ui-kit/csv";
import type { RuleUsageLedgerRemovedRule, RuleUsageLedgerRemovedRules } from "../src/modules/policy/api";

const rule = (over: Partial<RuleUsageLedgerRemovedRule> = {}): RuleUsageLedgerRemovedRule => ({ label: "7 · RULE-SYNTH-OLD", removedOn: "2026-11-20", addedOn: "2026-10-01",
  lastSeenInLogs: "2026-11-10", daysSeen: 12, flowCount: 120_000, coveredDays: 30, keptUntil: "2027-12-25", identityFallback: false, ...over });
const removed = (rules: RuleUsageLedgerRemovedRule[], notShown = 0): RuleUsageLedgerRemovedRules => ({ rules, notShown, removalRetentionDays: 400 });
const options = { policyId: "policy-1", exportedAt: new Date("2026-12-05T10:00:00Z") };
const col = (name: string) => RULE_USAGE_REMOVED_CSV_HEADER.indexOf(name);

it("writes the header, then one row per removed rule in the order of the answer, each with the same cell count", () => {
  const rows = ruleUsageLedgerRemovedRulesCsv(removed([rule(), rule({ label: "9 · RULE-SYNTH-TWO", removedOn: "2026-11-01" })]), options);
  expect(rows[0]).toEqual(["Policy id", "Rule", "Removed from the policy", "Last day seen in the logs", "Days seen in the logs", "Flows counted", "History in the ledger"]);
  expect(rows.slice(1).map(r => [r[col("Rule")], r[col("Removed from the policy")]])).toEqual([["7 · RULE-SYNTH-OLD", "2026-11-20"], ["9 · RULE-SYNTH-TWO", "2026-11-01"]]);
  expect(rows.every(r => r.length === RULE_USAGE_REMOVED_CSV_HEADER.length)).toBe(true);
});

it("uses the words of the list itself", () => {
  const r = rule();
  const rows = ruleUsageLedgerRemovedRulesCsv(removed([r]), options);
  expect(rows[1]).toEqual(["policy-1", "7 · RULE-SYNTH-OLD", "2026-11-20", removedRuleSeen(r), removedRuleDaysSeen(r), removedRuleFlows(r), removedRuleKept(r)]);
  expect(rows[1].slice(3)).toEqual(["Last seen in logs 2026-11-10", "12 days", "120,000", "History kept until 2027-12-25"]);
});

it("keeps UNKNOWN for a rule the ledger holds no row for, says Never seen only when proven, and a missing name keeps its word", () => {
  const unknown = rule({ label: null, lastSeenInLogs: null, daysSeen: null, flowCount: null, coveredDays: null, keptUntil: null });
  const never = rule({ label: "4 · RULE-SYNTH-NEVER", lastSeenInLogs: null, daysSeen: null, flowCount: null, coveredDays: 31 });
  const rows = ruleUsageLedgerRemovedRulesCsv(removed([never, unknown]), options);
  expect(rows[1].slice(3)).toEqual(["Never seen in logs (31 covered days before removal)", "0 days", "none in the ledger", "History kept until 2027-12-25"]);
  expect(rows[2].slice(1)).toEqual([NO_RULE_NAME, "2026-11-20", "Last seen in logs: UNKNOWN", "UNKNOWN", "UNKNOWN", "History kept until UNKNOWN"]);
  expect(rows[2]).not.toContain(0);
});

const notes = (rows: ReturnType<typeof ruleUsageLedgerRemovedRulesCsv>) => rows.filter(r => r[col("Rule")] === "NOTE").map(r => r[col("Removed from the policy")]);

it("adds a NOTE row only when more removed rules are not in the answer, after every data row, with the other cells empty", () => {
  expect(notes(ruleUsageLedgerRemovedRulesCsv(removed([rule()]), options))).toEqual([]);
  const rows = ruleUsageLedgerRemovedRulesCsv(removed([rule()], 5), options);
  expect(notes(rows)).toEqual(["5 more removed rules, removed earlier than the rules in this answer"]);
  expect(notes(ruleUsageLedgerRemovedRulesCsv(removed([rule()], 1), options))).toEqual(["1 more removed rule, removed earlier than the rules in this answer"]);
  const last = rows[rows.length - 1];
  expect(last[0]).toBe("policy-1");
  expect(last.slice(3).every(cell => cell === "")).toBe(true);
});

it("offers a file only for a read that succeeded and named a rule", () => {
  expect(removedRulesExportable(removed([rule()]))).toBe(true);
  expect(removedRulesExportable(removed([]))).toBe(false);
  expect(removedRulesExportable({ unreadable: true })).toBe(false);
  expect(removedRulesExportable(undefined)).toBe(false);
  // An unreadable read never turns into a file with rows.
  expect(ruleUsageLedgerRemovedRulesCsv({ unreadable: true }, options)).toHaveLength(1);
});

it("carries no ledger history beyond the listed columns: no added day, no coverage count, no identity flag", () => {
  const text = toCsv(ruleUsageLedgerRemovedRulesCsv(removed([rule({ addedOn: "2026-10-01", identityFallback: true })]), options));
  expect(text).not.toContain("2026-10-01");
  expect(text).not.toMatch(/identityFallback|true|false/);
});

it("names the file by the UTC day of the passed instant and a file-safe policy id", () => {
  expect(ruleUsageLedgerRemovedRulesFileName("policy-1", new Date("2026-12-05T23:59:59Z"))).toBe("rule-usage-removed-rules-policy-1-2026-12-05.csv");
  expect(ruleUsageLedgerRemovedRulesFileName("a/b c:..\\d", new Date("2026-12-05T00:00:00Z"))).toBe("rule-usage-removed-rules-a_b_c____d-2026-12-05.csv");
  expect(ruleUsageLedgerRemovedRulesFileName("", new Date("2026-12-05T00:00:00Z"))).toBe("rule-usage-removed-rules-policy-2026-12-05.csv");
  expect(ruleUsageLedgerRemovedRulesFileName("p", new Date(Number.NaN))).toBe("rule-usage-removed-rules-p-undated.csv");
});

it("does not read the clock: two different instants give equal rows", () => {
  const spy = vi.spyOn(Date, "now");
  const a = ruleUsageLedgerRemovedRulesCsv(removed([rule()], 1), { policyId: "policy-1", exportedAt: new Date("2026-01-01T00:00:00Z") });
  const b = ruleUsageLedgerRemovedRulesCsv(removed([rule()], 1), { policyId: "policy-1", exportedAt: new Date("2030-06-30T12:00:00Z") });
  expect(a).toEqual(b);
  expect(spy).not.toHaveBeenCalled();
  spy.mockRestore();
});
