import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import type { OfflineAnalysisResult, OfflineRule, RuleObjectUsage } from "../src/auth/adminApi";
import { RuleUsagePolicyResult, policyRulesCsv } from "../src/product-modules/policy/RuleUsagePolicyResult";
import { LOGGING_COVERAGE_UNKNOWN, NOT_SEEN_WORDING, ruleUsageCsv } from "../src/product-modules/policy/RuleUsageResult";
import { counted, objectReasonLines, objectReasonWords, objectReasonsCellText } from "../src/product-modules/policy/ruleUsageWords";

/**
 * The two Rule object usage exports say what the screen says (RULE_OBJECT_USAGE_CONTRACT.md section 5, ROU-4, ROU-10).
 * Synthetic values only; every time is a fixed ISO string and no test reads the wall clock.
 */
const SNAPSHOT = "2026-11-29T12:00:00Z";
const COVERAGE_COLUMN = 22;
const SUMMARY_HEAD = ["Rows read", "Flows attributed to this rule", "Rows set aside for other rules", "Set aside rows the lookup engine would give this rule", "Unknown flows", "Invalid rows", "Snapshot collected", "Logging coverage"];

const entry = (dimension: RuleObjectUsage["dimension"], objectId: string, name: string, state: RuleObjectUsage["state"], more: Partial<RuleObjectUsage> = {}): RuleObjectUsage =>
  ({ dimension, objectId, name, parentId: null, depth: 0, state, flowCount: state === "USED" ? 9 : 0, reason: null, ...more });
const threeObjects: RuleObjectUsage[] = [
  entry("source", "o1", "HOST-ALPHA", "USED", { firstSeen: "2026-11-02T08:00:00Z", lastSeen: "2026-11-05T17:00:00Z" }),
  entry("destination", "o2", "NET-BRAVO", "NOT_SEEN"),
  entry("service", "o3", "SVC-CHARLIE", "UNKNOWN", { reason: "unresolved object" }),
];
const baseRule = (more: Partial<OfflineRule> = {}): OfflineRule => ({
  ruleId: "r1", name: "RULE-ALPHA", number: 12, action: "Accept", sectionName: "SECTION-ALPHA", flowCount: 40, firstTime: "", lastTime: "",
  distinctSources: 1, distinctDestinations: 1, distinctServices: 1, topObserved: [], zeroTraffic: "", severity: "LOW", memberStatus: "RESOLVED", unseenMembers: [], narrowing: {}, ...more });
const baseResult = (rules: OfflineRule[], more: Partial<OfflineAnalysisResult> = {}): OfflineAnalysisResult => ({
  id: "a1", policyId: "p1", fileName: "FILE-ALPHA", uploader: "ACTOR-ALPHA", createdAt: "2026-11-30T09:00:00Z", periodStart: "2026-11-01T00:00:00Z", periodEnd: "2026-11-08T00:00:00Z",
  mode: "ONE_RULE", ruleId: "r1", collectedAt: SNAPSHOT, rowCount: 1200, invalidRows: 10, otherRuleRows: 800, otherRuleRowsEngineThisRule: 4, flowCount: 1190, attributedFlows: 40,
  agreementCount: 0, disagreementCount: 0, comparisonUnknownCount: 0, comparisonEnabled: false, comparisonNote: "", attributionNote: "", limitations: "", caution: "",
  parseStats: [{ statReason: "invalid IP address", count: 10 }], unknownStats: [{ statReason: "protocol unsupported", count: 30 }, { statReason: "IPv6 unsupported", count: 20 }], verdictStats: [],
  rules, ...more });
const rows = (csv: string) => csv.split("\r\n").map((line) => line.slice(1, -1).split('","'));

describe("one-rule export carries the rule summary", () => {
  it("has the eight summary columns after the existing ones, and the existing columns keep their index", () => {
    const head = rows(ruleUsageCsv(baseResult([baseRule({ objectUsage: threeObjects })])))[0];
    expect(head.slice(0, 15)).toEqual(["Rule number", "Rule name", "Period start", "Period end", "Dimension", "Object", "Object id", "Parent id", "Depth", "State", "Flows", "First seen", "Last seen", "Reason", "Note"]);
    expect(head.slice(15)).toEqual(SUMMARY_HEAD);
  });

  it("repeats the same summary values on every row of a three-object rule", () => {
    const lines = rows(ruleUsageCsv(baseResult([baseRule({ objectUsage: threeObjects })])));
    expect(lines).toHaveLength(4);
    const expected = ["1200", "40", "800", "4", "50", "10", SNAPSHOT, LOGGING_COVERAGE_UNKNOWN];
    for (const line of lines.slice(1)) expect(line.slice(15)).toEqual(expected);
  });

  it("writes the fixed UNKNOWN sentence in Logging coverage on every row, the screen's own words", () => {
    const lines = rows(ruleUsageCsv(baseResult([baseRule({ objectUsage: threeObjects })])));
    expect(LOGGING_COVERAGE_UNKNOWN).toBe("UNKNOWN: the export does not say");
    for (const line of lines.slice(1)) expect(line[COVERAGE_COLUMN]).toBe("UNKNOWN: the export does not say");
  });

  it("writes exactly one summary row for a rule with zero objects, object cells and State empty", () => {
    const lines = rows(ruleUsageCsv(baseResult([baseRule({ objectUsage: [] })])));
    expect(lines).toHaveLength(2);
    expect(lines[1].slice(0, 4)).toEqual(["12", "RULE-ALPHA", "2026-11-01T00:00:00Z", "2026-11-08T00:00:00Z"]);
    expect(lines[1].slice(4, 15)).toEqual(Array(11).fill(""));
    expect(lines[1].slice(15)).toEqual(["1200", "40", "800", "4", "50", "10", SNAPSHOT, LOGGING_COVERAGE_UNKNOWN]);
    // a stored analysis with no object list at all behaves the same
    expect(rows(ruleUsageCsv(baseResult([baseRule({ objectUsage: undefined })])))).toHaveLength(2);
  });

  it("prints UNKNOWN in Snapshot collected when the result has no collectedAt", () => {
    const line = rows(ruleUsageCsv(baseResult([baseRule({ objectUsage: threeObjects })], { collectedAt: undefined })))[1];
    expect(line[21]).toBe("UNKNOWN");
  });

  it("prints the engine-own set-aside count as a number, 4 as 4 and 0 as 0, and absent as an empty cell (not 0)", () => {
    const col = 18;
    expect(rows(ruleUsageCsv(baseResult([baseRule({ objectUsage: threeObjects })], { otherRuleRowsEngineThisRule: 4 })))[1][col]).toBe("4");
    expect(rows(ruleUsageCsv(baseResult([baseRule({ objectUsage: threeObjects })], { otherRuleRowsEngineThisRule: 0 })))[1][col]).toBe("0");
    expect(rows(ruleUsageCsv(baseResult([baseRule({ objectUsage: threeObjects })], { otherRuleRowsEngineThisRule: undefined })))[1][col]).toBe("");
  });

  it("prints UNKNOWN, never an empty cell, for a count the screen prints as UNKNOWN", () => {
    const line = rows(ruleUsageCsv(baseResult([baseRule({ objectUsage: threeObjects, flowCount: undefined as unknown as number })], { rowCount: undefined as unknown as number, otherRuleRows: undefined, invalidRows: undefined as unknown as number })))[1];
    expect([line[15], line[16], line[17], line[20]]).toEqual(["UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN"]);
  });

  it("carries the contract sentence on every Not seen row once, not duplicated", () => {
    const lines = rows(ruleUsageCsv(baseResult([baseRule({ objectUsage: threeObjects })])));
    const notSeen = lines.filter((l) => l[9] === "NOT_SEEN");
    expect(notSeen).toHaveLength(1);
    expect(notSeen[0][14]).toBe(NOT_SEEN_WORDING);
    expect(lines.filter((l) => l[9] !== "NOT_SEEN").slice(1).every((l) => l[14] === "")).toBe(true);
  });
});

describe("whole-policy rule table export carries the reasons for unknown objects", () => {
  const reasons = [
    { objectReason: "member object not in snapshot", count: 7 }, { objectReason: "a member is not resolved", count: 2 },
    { objectReason: "unresolved object", count: 1 }, { objectReason: "unsupported object members", count: 11 }, { objectReason: "ambiguous object values", count: 3 },
    { objectReason: "invalid port range", count: 0 },
  ];
  const withReasons = baseRule({ objectUsage: [entry("source", "o9", "HOST-ECHO", "UNKNOWN", { reason: "unresolved object" })], objectUsageTruncated: true,
    objectStates: { used: 0, notSeen: 0, notAuditable: 0, unknown: 24 }, objectUnknownReasons: reasons });
  const clean = baseRule({ ruleId: "r2", number: 13, name: "RULE-BRAVO", objectUsage: [entry("source", "o8", "HOST-FOXTROT", "USED")], objectUsageTruncated: false,
    objectStates: { used: 1, notSeen: 0, notAuditable: 0, unknown: 0 } });
  const result = baseResult([withReasons, clean], { mode: "WHOLE_POLICY", ruleId: undefined });
  const csv = rows(policyRulesCsv(result, "POLICY-ALPHA"));
  const head = csv[0];
  const col = (name: string) => head.indexOf(name);

  it("lists every reason as `words: N` with the count as a plain number, not only the reasons the screen lists, skipping zero counts", () => {
    const cell = csv[1][col("Unknown objects by reason")];
    const expected = reasons.filter((r) => r.count > 0).map((r) => `${objectReasonWords(r.objectReason)}: ${r.count}`).join("; ");
    expect(cell).toBe(expected);
    expect(cell.split("; ").length).toBeGreaterThanOrEqual(5);
    expect(cell).not.toContain("0 objects");
  });

  it("is empty for a rule without unknown objects, and for a rule that carries no reason list", () => {
    expect(csv[2][col("Unknown objects by reason")]).toBe("");
    expect(rows(policyRulesCsv(baseResult([baseRule({ objectUnknownReasons: undefined })]), "P"))[1][col("Unknown objects by reason")]).toBe("");
  });

  it("carries the snapshot time on every rule line, and UNKNOWN when the result has none", () => {
    expect(csv[1][col("Snapshot collected")]).toBe(SNAPSHOT);
    expect(csv[2][col("Snapshot collected")]).toBe(SNAPSHOT);
    expect(rows(policyRulesCsv({ ...result, collectedAt: undefined }, "P"))[1][col("Snapshot collected")]).toBe("UNKNOWN");
  });

  it("keeps every old column at its index: the two new columns sit just before Note, which is last", () => {
    const old = ["Policy", "Period start", "Period end", "Rule number", "Rule name", "Section", "Action", "Traffic", "Flows", "First seen in logs", "Last seen in logs",
      "Source used", "Source not seen", "Source unknown", "Source not auditable", "Destination used", "Destination not seen", "Destination unknown", "Destination not auditable",
      "Service used", "Service not seen", "Service unknown", "Service not auditable", "Counts are lower bounds", "Rows attributed differently from the lookup engine", "Narrowing hint"];
    expect(head.slice(0, old.length)).toEqual(old);
    expect(head.slice(old.length)).toEqual(["Unknown objects by reason", "Snapshot collected", "Note"]);
    expect(csv.every((line) => line.length === head.length)).toBe(true);
  });

  it("says on screen exactly what the CSV cell says, from one shared helper", () => {
    render(<RuleUsagePolicyResult result={result} policyName="POLICY-ALPHA" openRule={vi.fn()} />);
    fireEvent.click(screen.getByRole("button", { name: "Objects of rule 12 RULE-ALPHA" }));
    const shown = Array.from(document.querySelectorAll("[data-object-reason]")).map((node) => node.textContent);
    const lines = objectReasonLines(reasons);
    expect(lines).toHaveLength(5);
    expect(shown).toEqual(lines.map((l) => `${l.words} ${counted(l.count, "object")}.`));
    // the CSV cell is the same lines joined, the words identical to the screen's
    expect(csv[1][col("Unknown objects by reason")]).toBe(objectReasonsCellText(lines));
    for (const line of lines) expect(shown.some((text) => text?.startsWith(line.words))).toBe(true);
  });
});
