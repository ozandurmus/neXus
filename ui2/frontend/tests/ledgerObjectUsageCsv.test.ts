import { expect, it } from "vitest";
import { LEDGER_OBJECT_USAGE_CSV_HEADER, ledgerObjectUsageCsv, ledgerObjectUsageFileName } from "../src/product-modules/policy/ledgerObjectUsageCsv";
import { toCsv } from "../src/ui-kit/csv";
import type { RuleLedgerDetail, RuleLedgerMember } from "../src/auth/adminApi";

const member = (over: Partial<RuleLedgerMember>): RuleLedgerMember => ({
  dimension: "source", objectId: "o-1", name: "OBJ-ADDRESS-01", parentId: null, depth: 0, ledgerState: "USED", ledgerReason: null, ledgerObservation: null,
  notSeenCoveredDays: null, ledgerFirstSeen: "2026-10-01", ledgerLastSeen: "2026-11-28", daysSeen: 12, flowCount: 4321, ledgerMemberSince: "2026-09-01", ledgerRemovedOn: null, ...over,
});
const none = { ledgerFirstSeen: null, ledgerLastSeen: null, daysSeen: 0, flowCount: 0 } as const;
const detail = (over: Partial<RuleLedgerDetail> = {}): RuleLedgerDetail => ({
  policyId: "policy-1", ruleId: "rule-1", ruleName: "OBJ-RULE-01", vendor: "CP", ledgerKeyed: true, identityFallback: false,
  ledgerState: "NOT_SEEN", ledgerReason: null, ledgerObservation: "UNDER_OBSERVATION", notSeenCoveredDays: 3,
  ledgerFirstSeen: "2026-10-01", ledgerLastSeen: "2026-11-28", daysSeen: 12, flowCount: 4321,
  coveredDays: 120, calendarSpanDays: 150, countedWords: ["COVERED"], coverageDays: 150, lastCoveredDay: "2026-11-30", latestCoverageWord: "COVERED",
  candidateAfterCoveredDays: 90, memberCounts: {}, candidateMembers: 1,
  members: [
    member({}),
    member({ objectId: "o-2", name: "OBJ-ADDRESS-02", ledgerState: "NOT_SEEN", ledgerObservation: "UNDER_OBSERVATION", notSeenCoveredDays: 89, depth: 1, parentId: "o-1", ...none }),
    member({ objectId: "o-3", name: "OBJ-ADDRESS-03", ledgerState: "NOT_SEEN", ledgerObservation: "CANDIDATE", notSeenCoveredDays: 90, ...none }),
    member({ objectId: "o-4", name: "ANY", dimension: "destination", ledgerState: "NOT_AUDITABLE", ledgerReason: "any", ...none }),
    member({ objectId: "o-5", name: "OBJ-SERVICE-01", dimension: "service", ledgerState: "UNKNOWN", ledgerReason: "rule does not log", ...none }),
  ],
  membersNotShown: 0, membersNotShownIsLowerBound: false, removedMembers: [], ...over,
});
const options = { policyId: "policy-1", exportedAt: new Date("2026-12-05T10:00:00Z") };
const col = (name: string) => LEDGER_OBJECT_USAGE_CSV_HEADER.indexOf(name);

it("writes the header, then one row per member in the panel's order", () => {
  const rows = ledgerObjectUsageCsv(detail(), options);
  expect(rows[0]).toEqual(["Row type", "Policy id", "Rule id", "Rule name", "Object kind", "Object", "Nesting depth", "State", "State explanation", "Observation",
    "Last seen day (UTC)", "First seen day (UTC)", "Days seen", "Flows", "Removed on", "Rule covered days", "Rule calendar span days", "Rule last covered day", "Rule log coverage word",
    "Not seen from", "Not seen to", "Contains month end", "Contains quarter end", "Contains year end", "In the rule since (first uploaded day)"]);
  expect(rows.slice(1).map(r => r[col("Object")])).toEqual(["OBJ-ADDRESS-01", "OBJ-ADDRESS-02", "OBJ-ADDRESS-03", "ANY", "OBJ-SERVICE-01"]);
  expect(rows.slice(1).map(r => r[col("Row type")])).toEqual(["OBJECT", "OBJECT", "OBJECT", "OBJECT", "OBJECT"]);
  expect(rows.slice(1).map(r => r[col("Object kind")])).toEqual(["Source", "Source", "Source", "Destination", "Service"]);
  expect(rows.every(r => r.length === LEDGER_OBJECT_USAGE_CSV_HEADER.length)).toBe(true);
});

it("says each state in the panel's words with its dates, counts and observation; days with no value are empty, never 0", () => {
  const rows = ledgerObjectUsageCsv(detail(), options);
  const used = rows[1], under = rows[2], candidate = rows[3], auditable = rows[4], unknown = rows[5];
  expect(used[col("State")]).toBe("Seen");
  expect([used[col("Last seen day (UTC)")], used[col("First seen day (UTC)")], used[col("Days seen")], used[col("Flows")]]).toEqual(["2026-11-28", "2026-10-01", 12, 4321]);
  expect(used[col("Observation")]).toBe("");
  expect(under[col("State")]).toBe("Not seen");
  expect(under[col("Observation")]).toBe("Under observation, not seen for 89 covered days");
  expect([under[col("Last seen day (UTC)")], under[col("First seen day (UTC)")], under[col("Days seen")], under[col("Flows")]]).toEqual(["", "", "", ""]);
  expect(candidate[col("Observation")]).toBe("Not seen for 90 covered days - candidate");
  expect(auditable[col("State")]).toBe("Not auditable");
  expect(auditable[col("State explanation")]).toBe("The cell is Any: every flow matches it, so its use cannot be told apart.");
  expect(unknown[col("State")]).toBe("UNKNOWN");
  expect(unknown[col("State explanation")]).toBe("The rule does not log, so its objects cannot be audited from logs.");
  for (const row of [auditable, unknown]) {
    expect(row[col("Observation")]).toBe("");
    expect(String(row[col("State")]) + String(row[col("State explanation")]) + String(row[col("Observation")])).not.toMatch(/not seen|unused|not used|candidate/i);
  }
});

it("keeps a count of 0 when the server sent it with a first-seen day, and says UNKNOWN for a count it did not send", () => {
  const rows = ledgerObjectUsageCsv(detail({ members: [member({ daysSeen: 0, flowCount: 0 }), member({ objectId: "o-9", daysSeen: undefined as unknown as number, flowCount: null as unknown as number })] }), options);
  expect([rows[1][col("Days seen")], rows[1][col("Flows")]]).toEqual([0, 0]);
  expect([rows[2][col("Days seen")], rows[2][col("Flows")]]).toEqual(["UNKNOWN", "UNKNOWN"]);
});

it("writes the nesting depth and repeats the rule-wide columns on every row", () => {
  const rows = ledgerObjectUsageCsv(detail({ removedMembers: [member({ objectId: "o-6", name: "OBJ-ADDRESS-06", ledgerState: "REMOVED_FROM_RULE", ledgerRemovedOn: "2026-11-20" })], membersNotShown: 3 }), options);
  expect(rows[2][col("Nesting depth")]).toBe(1);
  expect(rows[1][col("Nesting depth")]).toBe(0);
  for (const row of rows.slice(1)) {
    expect([row[col("Policy id")], row[col("Rule id")], row[col("Rule name")], row[col("Rule covered days")], row[col("Rule calendar span days")], row[col("Rule last covered day")], row[col("Rule log coverage word")]])
      .toEqual(["policy-1", "rule-1", "OBJ-RULE-01", 120, 150, "2026-11-30", "COVERED"]);
  }
});

it("writes a removed member after the members with its removal day", () => {
  const rows = ledgerObjectUsageCsv(detail({ removedMembers: [member({ objectId: "o-6", name: "OBJ-ADDRESS-06", dimension: "destination", ledgerState: "REMOVED_FROM_RULE", ledgerRemovedOn: "2026-11-20", ledgerLastSeen: "2026-11-10" })] }), options);
  const removed = rows[6];
  expect(removed[col("Row type")]).toBe("REMOVED");
  expect(removed[col("Object")]).toBe("OBJ-ADDRESS-06");
  expect(removed[col("Object kind")]).toBe("Destination");
  expect(removed[col("State")]).toBe("Removed from rule");
  expect(removed[col("Removed on")]).toBe("2026-11-20");
  expect(removed[col("Last seen day (UTC)")]).toBe("2026-11-10");
  expect(rows[1][col("Removed on")]).toBe("");
});

it("guards a name that starts with a formula character through the existing escaper", () => {
  const rows = ledgerObjectUsageCsv(detail({ members: [member({ name: "=HYPERLINK(\"x\")" })] }), options);
  expect(rows[1][col("Object")]).toBe("=HYPERLINK(\"x\")");
  const line = toCsv(rows).split("\r\n")[1];
  expect(line).toContain(",\"'=HYPERLINK(\"\"x\"\")\",");
});

it("adds a NOTE for objects the server did not list, with or without 'or more'", () => {
  const exact = ledgerObjectUsageCsv(detail({ membersNotShown: 14 }), options).filter(r => r[0] === "NOTE");
  expect(exact).toHaveLength(1);
  expect(exact[0][col("State explanation")]).toBe("14 more objects were not listed by the server");
  const bound = ledgerObjectUsageCsv(detail({ membersNotShown: 1200, membersNotShownIsLowerBound: true }), options).filter(r => r[0] === "NOTE");
  expect(bound[0][col("State explanation")]).toBe("1,200 or more more objects were not listed by the server");
  expect(ledgerObjectUsageCsv(detail(), options).filter(r => r[0] === "NOTE")).toHaveLength(0);
});

it("adds a NOTE for an UNKNOWN or NOT_AUDITABLE rule and for an identity fallback, and the empty rule exports the header and its NOTE only", () => {
  const unknown = ledgerObjectUsageCsv(detail({ ledgerState: "UNKNOWN", ledgerReason: "no day uploaded for this policy", identityFallback: true, members: [], coveredDays: 0, calendarSpanDays: 0, lastCoveredDay: null, latestCoverageWord: null }), options);
  const notes = unknown.filter(r => r[0] === "NOTE");
  expect(notes.map(r => r[col("State explanation")])).toEqual([
    "No log day has been uploaded for this policy, so nothing is known about its objects.",
    "This rule is identified by its name: a rename starts a new history.",
    "The ledger lists no object for this rule.",
  ]);
  expect(notes[0][col("State")]).toBe("Rule: UNKNOWN");
  expect(notes[0][col("Rule last covered day")]).toBe("");
  expect(notes[0][col("Rule log coverage word")]).toBe("");
  const empty = ledgerObjectUsageCsv(detail({ members: [] }), options);
  expect(empty).toHaveLength(2);
  expect(empty[1][0]).toBe("NOTE");
});

it("passes pseudonymized names through unchanged", () => {
  const names = ["FW-TANGO-04", "192.0.2.17", "CLS-ROMEO-01", "FW-JULIET-06 (198.51.100.5)"];
  const rows = ledgerObjectUsageCsv(detail({ members: names.map((name, i) => member({ objectId: `p-${i}`, name })), removedMembers: [member({ objectId: "p-r", name: "FW-BRAVO-02", ledgerState: "REMOVED_FROM_RULE" })] }), options);
  expect(rows.slice(1).map(r => r[col("Object")])).toEqual([...names, "FW-BRAVO-02"]);
});

it("names the file by the rule id or the rule name and the UTC day, with no object name and no unsafe character", () => {
  expect(ledgerObjectUsageFileName(detail(), options.exportedAt)).toBe("rule-usage-rule-1-2026-12-05.csv");
  expect(ledgerObjectUsageFileName(detail({ ruleId: "", ruleName: "Allow web/ DMZ → \"app\"" }), options.exportedAt)).toBe("rule-usage-Allow_web__DMZ____app_-2026-12-05.csv");
  expect(ledgerObjectUsageFileName(detail({ ruleId: "../../etc/x,y" }), options.exportedAt)).toMatch(/^rule-usage-[A-Za-z0-9_-]+-2026-12-05\.csv$/);
  expect(ledgerObjectUsageFileName(detail({ ruleId: "", ruleName: "" }), options.exportedAt)).toBe("rule-usage-rule-2026-12-05.csv");
  expect(ledgerObjectUsageFileName(detail({ ruleId: "r" }), new Date("2026-12-05T23:59:59Z"))).toBe("rule-usage-r-2026-12-05.csv");
  expect(ledgerObjectUsageFileName(detail(), new Date(Number.NaN))).toBe("rule-usage-rule-1-undated.csv");
  const name = ledgerObjectUsageFileName(detail({ ruleId: "rule-1" }), options.exportedAt);
  expect(name).not.toContain("OBJ-ADDRESS");
});

it("appends the not-seen window and its calendar facts after the earlier columns, empty where there is no window", () => {
  expect(LEDGER_OBJECT_USAGE_CSV_HEADER.slice(-6, -1)).toEqual(["Not seen from", "Not seen to", "Contains month end", "Contains quarter end", "Contains year end"]);
  expect(col("Not seen from")).toBe(col("Rule log coverage word") + 1);
  const rows = ledgerObjectUsageCsv(detail({
    members: [
      member({ objectId: "o-2", name: "OBJ-ADDRESS-02", ledgerState: "NOT_SEEN", ledgerObservation: "UNDER_OBSERVATION", notSeenCoveredDays: 89, ...none,
        notSeenWindowFrom: "2026-09-01", notSeenWindowTo: "2026-11-30", calendarFacts: { monthEnd: true, quarterEnd: true, yearEnd: false, spanDays: 91 } }),
      member({ objectId: "o-3", name: "OBJ-ADDRESS-03", ledgerState: "NOT_SEEN", ledgerObservation: "UNDER_OBSERVATION", notSeenCoveredDays: 20, ...none,
        notSeenWindowFrom: "2026-11-02", notSeenWindowTo: "2026-11-29", calendarFacts: { monthEnd: false, quarterEnd: false, yearEnd: false, spanDays: 28 } }),
      member({}),
      member({ objectId: "o-5", ledgerState: "UNKNOWN", ledgerReason: "rule does not log", notSeenWindowFrom: null, notSeenWindowTo: null, calendarFacts: null, ...none }),
    ],
  }), options);
  const cells = (row: unknown[]) => ["Not seen from", "Not seen to", "Contains month end", "Contains quarter end", "Contains year end"].map(name => row[col(name)]);
  expect(cells(rows[1])).toEqual(["2026-09-01", "2026-11-30", "yes", "yes", "no"]);
  expect(cells(rows[2])).toEqual(["2026-11-02", "2026-11-29", "no", "no", "no"]);
  expect(cells(rows[3])).toEqual(["", "", "", "", ""]);
  expect(cells(rows[4])).toEqual(["", "", "", "", ""]);
  expect(rows.every(r => r.length === LEDGER_OBJECT_USAGE_CSV_HEADER.length)).toBe(true);
});

it("leaves the five new columns empty on a note row", () => {
  const rows = ledgerObjectUsageCsv(detail({ members: [], membersNotShown: 4 }), options);
  const note = rows.find(r => r[col("Row type")] === "NOTE")!;
  expect(note.slice(-5)).toEqual(["", "", "", "", ""]);
  expect(note.length).toBe(LEDGER_OBJECT_USAGE_CSV_HEADER.length);
});

it("ends every member row with the first uploaded day the object was in the rule, empty when the server sent none, and keeps one width for OBJECT, REMOVED and NOTE rows", () => {
  const since = "In the rule since (first uploaded day)";
  expect(LEDGER_OBJECT_USAGE_CSV_HEADER[LEDGER_OBJECT_USAGE_CSV_HEADER.length - 1]).toBe(since);
  const rows = ledgerObjectUsageCsv(detail({
    members: [member({ ledgerMemberSince: "2026-10-01" }), member({ objectId: "o-2", name: "OBJ-ADDRESS-02", ledgerMemberSince: null })],
    removedMembers: [member({ objectId: "o-6", name: "OBJ-ADDRESS-06", ledgerState: "REMOVED_FROM_RULE", ledgerRemovedOn: "2026-11-20", ledgerMemberSince: "2026-09-15" })],
    membersNotShown: 3,
  }), options);
  const last = (row: readonly unknown[]) => row[row.length - 1];
  const byType = (type: string) => rows.filter(r => r[col("Row type")] === type);
  expect(byType("OBJECT").map(last)).toEqual(["2026-10-01", ""]);
  expect(byType("REMOVED").map(last)).toEqual(["2026-09-15"]);
  expect(byType("NOTE")).toHaveLength(1);
  expect(last(byType("NOTE")[0])).toBe("");
  expect(rows.every(r => r.length === LEDGER_OBJECT_USAGE_CSV_HEADER.length)).toBe(true);
  expect(col(since)).toBe(LEDGER_OBJECT_USAGE_CSV_HEADER.length - 1);
});
