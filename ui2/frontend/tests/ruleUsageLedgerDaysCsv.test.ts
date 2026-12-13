import { expect, it, vi } from "vitest";
import { RULE_USAGE_DAYS_CSV_HEADER, ruleUsageLedgerDaysCsv, ruleUsageLedgerDaysFileName } from "../src/product-modules/policy/ruleUsageLedgerDaysCsv";
import { toCsv } from "../src/ui-kit/csv";
import type { RuleUsageLedgerDay } from "../src/modules/policy/api";

const day = (d: string, over: Partial<RuleUsageLedgerDay> = {}): RuleUsageLedgerDay => ({ day: d, status: "LIVE", uploads: 2, rows: 120, attributedRows: 100, unattributableRows: 5,
  notInSnapshotRows: 7, gatewayCount: 2, invalidByReason: { GATEWAY_NOT_CONFIRMED: 8, TIME: 0, PORT: 3 }, uploadedAt: "2026-11-25T10:00:00Z", coverage: "UNKNOWN", ...over });
const summary = (over: Partial<{ days: RuleUsageLedgerDay[]; daysHeld: number; moreDays: number }> = {}) => ({ days: [day("2026-11-20"), day("2026-11-19", { status: "SEALED", invalidByReason: {}, coverage: "COVERED" })], daysHeld: 2, moreDays: 0, ...over });
const options = { policyId: "policy-1", exportedAt: new Date("2026-12-05T10:00:00Z") };
const col = (name: string) => RULE_USAGE_DAYS_CSV_HEADER.indexOf(name);

it("writes the header, then one row per held day in the order of the answer, each with the same cell count", () => {
  const rows = ruleUsageLedgerDaysCsv(summary(), options);
  expect(rows[0]).toEqual(["Policy id", "Day", "State of the day", "Uploads of the day", "Rows read", "Rows attributed to a rule", "Rows with no usable rule identity",
    "Rows whose rule is not in this policy", "Gateways covered", "Rows not used, by reason", "Rule coverage"]);
  expect(rows.slice(1).map(r => r[col("Day")])).toEqual(["2026-11-20", "2026-11-19"]);
  expect(rows.every(r => r.length === RULE_USAGE_DAYS_CSV_HEADER.length)).toBe(true);
});

it("writes the screen's words for the state and the reasons, and the stored coverage word as is", () => {
  const rows = ruleUsageLedgerDaysCsv(summary(), options);
  expect(rows[1]).toEqual(["policy-1", "2026-11-20", "Correctable", 2, 120, 100, 5, 7, 2,
    "8 rows naming a gateway value with no confirmed alias; 3 rows with an unreadable port", "UNKNOWN"]);
  expect(rows[2]).toEqual(["policy-1", "2026-11-19", "Sealed (no longer correctable)", 2, 120, 100, 5, 7, 2, "none", "COVERED"]);
});

it("writes a count that is not a finite number empty, never 0", () => {
  const rows = ruleUsageLedgerDaysCsv(summary({ days: [day("2026-11-20", { rows: Number.NaN, attributedRows: undefined as never, gatewayCount: Number.POSITIVE_INFINITY, uploads: null as never })] }), options);
  expect(rows[1].slice(col("Uploads of the day"), col("Gateways covered") + 1)).toEqual(["", "", "", 5, 7, ""]);
  expect(rows[1][col("Rows read")]).toBe("");
  expect(rows[1][col("Rows attributed to a rule")]).toBe("");
});

const notes = (rows: ReturnType<typeof ruleUsageLedgerDaysCsv>) => rows.filter(r => r[col("Day")] === "NOTE").map(r => r[col("State of the day")]);

it("adds a NOTE row for more days and for no day held, after every data row, with the other cells empty", () => {
  expect(notes(ruleUsageLedgerDaysCsv(summary(), options))).toEqual([]);
  expect(notes(ruleUsageLedgerDaysCsv(summary({ moreDays: 12 }), options))).toEqual(["12 more days are held, older than the days in this answer"]);
  expect(notes(ruleUsageLedgerDaysCsv(summary({ moreDays: 1 }), options))).toEqual(["1 more day is held, older than the days in this answer"]);
  const empty = ruleUsageLedgerDaysCsv(summary({ days: [], daysHeld: 0 }), options);
  expect(notes(empty)).toEqual(["no day is held"]);
  expect(empty).toHaveLength(2);
  const last = empty[empty.length - 1];
  expect(last[0]).toBe("policy-1");
  expect(last.slice(3).every(cell => cell === "")).toBe(true);
});

it("carries only counts, dates and closed words: no upload id, upload time, file name, mapping or header text", () => {
  const withUploads = day("2026-11-20", { uploadList: [{ uploadId: "aaaaaaaa-1111-4111-8111-111111111111", variant: "S1", status: "LIVE", gatewayCount: 2, rows: 120, uploadedAt: "2026-11-25T10:00:00Z", deletable: true }] });
  const text = toCsv(ruleUsageLedgerDaysCsv(summary({ days: [withUploads] }), options));
  expect(text).not.toContain("aaaaaaaa");
  expect(text).not.toContain("2026-11-25T10");
  expect(text).not.toMatch(/\.csv|rule_uid|first_time|src,dst/i);
});

it("names the file by the UTC day of the passed instant and a file-safe policy id", () => {
  expect(ruleUsageLedgerDaysFileName("policy-1", new Date("2026-12-05T23:59:59Z"))).toBe("rule-usage-days-policy-1-2026-12-05.csv");
  expect(ruleUsageLedgerDaysFileName("a/b c:..\\d", new Date("2026-12-05T00:00:00Z"))).toBe("rule-usage-days-a_b_c____d-2026-12-05.csv");
  expect(ruleUsageLedgerDaysFileName("", new Date("2026-12-05T00:00:00Z"))).toBe("rule-usage-days-policy-2026-12-05.csv");
  expect(ruleUsageLedgerDaysFileName("p", new Date(Number.NaN))).toBe("rule-usage-days-p-undated.csv");
});

it("does not read the clock: two different instants give equal rows", () => {
  const spy = vi.spyOn(Date, "now");
  const a = ruleUsageLedgerDaysCsv(summary({ moreDays: 1 }), { policyId: "policy-1", exportedAt: new Date("2026-01-01T00:00:00Z") });
  const b = ruleUsageLedgerDaysCsv(summary({ moreDays: 1 }), { policyId: "policy-1", exportedAt: new Date("2030-06-30T12:00:00Z") });
  expect(a).toEqual(b);
  expect(spy).not.toHaveBeenCalled();
  spy.mockRestore();
});
