import { expect, it, vi } from "vitest";
import { RULE_USAGE_CALENDAR_CSV_HEADER, ruleUsageLedgerCalendarCsv, ruleUsageLedgerCalendarFileName } from "../src/product-modules/policy/ruleUsageLedgerCalendarCsv";
import { toCsv } from "../src/ui-kit/csv";
import type { RuleUsageLedgerCalendar, RuleUsageLedgerCalendarDay } from "../src/auth/adminApi";

const day = (ledgerDay: string, over: Partial<RuleUsageLedgerCalendarDay> = {}): RuleUsageLedgerCalendarDay => ({ ledgerDay, open: false, dayState: "UPLOADED", sealed: false,
  uploads: 2, rows: 200, unattributableRows: 5, unattributableRatio: 0.025, dayQuality: "MEASURED", gatewayWords: ["COVERED", "UNKNOWN"], ...over });
const calendar = (over: Partial<RuleUsageLedgerCalendar> = {}): RuleUsageLedgerCalendar => ({ daysRequested: 35, daysHeld: 2, gatewayCount: 2, moreGateways: 0,
  gateways: [{ deviceId: "device-1", name: "FW-TANGO-04" }, { deviceId: "device-2", name: "FW-TANGO-05" }],
  ledgerDays: [day("2026-12-02"), day("2026-12-01", { dayState: "NO_UPLOAD", uploads: 0, rows: 0, unattributableRows: 0, unattributableRatio: null, dayQuality: "NOT_MEASURED", gatewayWords: ["NO_UPLOAD", "NO_UPLOAD"] })],
  degradedAboveRatio: 0.02, timezone: "UTC", ...over });
const options = { policyId: "policy-1", exportedAt: new Date("2026-12-05T10:00:00Z") };
const col = (name: string) => RULE_USAGE_CALENDAR_CSV_HEADER.indexOf(name);

it("writes the header, then one row per day and gateway in the order of the answer", () => {
  const rows = ruleUsageLedgerCalendarCsv(calendar(), options);
  expect(rows[0]).toEqual(["Policy id", "Gateway", "Ledger day", "Coverage word", "Coverage meaning", "Day state", "Day open", "Day sealed", "Uploads", "Rows read",
    "Unattributable rows", "Unattributable share", "Day quality", "Ledger time zone"]);
  expect(rows.slice(1).map(r => [r[col("Ledger day")], r[col("Gateway")]])).toEqual([
    ["2026-12-02", "FW-TANGO-04"], ["2026-12-02", "FW-TANGO-05"], ["2026-12-01", "FW-TANGO-04"], ["2026-12-01", "FW-TANGO-05"]]);
  expect(rows.every(r => r.length === RULE_USAGE_CALENDAR_CSV_HEADER.length)).toBe(true);
});

it("writes each of the three words with the screen's own label, and the day facts", () => {
  const rows = ruleUsageLedgerCalendarCsv(calendar(), options);
  expect(rows[1]).toEqual(["policy-1", "FW-TANGO-04", "2026-12-02", "COVERED", "Covered", "UPLOADED", "no", "no", 2, 200, 5, "2.5 %", "MEASURED", "UTC"]);
  expect(rows[2].slice(3, 5)).toEqual(["UNKNOWN", "Unknown"]);
  expect(rows[3]).toEqual(["policy-1", "FW-TANGO-04", "2026-12-01", "NO_UPLOAD", "No upload", "NO_UPLOAD", "no", "no", 0, 0, 0, "", "NOT_MEASURED", "UTC"]);
});

it("writes a word it does not know as UNKNOWN, never COVERED, and a missing word the same", () => {
  const rows = ruleUsageLedgerCalendarCsv(calendar({ ledgerDays: [day("2026-12-02", { gatewayWords: ["SOMETHING_NEW" as never] })] }), options);
  expect(rows[1].slice(3, 5)).toEqual(["UNKNOWN", "Unknown"]);
  expect(rows[2].slice(3, 5)).toEqual(["UNKNOWN", "Unknown"]);
  const inherited = ruleUsageLedgerCalendarCsv(calendar({ ledgerDays: [day("2026-12-02", { gatewayWords: ["constructor" as never, "COVERED"] })] }), options);
  expect(inherited[1][col("Coverage word")]).toBe("UNKNOWN");
});

it("keeps a day with no gateway as one row with its day facts and an empty gateway", () => {
  const rows = ruleUsageLedgerCalendarCsv(calendar({ gateways: [], gatewayCount: 0, ledgerDays: [day("2026-12-02", { gatewayWords: [] })] }), options);
  expect(rows[1]).toEqual(["policy-1", "", "2026-12-02", "", "", "UPLOADED", "no", "no", 2, 200, 5, "2.5 %", "MEASURED", "UTC"]);
});

it("leaves the share empty when the ratio is null, never 0", () => {
  const rows = ruleUsageLedgerCalendarCsv(calendar({ ledgerDays: [day("2026-12-02", { rows: 0, unattributableRows: 0, unattributableRatio: null })] }), options);
  expect(rows[1][col("Unattributable share")]).toBe("");
  expect(rows[1][col("Rows read")]).toBe(0);
});

it("prints the share with at most two decimals", () => {
  const rows = ruleUsageLedgerCalendarCsv(calendar({ ledgerDays: [day("2026-12-02", { unattributableRatio: 0.123456 }), day("2026-12-01", { unattributableRatio: 1 })] }), options);
  expect(rows[1][col("Unattributable share")]).toBe("12.35 %");
  expect(rows[3][col("Unattributable share")]).toBe("100 %");
});

it("says open and sealed days as yes and no", () => {
  const rows = ruleUsageLedgerCalendarCsv(calendar({ ledgerDays: [day("2026-12-02", { open: true }), day("2026-12-01", { sealed: true })] }), options);
  expect(rows[1].slice(col("Day open"), col("Day sealed") + 1)).toEqual(["yes", "no"]);
  expect(rows[3].slice(col("Day open"), col("Day sealed") + 1)).toEqual(["no", "yes"]);
});

it("falls back to the device id when the server sent no name", () => {
  const rows = ruleUsageLedgerCalendarCsv(calendar({ gateways: [{ deviceId: "device-1", name: "" }, { deviceId: "device-2", name: "FW-TANGO-05" }] }), options);
  expect(rows[1][col("Gateway")]).toBe("device-1");
});

const notes = (rows: ReturnType<typeof ruleUsageLedgerCalendarCsv>) => rows.filter(r => r[col("Gateway")] === "NOTE").map(r => r[col("Coverage meaning")]);

it("adds no note for a complete answer with a limit set", () => {
  expect(notes(ruleUsageLedgerCalendarCsv(calendar(), options))).toEqual([]);
});

it("adds a NOTE row for every honest edge", () => {
  expect(notes(ruleUsageLedgerCalendarCsv(calendar({ moreGateways: 3 }), options))).toEqual(["3 more enrolled gateways are not in this answer"]);
  expect(notes(ruleUsageLedgerCalendarCsv(calendar({ moreGateways: 1 }), options))).toEqual(["1 more enrolled gateway is not in this answer"]);
  expect(notes(ruleUsageLedgerCalendarCsv(calendar({ daysHeld: 0 }), options))).toEqual(["no day is held"]);
  expect(notes(ruleUsageLedgerCalendarCsv(calendar({ gateways: [], gatewayCount: 0 }), options))).toEqual(["this policy has no enrolled gateway"]);
  expect(notes(ruleUsageLedgerCalendarCsv(calendar({ degradedAboveRatio: null }), options))).toEqual(["no limit is set for the unattributable share, so no day is marked DEGRADED"]);
  const all = ruleUsageLedgerCalendarCsv(calendar({ moreGateways: 2, daysHeld: 0, gateways: [], degradedAboveRatio: null }), options);
  expect(notes(all)).toHaveLength(4);
  // Notes come after every data row, carry the policy id and leave the other cells empty.
  const last = all[all.length - 1];
  expect(last.slice(2, 4)).toEqual(["", ""]);
  expect(last[0]).toBe("policy-1");
});

it("guards a gateway name that starts with a formula character", () => {
  const text = toCsv(ruleUsageLedgerCalendarCsv(calendar({ gateways: [{ deviceId: "device-1", name: "=cmd|x" }, { deviceId: "device-2", name: "@FW" }] }), options));
  expect(text).toContain("policy-1,'=cmd|x,2026-12-02");
  expect(text).toContain("policy-1,'@FW,2026-12-02");
});

it("names the file by the UTC day of the passed instant and a file-safe policy id", () => {
  expect(ruleUsageLedgerCalendarFileName("policy-1", new Date("2026-12-05T23:59:59Z"))).toBe("rule-usage-calendar-policy-1-2026-12-05.csv");
  expect(ruleUsageLedgerCalendarFileName("a/b c:..\\d", new Date("2026-12-05T00:00:00Z"))).toBe("rule-usage-calendar-a_b_c____d-2026-12-05.csv");
  expect(ruleUsageLedgerCalendarFileName("", new Date("2026-12-05T00:00:00Z"))).toBe("rule-usage-calendar-policy-2026-12-05.csv");
  expect(ruleUsageLedgerCalendarFileName("p", new Date(Number.NaN))).toBe("rule-usage-calendar-p-undated.csv");
});

it("does not read the clock: two different instants give equal rows", () => {
  const spy = vi.spyOn(Date, "now");
  const a = ruleUsageLedgerCalendarCsv(calendar({ moreGateways: 1 }), { policyId: "policy-1", exportedAt: new Date("2026-01-01T00:00:00Z") });
  const b = ruleUsageLedgerCalendarCsv(calendar({ moreGateways: 1 }), { policyId: "policy-1", exportedAt: new Date("2030-06-30T12:00:00Z") });
  expect(a).toEqual(b);
  expect(spy).not.toHaveBeenCalled();
  spy.mockRestore();
});
