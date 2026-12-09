import { expect, it } from "vitest";
import { HYGIENE_FLEET_CSV_HEADER, NOT_ANALYSED, buildHygieneFleetCsv, hygieneFleetCsvFileName } from "../src/product-modules/policy/policyHygieneFleetCsv";
import { HYGIENE_SUMMARY_COLUMNS, type PolicyHygieneSummaryRowWithHa, type PolicyHygieneSummaryWithHa } from "../src/product-modules/policy/PolicyHygieneSummaryTable";

/** Fleet hygiene CSV model (pure, no clock). Synthetic pseudonyms only. */
const at = "2026-12-05T10:00:00Z";
const counts = { shadowed: 1, conflict: 2, disabled: 3, unused: 4, expired: 5, broad: 6, unknown: 7 };
const ready = (over: Partial<PolicyHygieneSummaryRowWithHa> = {}): PolicyHygieneSummaryRowWithHa => ({
  sourceId: "s1", sourceName: "MGR-BRAVO-01", vendor: "PAN", containerId: "c1", containerName: "DOM-TANGO-01",
  snapshotAt: "2026-12-05T08:00:00Z", state: "READY", rules: 9, counts, ...over });
const pendingRow: PolicyHygieneSummaryRowWithHa = { sourceId: "s2", sourceName: "MGR-BRAVO-01", vendor: "PAN", containerId: "c2", containerName: "DOM-TANGO-02", snapshotAt: "2026-12-05T07:00:00Z", state: "PENDING" };
const summary = (containers: PolicyHygieneSummaryRowWithHa[], over: Partial<PolicyHygieneSummaryWithHa> = {}): PolicyHygieneSummaryWithHa =>
  ({ containers, totals: counts, rules: 9, pending: 0, days: 90, ...over });
/** The CSV as lines of cells (the synthetic names here carry no commas or quotes). */
const cells = (csv: string) => csv.trimEnd().split("\r\n").map(line => line.split(","));
const col = (name: string) => HYGIENE_FLEET_CSV_HEADER.indexOf(name);

it("header: the table's classes in the table's order and labels, the expired class labelled with its unit, the envelope last", () => {
  const header = cells(buildHygieneFleetCsv(summary([ready()]), at))[0];
  expect(header).toEqual(HYGIENE_FLEET_CSV_HEADER as string[]);
  expect(header.slice(0, 5)).toEqual(["Container", "Source", "Snapshot at", "State", "Rules (all rulebases)"]);
  expect(header.slice(5, 12)).toEqual(HYGIENE_SUMMARY_COLUMNS.map(([key, label]) => (key === "expired" ? "Expired or expiring (rules)" : label)));
  expect(header.slice(12)).toEqual(["Ended", "Ending soon", "Time split as of", "HA outcome", "HA reason", "Summary pending containers", "Exported at"]);
});
it("a READY row with a split carries ended 3 and ending soon 2 with the instant of the analysis", () => {
  const row = cells(buildHygieneFleetCsv(summary([ready({ expiredDetail: { ended: 3, expiring: 2, asOf: "2026-12-05T07:30:00Z" } })]), at))[1];
  expect(row.slice(0, 5)).toEqual(["DOM-TANGO-01", "MGR-BRAVO-01", "2026-12-05T08:00:00Z", "READY", "9"]);
  expect(row.slice(5, 12)).toEqual(["1", "2", "3", "4", "5", "6", "7"]);
  expect(row.slice(12, 15)).toEqual(["3", "2", "2026-12-05T07:30:00Z"]);
  expect(row.slice(17)).toEqual(["0", at]);
});
it("a READY row without a usable split says UNKNOWN, never 0; so does an invalid split", () => {
  const rows = cells(buildHygieneFleetCsv(summary([ready(), ready({ containerId: "c3", expiredDetail: { ended: -1, expiring: 2, asOf: at } })]), at));
  for (const r of [rows[1], rows[2]]) expect(r.slice(12, 15)).toEqual(["UNKNOWN", "UNKNOWN", "UNKNOWN"]);
  expect(rows[1][col("Expired or expiring (rules)")]).toBe("5");
});
it("a split without its instant keeps the numbers and says UNKNOWN for the time", () => {
  const row = cells(buildHygieneFleetCsv(summary([ready({ expiredDetail: { ended: 0, expiring: 1 } })]), at))[1];
  expect(row.slice(12, 15)).toEqual(["0", "1", "UNKNOWN"]);
});
it("a container that is not READY has NOT ANALYSED YET in every count cell, never 0", () => {
  const row = cells(buildHygieneFleetCsv(summary([pendingRow], { pending: 1 }), at))[1];
  expect(row.slice(0, 3)).toEqual(["DOM-TANGO-02", "MGR-BRAVO-01", "2026-12-05T07:00:00Z"]);
  for (const i of [col("State"), col("Rules (all rulebases)"), ...HYGIENE_SUMMARY_COLUMNS.map((_, k) => 5 + k), col("Ended"), col("Ending soon"), col("Time split as of")]) expect(row[i]).toBe(NOT_ANALYSED);
  expect(row.join(",")).not.toMatch(/(^|,)0(,|$)/);
});
it("a missing snapshot time is UNKNOWN", () => {
  expect(cells(buildHygieneFleetCsv(summary([ready({ snapshotAt: "" })]), at))[1][2]).toBe("UNKNOWN");
});
it("TOTAL row: analysed of all, rules, totals and the totals split (UNKNOWN without it)", () => {
  const withSplit = cells(buildHygieneFleetCsv(summary([ready(), pendingRow], { pending: 1, expiredDetailTotals: { ended: 3, expiring: 2, asOf: at } }), at));
  const total = withSplit[3];
  expect(total[0]).toBe("TOTAL - 1 analysed of 2");
  expect(total[col("Rules (all rulebases)")]).toBe("9");
  expect(total.slice(5, 12)).toEqual(["1", "2", "3", "4", "5", "6", "7"]);
  expect(total.slice(12, 15)).toEqual(["3", "2", at]);
  const without = cells(buildHygieneFleetCsv(summary([ready()]), at));
  expect(without[2].slice(12, 15)).toEqual(["UNKNOWN", "UNKNOWN", "UNKNOWN"]);
});
it("the INCOMPLETE row appears only while analysis is pending; the envelope is on every row", () => {
  const complete = cells(buildHygieneFleetCsv(summary([ready()]), at));
  expect(complete).toHaveLength(3);
  expect(complete.flat().join(" ")).not.toContain("INCOMPLETE");
  const pending = cells(buildHygieneFleetCsv(summary([ready(), pendingRow], { pending: 1 }), at));
  expect(pending).toHaveLength(5);
  expect(pending[4][0]).toBe("INCOMPLETE: 1 containers not analysed yet; totals cover the analysed ones only");
  for (const r of pending) { expect(r).toHaveLength(HYGIENE_FLEET_CSV_HEADER.length); expect(r.slice(-2)).toEqual([r === pending[0] ? "Summary pending containers" : "1", r === pending[0] ? "Exported at" : at]); }
});
it("HA: the closed outcome word and its reason are kept; a non-HA container is empty; a pair field without an outcome is UNKNOWN", () => {
  const rows = cells(buildHygieneFleetCsv(summary([
    ready({ pairRef: "p1", haContext: "DOM-ROMEO-01", haOutcome: "HA_POLICY_DIVERGENT", haReason: "MEMBERS_DIFFER" }),
    ready({ containerId: "c3", pairRef: "p2", haContext: "single", haOutcome: "SAME", haReason: null }),
    ready({ containerId: "c4" }),
    ready({ containerId: "c5", pairRef: "p3" }),
    ready({ containerId: "c6", pairRef: "p4", haOutcome: "BOGUS" as never }),
  ]), at));
  expect(rows[1].slice(15, 17)).toEqual(["HA_POLICY_DIVERGENT", "MEMBERS_DIFFER"]);
  expect(rows[2].slice(15, 17)).toEqual(["SAME", ""]);
  expect(rows[3].slice(15, 17)).toEqual(["", ""]);
  expect(rows[4].slice(15, 17)).toEqual(["UNKNOWN", "UNKNOWN"]);
  expect(rows[5].slice(15, 17)).toEqual(["UNKNOWN", "UNKNOWN"]);
});
it("a container name starting with = is neutralised by the existing formula guard; names are otherwise written as carried", () => {
  const csv = buildHygieneFleetCsv(summary([ready({ containerName: "=HYPERLINK(1)", sourceName: "MGR-BRAVO-01" })]), at);
  expect(csv.split("\r\n")[1].startsWith("'=HYPERLINK(1),MGR-BRAVO-01,")).toBe(true);
});
it("the file name takes its UTC date from the instant passed in", () => {
  const s = summary([ready()]);
  expect(hygieneFleetCsvFileName(s, "2026-12-05T23:59:59Z")).toBe("policy-hygiene-fleet-2026-12-05.csv");
  expect(hygieneFleetCsvFileName(s, "2026-12-06T01:30:00+03:00")).toBe("policy-hygiene-fleet-2026-12-05.csv");
  expect(hygieneFleetCsvFileName(s, "2027-01-02T00:00:00Z")).toBe("policy-hygiene-fleet-2027-01-02.csv");
  expect(hygieneFleetCsvFileName(s, "not a time")).toBe("policy-hygiene-fleet-unknown-date.csv");
});
