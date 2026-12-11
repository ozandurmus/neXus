import { expect, it } from "vitest";
import { HYGIENE_FLEET_CSV_HEADER, NOT_ANALYSED, buildHygieneFleetCsv, hygieneFleetCsvFileName } from "../src/product-modules/policy/policyHygieneFleetCsv";
import { HYGIENE_SUMMARY_COLUMNS, type PolicyHygieneSummaryRowWithHa, type PolicyHygieneSummaryWithHa } from "../src/product-modules/policy/PolicyHygieneSummaryTable";

/** Fleet hygiene CSV model (pure, no clock). Synthetic pseudonyms only. */
const at = "2026-12-05T10:00:00Z";
const counts = { shadowed: 1, conflict: 2, disabled: 3, unused: 4, expired: 5, broad: 6, unknown: 7 };
const ready = (over: Partial<PolicyHygieneSummaryRowWithHa> = {}): PolicyHygieneSummaryRowWithHa => ({
  sourceId: "s1", sourceName: "MGR-BRAVO-01", vendor: "ASA", containerId: "c1", containerName: "DOM-TANGO-01",
  snapshotAt: "2026-12-05T08:00:00Z", state: "READY", rules: 9, accessRules: 5, inlineLayerRules: 2, natRules: 3, otherRules: 1, counts, ...over });
const pendingRow: PolicyHygieneSummaryRowWithHa = { sourceId: "s2", sourceName: "MGR-BRAVO-01", vendor: "ASA", containerId: "c2", containerName: "DOM-TANGO-02", snapshotAt: "2026-12-05T07:00:00Z", state: "PENDING" };
const summary = (containers: PolicyHygieneSummaryRowWithHa[], over: Partial<PolicyHygieneSummaryWithHa> = {}): PolicyHygieneSummaryWithHa =>
  ({ containers, totals: counts, rules: 9, accessRules: 5, inlineLayerRules: 2, natRules: 3, otherRules: 1, pending: 0, days: 90, ...over });
/** The CSV as lines of cells (the synthetic names here carry no commas or quotes). */
const cells = (csv: string) => csv.trimEnd().split("\r\n").map(line => line.split(","));
const col = (name: string) => HYGIENE_FLEET_CSV_HEADER.indexOf(name);
/** The four rule-count cells start at index 4; the seven classes follow, then the split, HA and envelope cells. */
const RULES = ["Access rules", "Inline-layer access rules", "NAT rules", "Other rules"];

it("header: the table's classes in the table's order and labels, the expired class labelled with its unit, the envelope last", () => {
  const header = cells(buildHygieneFleetCsv(summary([ready()]), at))[0];
  expect(header).toEqual(HYGIENE_FLEET_CSV_HEADER as string[]);
  expect(header.slice(0, 8)).toEqual(["Container", "Source", "Snapshot at", "State", ...RULES]);
  expect(header).not.toContain("Rules (all rulebases)");
  expect(header.slice(8, 15)).toEqual(HYGIENE_SUMMARY_COLUMNS.map(([key, label]) => (key === "expired" ? "Expired or expiring (rules)" : label)));
  expect(header.slice(15)).toEqual(["Ended", "Ending soon", "Time split as of", "HA outcome", "HA reason", "Summary pending containers", "Exported at"]);
});
it("a READY row with a split carries ended 3 and ending soon 2 with the instant of the analysis", () => {
  const row = cells(buildHygieneFleetCsv(summary([ready({ expiredDetail: { ended: 3, expiring: 2, asOf: "2026-12-05T07:30:00Z" } })]), at))[1];
  expect(row.slice(0, 8)).toEqual(["DOM-TANGO-01", "MGR-BRAVO-01", "2026-12-05T08:00:00Z", "READY", "5", "2", "3", "1"]);
  expect(row.slice(8, 15)).toEqual(["1", "2", "3", "4", "5", "6", "7"]);
  expect(row.slice(15, 18)).toEqual(["3", "2", "2026-12-05T07:30:00Z"]);
  expect(row.slice(20)).toEqual(["0", at]);
});
it("a READY row without a usable split says UNKNOWN, never 0; so does an invalid split", () => {
  const rows = cells(buildHygieneFleetCsv(summary([ready(), ready({ containerId: "c3", expiredDetail: { ended: -1, expiring: 2, asOf: at } })]), at));
  for (const r of [rows[1], rows[2]]) expect(r.slice(15, 18)).toEqual(["UNKNOWN", "UNKNOWN", "UNKNOWN"]);
  expect(rows[1][col("Expired or expiring (rules)")]).toBe("5");
});
it("a split without its instant keeps the numbers and says UNKNOWN for the time", () => {
  const row = cells(buildHygieneFleetCsv(summary([ready({ expiredDetail: { ended: 0, expiring: 1 } })]), at))[1];
  expect(row.slice(15, 18)).toEqual(["0", "1", "UNKNOWN"]);
});
it("a container that is not READY has NOT ANALYSED YET in every count cell, never 0", () => {
  const row = cells(buildHygieneFleetCsv(summary([pendingRow], { pending: 1 }), at))[1];
  expect(row.slice(0, 3)).toEqual(["DOM-TANGO-02", "MGR-BRAVO-01", "2026-12-05T07:00:00Z"]);
  for (const i of [col("State"), ...RULES.map(col), ...HYGIENE_SUMMARY_COLUMNS.map((_, k) => 8 + k), col("Ended"), col("Ending soon"), col("Time split as of")]) expect(row[i]).toBe(NOT_ANALYSED);
  expect(row.join(",")).not.toMatch(/(^|,)0(,|$)/);
});
it("a missing snapshot time is UNKNOWN", () => {
  expect(cells(buildHygieneFleetCsv(summary([ready({ snapshotAt: "" })]), at))[1][2]).toBe("UNKNOWN");
});
it("TOTAL row: analysed of all, rules, totals and the totals split (UNKNOWN without it)", () => {
  const withSplit = cells(buildHygieneFleetCsv(summary([ready(), pendingRow], { pending: 1, expiredDetailTotals: { ended: 3, expiring: 2, asOf: at } }), at));
  const total = withSplit[3];
  expect(total[0]).toBe("TOTAL - 1 analysed of 2");
  expect(RULES.map(name => total[col(name)])).toEqual(["5", "2", "3", "1"]);
  expect(total.slice(8, 15)).toEqual(["1", "2", "3", "4", "5", "6", "7"]);
  expect(total.slice(15, 18)).toEqual(["3", "2", at]);
  const without = cells(buildHygieneFleetCsv(summary([ready()]), at));
  expect(without[2].slice(15, 18)).toEqual(["UNKNOWN", "UNKNOWN", "UNKNOWN"]);
});
it("the rule counts of a row are written apart, the TOTAL row sums the READY rows, and no all-rulebase number is in the file", () => {
  const rows = cells(buildHygieneFleetCsv(summary([
    ready(),
    ready({ containerId: "c3", rules: 4, accessRules: 1, inlineLayerRules: 0, natRules: 3, otherRules: 0 }),
    pendingRow,
  ], { pending: 1, accessRules: 99, natRules: 99 }), at));
  expect(RULES.map(name => rows[1][col(name)])).toEqual(["5", "2", "3", "1"]);
  expect(RULES.map(name => rows[2][col(name)])).toEqual(["1", "0", "3", "0"]);
  expect(RULES.map(name => rows[4][col(name)])).toEqual(["6", "2", "6", "1"]);
  expect(rows[4][0]).toBe("TOTAL - 2 analysed of 3");
});
it("a READY row without the rule counts (an older service) says UNKNOWN in all four cells, never 0 and never the all-rulebase number; the TOTAL is UNKNOWN too", () => {
  const old = ready({ accessRules: undefined, inlineLayerRules: undefined, natRules: undefined, otherRules: undefined });
  const rows = cells(buildHygieneFleetCsv(summary([old, ready({ containerId: "c3" })]), at));
  expect(RULES.map(name => rows[1][col(name)])).toEqual(["UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN"]);
  expect(rows[1].slice(0, 8).join(",")).not.toContain("9");
  expect(RULES.map(name => rows[2][col(name)])).toEqual(["5", "2", "3", "1"]);
  expect(RULES.map(name => rows[3][col(name)])).toEqual(["UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN"]);
  const nothing = cells(buildHygieneFleetCsv(summary([pendingRow], { pending: 1 }), at));
  expect(RULES.map(name => nothing[2][col(name)])).toEqual(["UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN"]);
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
  expect(rows[1].slice(18, 20)).toEqual(["HA_POLICY_DIVERGENT", "MEMBERS_DIFFER"]);
  expect(rows[2].slice(18, 20)).toEqual(["SAME", ""]);
  expect(rows[3].slice(18, 20)).toEqual(["", ""]);
  expect(rows[4].slice(18, 20)).toEqual(["UNKNOWN", "UNKNOWN"]);
  expect(rows[5].slice(18, 20)).toEqual(["UNKNOWN", "UNKNOWN"]);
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
