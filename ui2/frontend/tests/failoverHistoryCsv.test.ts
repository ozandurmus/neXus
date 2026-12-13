import { expect, it } from "vitest";
import type { CpFailoverRun, CpFailoverUnit } from "../src/auth/adminApi";
import { failoverHistoryCsv, FAILOVER_HISTORY_CSV_HEADINGS, mayHaveChangedCell, stopReasonCell, type FailoverHistoryWords } from "../src/product-modules/operations/failover/failoverHistoryCsv";
import { toCsv } from "../src/ui-kit/csv";

const NOW = new Date("2026-12-05T10:30:00Z");
const unit = (over: Partial<CpFailoverUnit> = {}) => ({ clusterId: "c", unitId: "c", cluster_member_ref: "CLS-ROMEO-01", vendor: "check_point", masked: false, ...over }) as unknown as CpFailoverUnit;
const run = (n: number, over: Partial<CpFailoverRun> = {}): CpFailoverRun => ({ runId: `run-${n}`, approvalId: "a", scheduledFor: `2026-11-${String(10 + n).padStart(2, "0")}T09:00:00Z`,
  state: "DONE", step: "DONE", outcome: "SUCCESS", failedCheck: null, message: null, steps: [], kind: "FAILOVER", ...over });
const words: FailoverHistoryWords = {
  outcome: r => `outcome-of-${r.runId}`,
  stop: r => r.state === "STOPPED" && r.kind !== "READINESS" ? (r.mutationPossible === false ? "nothing sent" : r.mutationPossible === true ? "action needed" : "action needed - not known whether anything was sent") : null,
  resume: r => r.resume?.state === "DONE" ? "resume: return verified" : null,
};
const col = (name: typeof FAILOVER_HISTORY_CSV_HEADINGS[number]) => FAILOVER_HISTORY_CSV_HEADINGS.indexOf(name);
const build = (runs: CpFailoverRun[], u = unit()) => failoverHistoryCsv(runs, u, NOW, words);

it("has the header, one row per run in the input order, both kinds, and the same export instant on every row", () => {
  const { rows } = build([run(3), run(2, { kind: "READINESS" }), run(1)]);
  expect(rows[0]).toEqual([...FAILOVER_HISTORY_CSV_HEADINGS]);
  expect(rows.slice(1).map(r => r[col("Run id")])).toEqual(["run-3", "run-2", "run-1"]);
  expect(rows.slice(1).map(r => r[col("Run kind")])).toEqual(["Failover", "Pre-check", "Failover"]);
  expect(new Set(rows.slice(1).map(r => r[col("Exported at")]))).toEqual(new Set(["2026-12-05T10:30:00.000Z"]));
  expect(rows[1][col("Unit")]).toBe("CLS-ROMEO-01");
  expect(rows[1][col("Vendor")]).toBe("check_point");
  expect(rows[1][col("Outcome")]).toBe("outcome-of-run-3");
  expect(rows[1][col("State")]).toBe("DONE");
});

it("is the header only when the unit has no run", () => {
  expect(build([]).rows).toEqual([[...FAILOVER_HISTORY_CSV_HEADINGS]]);
});

it("leaves the scheduled time empty when it was not recorded, never now", () => {
  const { rows } = build([run(1, { scheduledFor: "" })]);
  expect(rows[1][col("Scheduled for")]).toBe("");
  expect(rows[1].join("|")).not.toContain("2026-12-05T10:30:00.000Z|2026-12-05T10:30:00.000Z");
});

it("writes YES, NO and UNKNOWN for mutationPossible and the severity text for a stopped failover", () => {
  const { rows } = build([run(1, { state: "STOPPED", mutationPossible: true }), run(2, { state: "STOPPED", mutationPossible: false }),
    run(3, { state: "STOPPED", mutationPossible: null }), run(4, { state: "STOPPED" }), run(5)]);
  const may = rows.slice(1).map(r => r[col("May have changed the device")]);
  expect(may).toEqual(["YES", "NO", "UNKNOWN", "UNKNOWN", "UNKNOWN"]);
  const severity = rows.slice(1).map(r => r[col("Stop severity")]);
  expect(severity).toEqual(["action needed", "nothing sent", "action needed - not known whether anything was sent", "action needed - not known whether anything was sent", ""]);
  expect(mayHaveChangedCell(run(9))).toBe("UNKNOWN");
});

it("writes the label of a known stop code, and UNRECOGNISED for an unknown code or free text, never the text", () => {
  expect(stopReasonCell(run(1, { state: "STOPPED", message: "OPEN_INCIDENT" }))).not.toBe("UNRECOGNISED");
  expect(stopReasonCell(run(1, { state: "STOPPED", message: "OPEN_INCIDENT" }))).not.toBe("OPEN_INCIDENT");
  expect(stopReasonCell(run(1, { state: "STOPPED", message: "SOME_NEW_CODE_NOT_IN_THE_TABLE" }))).toBe("UNRECOGNISED");
  const free = "device 192.0.2.7 said: password rejected";
  const { rows } = build([run(1, { state: "STOPPED", message: free })]);
  expect(rows[1][col("Stop reason")]).toBe("UNRECOGNISED");
  expect(toCsv(rows)).not.toContain("password rejected");
  expect(stopReasonCell(run(1, { state: "STOPPED", message: null }))).toBe("");
  expect(stopReasonCell(run(1, { state: "DONE", message: free }))).toBe("");
});

it("carries the incident reference, failed check and the resume text of a Check Point run, and an empty resume for the other vendors", () => {
  const cp = run(1, { state: "STOPPED", incidentRef: "inc-opaque", failedCheck: "CHECK_7", resume: { state: "DONE", message: "RETURN_VERIFIED" } });
  const { rows } = build([cp]);
  expect(rows[1][col("Incident reference")]).toBe("inc-opaque");
  expect(rows[1][col("Failed check")]).toBe("CHECK_7");
  expect(rows[1][col("Resume")]).toBe("resume: return verified");
  for (const vendor of ["palo_alto", "fortinet", "cisco_asa"] as const) {
    const out = build([run(2), run(3, { state: "STOPPED" })], unit({ vendor }));
    expect(out.rows.slice(1).every(r => r[col("Resume")] === "" && r[col("Vendor")] === vendor)).toBe(true);
    expect(out.fileName).toMatch(new RegExp(`^failover-history-${vendor}-CLS-ROMEO-01-2026-12-05\\.csv$`));
  }
});

it("exports the masked name of a masked unit", () => {
  const { rows, fileName } = build([run(1)], unit({ masked: true, maskedName: "FW-TANGO-04" }));
  expect(rows[1][col("Unit")]).toBe("FW-TANGO-04");
  expect(fileName).toBe("failover-history-check_point-FW-TANGO-04-2026-12-05.csv");
});

it("guards a unit name or an id that starts with = through toCsv, and sanitizes the file name", () => {
  const { rows, fileName } = build([run(1, { runId: "=cmd" })], unit({ maskedName: "=HYPERLINK(x)/../a b" }));
  const text = toCsv(rows);
  expect(text).toContain("'=HYPERLINK(x)/../a b");
  expect(text).toContain("'=cmd");
  expect(fileName).toMatch(/^[A-Za-z0-9_-]+\.csv$/);
  expect(fileName).toBe("failover-history-check_point-HYPERLINK-x-a-b-2026-12-05.csv");
});

it.each(["ADMISSION_UNAVAILABLE", "PRECHECK_UNAVAILABLE", "PRE_CONTACT_RECORD_FAILED", "PRE_CONTACT_UNCERTAIN", "ATTEMPT_RECORD_FAILED", "ENDPOINT_MISSING",
  "IDENTITY_NOT_VERIFIED", "COMMAND_GATE_MISMATCH", "AUTH_UNAVAILABLE", "FLEET_MUTATION_ACTIVE", "UNRESOLVED_DISPATCH"])(
  "the Stop reason cell of a run stopped by %s is its words, never the bare code or UNRECOGNISED", code => {
    const { rows } = build([run(1, { state: "STOPPED", outcome: code, message: code, mutationPossible: null })]);
    const cell = rows[1][col("Stop reason")];
    expect(cell).not.toBe("UNRECOGNISED");
    expect(cell).not.toBe(code);
    expect(cell.length).toBeGreaterThan(20);
    // The unknown device outcome stays UNKNOWN beside the words: the words never turn it into a pass.
    expect(rows[1][col("May have changed the device")]).toBe("UNKNOWN");
  });

it("appends released_at, finished_at and duration_seconds last, empty when not recorded", () => {
  expect(FAILOVER_HISTORY_CSV_HEADINGS.slice(-3)).toEqual(["released_at", "finished_at", "duration_seconds"]);
  expect(FAILOVER_HISTORY_CSV_HEADINGS.slice(0, 4)).toEqual(["Unit", "Vendor", "Run id", "Scheduled for"]);
  expect(FAILOVER_HISTORY_CSV_HEADINGS.indexOf("Exported at")).toBe(FAILOVER_HISTORY_CSV_HEADINGS.length - 4);
  const { rows } = build([run(1, { startedAt: "2026-12-01T10:00:00Z", finishedAt: "2026-12-01T10:01:35Z", durationSeconds: 95 }), run(2), run(3, { state: "STOPPED", startedAt: "2026-12-01T10:00:00Z", finishedAt: null, durationSeconds: null })]);
  expect(rows[1].slice(-3)).toEqual(["2026-12-01T10:00:00Z", "2026-12-01T10:01:35Z", "95"]);
  expect(rows[2].slice(-3)).toEqual(["", "", ""]);
  expect(rows[3].slice(-3)).toEqual(["2026-12-01T10:00:00Z", "", ""]);
  for (const r of rows) expect(r).toHaveLength(FAILOVER_HISTORY_CSV_HEADINGS.length);
});

it("guards a leading formula character in the new cells and writes the same shape for every vendor", () => {
  const { rows } = build([run(1, { startedAt: "=1+1", finishedAt: "@x" })]);
  const text = toCsv(rows);
  expect(text).toContain("'=1+1");
  expect(text).toContain("'@x");
  expect(text).not.toMatch(/(^|,)"?=1\+1/m);
  for (const vendor of ["fortinet", "palo_alto"] as const) {
    const out = build([run(2, { startedAt: "2026-12-01T10:00:00Z", finishedAt: "2026-12-01T10:00:07Z", durationSeconds: 7 })], unit({ vendor }));
    expect(out.rows[1].slice(-3)).toEqual(["2026-12-01T10:00:00Z", "2026-12-01T10:00:07Z", "7"]);
  }
});
