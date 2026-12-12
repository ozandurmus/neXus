import { describe, expect, it } from "vitest";
import type { CpFailoverSummary, DeviceSummary, FailoverIncident } from "../src/auth/adminApi";
import { failoverExecutionDisabled, failoverVendorLabel, haReadinessItems, pillOf, primaryReasonWord } from "../src/product-modules/operations/HaReadinessList";
import { READINESS_CSV_HEADINGS, buildReadinessCsv, readinessCsvText } from "../src/product-modules/operations/failover/haReadinessCsv";
import { rowState, type RowState, type Status } from "../src/product-modules/operations/failover/failoverRowModel";

const NOW = new Date("2026-12-05T12:00:00Z");
const at = "2026-12-05T09:30:00Z";
const old = "2026-12-03T09:30:00Z";
const member = (title: string, vendor: string, n: number) => ({ device_id: `${title}-m${n}`, hostname: `FW-${title}-${n}`, vendor_hint: vendor, ha_role: n === 1 ? "active" : "standby" }) as DeviceSummary;
const cluster = (title: string, vendor = "check_point") => ({ ref: title, title, members: [member(title, vendor, 1), member(title, vendor, 2)] });
const check = (no: number, result: string, blocking = true) => ({ checkNo: no, title: `Check ${no}`, member: "Member 1", device_id: "d", result, status: result,
  summary: "FREE-TEXT-NOT-FOR-FILE", blocking, derived: {}, observedAt: at });
const summary = (ref: string, status: "READY" | "NOT_READY" | "UNKNOWN" | null, extra: Partial<CpFailoverSummary> = {}, observedAt = at): CpFailoverSummary => ({
  clusterId: ref, unitId: ref, cluster_member_ref: ref, activeWindow: false, lastRunAt: null, lastRunState: null, lastRunOutcome: null, masked: false, canRunReadiness: true,
  readiness: status ? { status, observedAt, failedCheck: status === "NOT_READY" ? "Installed policy parity" : "", checks: [] } : null, ...extra,
});
const wordsReal = { pillLabel: (state: RowState, status: Status, warnings: number) => pillOf(state, status, warnings).label,
  reason: primaryReasonWord, vendorLabel: failoverVendorLabel, executionDisabled: failoverExecutionDisabled };

function build(clusters: ReturnType<typeof cluster>[], rows: Record<string, CpFailoverSummary[]>, opts: { incidents?: FailoverIncident[]; summaryFailed?: boolean; incidentsFailed?: boolean; now?: Date } = {}) {
  const incidents = opts.incidents ?? [], summaryFailed = opts.summaryFailed ?? false, incidentsFailed = opts.incidentsFailed ?? false;
  const entries = haReadinessItems(clusters, rows).map(item => ({ item, state: rowState(item, item.base, incidents, summaryFailed, incidentsFailed) }));
  const file = buildReadinessCsv({ entries, now: opts.now ?? NOW, words: wordsReal, incidents, summaryFailed, incidentsFailed });
  const col = (name: (typeof READINESS_CSV_HEADINGS)[number]) => file.rows.slice(1).map(r => r[READINESS_CSV_HEADINGS.indexOf(name)]);
  return { file, body: file.rows.slice(1), col };
}

describe("buildReadinessCsv", () => {
  it("writes a heading and one row per unit, the virtual-system unit marked by its kind, in the list's order", () => {
    const vs = summary("VS1", "READY", { clusterId: "CLS-ROMEO-01", cluster_member_ref: "CLS-ROMEO-01", unitId: "CLS-ROMEO-01:vs1", virtual_system: "VS-ONE", unitKind: "VIRTUAL_SYSTEM" });
    const { file, col } = build([cluster("CLS-ROMEO-01"), cluster("CLS-SIERRA-02", "palo_alto")],
      { "CLS-ROMEO-01": [summary("CLS-ROMEO-01", "READY", { unitKind: "VSX_CHASSIS" }), vs], "CLS-SIERRA-02": [summary("CLS-SIERRA-02", "NOT_READY")] });
    expect(file.rows[0]).toEqual([...READINESS_CSV_HEADINGS]);
    expect(file.rows).toHaveLength(4);
    expect(col("Cluster")).toEqual(["CLS-ROMEO-01", "CLS-ROMEO-01", "CLS-SIERRA-02"]);
    expect(col("Unit")).toEqual(["cluster", "Virtual System VS-ONE", "cluster"]);
    expect(col("Unit kind")).toEqual(["VSX_CHASSIS", "VIRTUAL_SYSTEM", ""]);
    expect(col("Vendor")).toEqual(["Check Point", "Check Point", "Palo Alto"]);
    expect(file.fileName).toBe("failover-readiness-2026-12-05.csv");
  });

  it("a Ready unit with warnings names them; a Not ready unit gives the reason; neither writes a check's free text", () => {
    const warned = summary("CLS-ROMEO-01", "READY", { executionOffered: true, readiness: { status: "READY", observedAt: at, failedCheck: "", checks: [check(5, "WARN"), check(6, "PASS")] as never } });
    const blocked = summary("CLS-SIERRA-02", "NOT_READY", { readiness: { status: "NOT_READY", observedAt: at, failedCheck: "", checks: [check(4, "PASS"), check(7, "FAIL")] as never } });
    const { body, col, file } = build([cluster("CLS-ROMEO-01"), cluster("CLS-SIERRA-02")], { "CLS-ROMEO-01": [warned], "CLS-SIERRA-02": [blocked] });
    expect(col("Readiness").sort()).toEqual(["Not ready", "Ready"]);
    const ready = body.find(r => r[0] === "CLS-ROMEO-01")!;
    expect(ready[READINESS_CSV_HEADINGS.indexOf("State")]).toBe("Ready · 1 warning");
    expect(ready[READINESS_CSV_HEADINGS.indexOf("Warnings")]).toBe("1");
    expect(ready[READINESS_CSV_HEADINGS.indexOf("Failover from this screen")]).toBe("Offered");
    expect(body.find(r => r[0] === "CLS-SIERRA-02")![READINESS_CSV_HEADINGS.indexOf("Failover from this screen")]).toBe("UNKNOWN");
    // The reason is the list's own word (primaryReasonWord); no other check text and no check column is written.
    expect(body.find(r => r[0] === "CLS-SIERRA-02")![READINESS_CSV_HEADINGS.indexOf("Reason")]).toBe(primaryReasonWord(blocked));
    expect(file.rows.flat().join("|")).not.toContain("Check 4");
    expect(file.rows.flat().join("|")).not.toContain("Check 5");
  });

  it("a unit with no evaluation is Unknown with an empty time and age, never Ready, never 0", () => {
    const { body } = build([cluster("CLS-ROMEO-01")], { "CLS-ROMEO-01": [summary("CLS-ROMEO-01", null)] });
    const h = (n: (typeof READINESS_CSV_HEADINGS)[number]) => body[0][READINESS_CSV_HEADINGS.indexOf(n)];
    expect(h("Readiness")).toBe("Unknown");
    expect(h("State")).toBe("UNKNOWN");
    expect(h("Evaluated at")).toBe("");
    expect(h("Evaluation age (hours)")).toBe("");
    expect(h("Older than 24 h")).toBe("");
    expect(h("Warnings")).toBe("");
    expect(h("Last run state")).toBe("");
    expect(h("Last run outcome")).toBe("");
    expect(h("Last run at")).toBe("");
    expect(h("Failover from this screen")).toBe("UNKNOWN");
    expect(body.flat()).not.toContain("Ready");
  });

  it("a cluster the list has no summary for is Unknown too", () => {
    const { body } = build([cluster("CLS-ROMEO-01")], {});
    expect(body[0][READINESS_CSV_HEADINGS.indexOf("Readiness")]).toBe("Unknown");
    expect(body[0][READINESS_CSV_HEADINGS.indexOf("Failover from this screen")]).toBe("UNKNOWN");
  });

  it("an ASA pair is Readiness only; a FortiGate whose switch is off is Execution switched off; one whose offer is unknown is UNKNOWN; none is Offered", () => {
    const asa = summary("CLS-ECHO-05", "READY", { vendor: "cisco_asa", readinessAvailable: true });
    const fgt = summary("CLS-FGT-02", "READY", { vendor: "fortinet", readinessAvailable: true, executionOffered: false });
    const fgtUnknown = summary("CLS-FGT-03", "READY", { vendor: "fortinet", readinessAvailable: true });
    const { col } = build([cluster("CLS-ECHO-05", "cisco_asa"), cluster("CLS-FGT-02", "fortinet"), cluster("CLS-FGT-03", "fortinet")],
      { "CLS-ECHO-05": [asa], "CLS-FGT-02": [fgt], "CLS-FGT-03": [fgtUnknown] });
    expect(col("Vendor")).toEqual(["Cisco ASA", "FortiGate", "FortiGate"]);
    expect(col("Failover from this screen")).toEqual(["Readiness only", "Execution switched off", "UNKNOWN"]);
  });

  it("a FortiGate whose execution the server offers is Offered; the same unit masked is not", () => {
    const offered = summary("CLS-FGT-02", "READY", { vendor: "fortinet", readinessAvailable: true, executionOffered: true });
    expect(build([cluster("CLS-FGT-02", "fortinet")], { "CLS-FGT-02": [offered] }).col("Failover from this screen")).toEqual(["Offered"]);
    expect(build([cluster("CLS-FGT-02", "fortinet")], { "CLS-FGT-02": [{ ...offered, masked: true }] }).col("Failover from this screen")).toEqual(["Not offered"]);
  });

  it("a vendor listed without readiness is Not supported and Not offered", () => {
    const { body } = build([cluster("CLS-ECHO-05", "cisco_asa")], { "CLS-ECHO-05": [summary("CLS-ECHO-05", null, { vendor: "cisco_asa", readinessAvailable: false })] });
    expect(body[0][READINESS_CSV_HEADINGS.indexOf("Readiness")]).toBe("Not supported");
    expect(body[0][READINESS_CSV_HEADINGS.indexOf("State")]).toBe("Not supported");
    expect(body[0][READINESS_CSV_HEADINGS.indexOf("Failover from this screen")]).toBe("Not offered");
  });

  it("executionOffered absent on a Ready Check Point unit is UNKNOWN, never Offered", () => {
    expect(build([cluster("CLS-ROMEO-01")], { "CLS-ROMEO-01": [summary("CLS-ROMEO-01", "READY")] }).col("Failover from this screen")).toEqual(["UNKNOWN"]);
  });

  it("an unreadable incident read writes Incident open UNKNOWN and no Ready unit", () => {
    const { body, col } = build([cluster("CLS-ROMEO-01"), cluster("CLS-SIERRA-02", "palo_alto")],
      { "CLS-ROMEO-01": [summary("CLS-ROMEO-01", "READY", { executionOffered: true })], "CLS-SIERRA-02": [summary("CLS-SIERRA-02", "READY", { executionOffered: true })] }, { incidentsFailed: true });
    expect(col("Incident open")).toEqual(["UNKNOWN", "UNKNOWN"]);
    expect(col("Readiness")).toEqual(["Unknown", "Unknown"]);
    expect(col("State")).toEqual(["UNKNOWN", "UNKNOWN"]);
    expect(col("Failover from this screen")).not.toContain("Offered");
    expect(body.flat()).not.toContain("Ready");
    expect(col("Reason")[0]).toContain("incidents could not be read");
  });

  it("an unreadable summary writes every unit Unknown", () => {
    const { col } = build([cluster("CLS-ROMEO-01")], { "CLS-ROMEO-01": [summary("CLS-ROMEO-01", "READY", { executionOffered: true })] }, { summaryFailed: true });
    expect(col("Readiness")).toEqual(["Unknown"]);
    expect(col("State")).toEqual(["UNKNOWN"]);
    expect(col("Evaluated at")).toEqual([""]);
    expect(col("Reason")).toEqual(["Readiness could not be read"]);
  });

  it("an open incident is YES on its row; with a readable read the others are NO", () => {
    const incident = { cluster_member_ref: "CLS-ROMEO-01", clusterId: "CLS-ROMEO-01", blocksEstate: false } as unknown as FailoverIncident;
    const { col } = build([cluster("CLS-ROMEO-01"), cluster("CLS-SIERRA-02")],
      { "CLS-ROMEO-01": [summary("CLS-ROMEO-01", "READY")], "CLS-SIERRA-02": [summary("CLS-SIERRA-02", "READY")] }, { incidents: [incident] });
    expect(col("State")[0]).toBe("Incident open");
    expect(col("Incident open")).toEqual(["YES", "NO"]);
  });

  it("the age comes from the injected now, in whole hours; past 24 h is flagged and a status is untouched", () => {
    const fresh = build([cluster("CLS-ROMEO-01")], { "CLS-ROMEO-01": [summary("CLS-ROMEO-01", "READY")] });
    expect(fresh.col("Evaluated at")).toEqual(["2026-12-05T09:30:00.000Z"]);
    expect(fresh.col("Evaluation age (hours)")).toEqual(["2"]);
    expect(fresh.col("Older than 24 h")).toEqual(["NO"]);
    const aged = build([cluster("CLS-ROMEO-01")], { "CLS-ROMEO-01": [summary("CLS-ROMEO-01", "READY", {}, old)] });
    expect(aged.col("Evaluation age (hours)")).toEqual(["50"]);
    expect(aged.col("Older than 24 h")).toEqual(["YES"]);
    expect(aged.col("Readiness")).toEqual(["Ready"]);
    expect(build([cluster("CLS-ROMEO-01")], { "CLS-ROMEO-01": [summary("CLS-ROMEO-01", "READY", {}, old)] }, { now: new Date("2026-12-10T00:00:00Z") }).col("Evaluation age (hours)")).toEqual(["158"]);
  });

  it("the last run is written in the screen's words, empty when there is none", () => {
    const { col } = build([cluster("CLS-ROMEO-01")], { "CLS-ROMEO-01": [summary("CLS-ROMEO-01", "READY", { lastRunState: "COMPLETED", lastRunOutcome: "NOT_READY", lastRunAt: "2026-12-04T10:00:00Z" })] });
    expect(col("Last run state")).toEqual(["Completed"]);
    expect(col("Last run outcome")).toEqual(["Not ready"]);
    expect(col("Last run at")).toEqual(["2026-12-04T10:00:00.000Z"]);
  });

  it("masked labels pass through exactly as the list prints them", () => {
    const { col } = build([{ ...cluster("CLS-ROMEO-01"), title: "CLS-ROMEO-01" }], { "CLS-ROMEO-01": [summary("CLS-ROMEO-01", "READY", { masked: true })] });
    expect(col("Cluster")).toEqual(["CLS-ROMEO-01"]);
  });

  it("only the entries given are written, so narrowing the view narrows the file", () => {
    const clusters = [cluster("CLS-ROMEO-01"), cluster("CLS-SIERRA-02")];
    const rows = { "CLS-ROMEO-01": [summary("CLS-ROMEO-01", "READY")], "CLS-SIERRA-02": [summary("CLS-SIERRA-02", "NOT_READY")] };
    const entries = haReadinessItems(clusters, rows).map(item => ({ item, state: rowState(item, item.base, [], false) }));
    const one = buildReadinessCsv({ entries: entries.filter(e => e.state === "BLOCKED"), now: NOW, words: wordsReal });
    expect(one.rows.slice(1).map(r => r[0])).toEqual(["CLS-SIERRA-02"]);
  });
});

describe("readinessCsvText", () => {
  it("starts with a byte-order mark, quotes every cell, uses CRLF and guards a formula-looking cell", () => {
    const text = readinessCsvText([["Cluster", "Reason"], ["CLS-ROMEO-01", "=cmd|' /C calc'!A0"], ["a\"b", "x"]]);
    expect(text.startsWith("﻿\"Cluster\",\"Reason\"\r\n")).toBe(true);
    expect(text).toContain("\"'=cmd|' /C calc'!A0\"");
    expect(text).toContain("\"a\"\"b\"");
    expect(text.endsWith("\r\n")).toBe(true);
  });
});
