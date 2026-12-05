import { describe, expect, it } from "vitest";
import type { HealthState, LogFindingChipData, SystemHealthDevice } from "../src/auth/adminApi";
import {
  EMPTY_HEALTH_FILTER, applyHealthFilter, countLogChipUnknown, countsByState, describeFilter, isFilterActive, type HealthFilter,
} from "../src/screens/systemHealthFilter";

// Synthetic rows: only the fields the filter reads are meaningful; the rest is cast.
function row(id: string, over: { hostname?: string | null; vendor?: string; state?: HealthState; member?: string | null; collection?: string }): SystemHealthDevice {
  return {
    device_id: id, hostname: over.hostname === undefined ? id : over.hostname, vendor_hint: over.vendor ?? "check_point", state: over.state ?? "NORMAL",
    cluster_member_ref: over.member ?? null, collection: { state: over.collection ?? "OK" },
  } as unknown as SystemHealthDevice;
}

const ROWS = [
  row("a", { hostname: "FW-TANGO-04", state: "CRITICAL" }),
  row("b", { hostname: "FW-ROMEO-01-M1", state: "NORMAL", member: "CLS-ROMEO-01" }),
  row("c", { hostname: "FW-JULIET-06", state: "UNKNOWN", collection: "NEVER" }),
  row("d", { hostname: "FW-BRAVO-02", vendor: "palo_alto", state: "UNKNOWN", collection: "FAILED" }),
  row("e", { hostname: null, vendor: "palo_alto", state: "ATTENTION" }),
];
const ids = (rows: readonly SystemHealthDevice[]) => rows.map((r) => r.device_id);
const filter = (over: Partial<HealthFilter>): HealthFilter => ({ ...EMPTY_HEALTH_FILTER, ...over });

function chip(id: string, state: LogFindingChipData["state"]): LogFindingChipData {
  return { device_id: id, state, severity: state === "FINDINGS" ? "ATTENTION" : null, count: state === "FINDINGS" ? 2 : 0, text: state,
    coverage: { windows_total: 1, windows_evaluated: 1, by_state: {}, counts: "" } };
}

describe("applyHealthFilter", () => {
  it("returns every row, in the same order, for the empty filter", () => {
    const out = applyHealthFilter(ROWS, EMPTY_HEALTH_FILTER);
    expect(ids(out)).toEqual(["a", "b", "c", "d", "e"]);
    expect(isFilterActive(EMPTY_HEALTH_FILTER)).toBe(false);
  });

  it("searches the displayed name case-insensitively, the opaque id when there is no hostname, and the member ref", () => {
    expect(ids(applyHealthFilter(ROWS, filter({ search: "tango" })))).toEqual(["a"]);
    expect(ids(applyHealthFilter(ROWS, filter({ search: "  FW-  " })))).toEqual(["a", "b", "c", "d"]);
    expect(ids(applyHealthFilter(ROWS, filter({ search: "cls-romeo" })))).toEqual(["b"]);
    expect(ids(applyHealthFilter(ROWS, filter({ search: "E" }))).includes("e")).toBe(true);
    expect(applyHealthFilter(ROWS, filter({ search: "no-such-device" }))).toEqual([]);
  });

  it("narrows by vendor", () => {
    expect(ids(applyHealthFilter(ROWS, filter({ vendor: "palo_alto" })))).toEqual(["d", "e"]);
    expect(ids(applyHealthFilter(ROWS, filter({ vendor: "check_point" })))).toEqual(["a", "b", "c"]);
  });

  it("combines states as OR inside the set and AND with the other parts", () => {
    expect(ids(applyHealthFilter(ROWS, filter({ states: new Set<HealthState>(["CRITICAL", "UNKNOWN"]) })))).toEqual(["a", "c", "d"]);
    expect(ids(applyHealthFilter(ROWS, filter({ states: new Set<HealthState>(["CRITICAL", "UNKNOWN"]), vendor: "palo_alto" })))).toEqual(["d"]);
    expect(ids(applyHealthFilter(ROWS, filter({ states: new Set<HealthState>(["UNKNOWN"]), search: "juliet" })))).toEqual(["c"]);
  });

  it("collectionNotOk keeps rows whose collection state is not OK", () => {
    expect(ids(applyHealthFilter(ROWS, filter({ collectionNotOk: true })))).toEqual(["c", "d"]);
  });

  it("withLogFindings matches only FINDINGS chips; NO_FINDINGS, UNKNOWN and a missing chip do not match", () => {
    const chips = new Map([["a", chip("a", "FINDINGS")], ["b", chip("b", "NO_FINDINGS")], ["c", chip("c", "UNKNOWN")], ["d", chip("d", "FINDINGS")]]);
    expect(ids(applyHealthFilter(ROWS, filter({ withLogFindings: true }), chips))).toEqual(["a", "d"]);
    expect(applyHealthFilter(ROWS, filter({ withLogFindings: true }))).toEqual([]); // no chip map: nothing is proven
    expect(ids(applyHealthFilter(ROWS, filter({ withLogFindings: true, vendor: "palo_alto" }), chips))).toEqual(["d"]);
  });

  it("never reorders: the order of the input is the order of the output", () => {
    const reversed = [...ROWS].reverse();
    expect(ids(applyHealthFilter(reversed, filter({ search: "fw-" })))).toEqual(["d", "c", "b", "a"]);
  });
});

describe("countsByState", () => {
  it("counts per state inside the vendor and search selection, ignoring the state set", () => {
    expect(countsByState(ROWS, EMPTY_HEALTH_FILTER)).toEqual({ CRITICAL: 1, ATTENTION: 1, UNKNOWN: 2, NORMAL: 1 });
    expect(countsByState(ROWS, filter({ vendor: "palo_alto" }))).toEqual({ CRITICAL: 0, ATTENTION: 1, UNKNOWN: 1, NORMAL: 0 });
    expect(countsByState(ROWS, filter({ search: "romeo", states: new Set<HealthState>(["CRITICAL"]) }))).toEqual({ CRITICAL: 0, ATTENTION: 0, UNKNOWN: 0, NORMAL: 1 });
  });
});

describe("countLogChipUnknown", () => {
  it("counts a missing chip and an UNKNOWN chip, never a NO_FINDINGS or FINDINGS one", () => {
    const chips = new Map([["a", chip("a", "FINDINGS")], ["b", chip("b", "NO_FINDINGS")], ["c", chip("c", "UNKNOWN")]]);
    expect(countLogChipUnknown(ROWS, chips)).toBe(3); // c (UNKNOWN), d and e (missing)
    expect(countLogChipUnknown(ROWS, undefined)).toBe(5);
  });
});

describe("describeFilter", () => {
  it("names every active part and says no filter for the empty one", () => {
    expect(describeFilter(EMPTY_HEALTH_FILTER)).toBe("no filter");
    const text = describeFilter(filter({ search: "tango", vendor: "palo_alto", states: new Set<HealthState>(["UNKNOWN", "CRITICAL"]), collectionNotOk: true, withLogFindings: true }));
    expect(text).toBe('name or member containing "tango", vendor Palo Alto, state Critical or UNKNOWN, collection not OK, with log findings');
  });
});
