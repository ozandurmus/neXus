import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { ChangeFeedPage, CpFailoverSummary, DeviceSummary, LifecycleFleet, OverviewView } from "../src/auth/adminApi";
import { buildAttention, RULES, type AttentionInputs, type SourceRead } from "../src/app-shell/Home/attentionRules";

/**
 * The log coverage row of the Home attention list (design note section 3, rule 25): devices whose Devices-list log chip is UNKNOWN,
 * read from the same `GET /api/v2/log-findings/chips` answer rule 20 reads. Synthetic bodies; the clock is pinned.
 */
const NOW = new Date("2026-12-13T09:00:00Z");

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(NOW);
});
afterEach(() => vi.useRealTimers());

const NAMES: Record<string, string> = {
  d1: "FW-TANGO-04", d2: "FW-JULIET-06", d3: "FW-BRAVO-02", d4: "FW-ALFA-05", d5: "FW-CHARLIE-03", d6: "FW-ROMEO-01",
};
const overviewOf = (ids: readonly string[]) => ({
  generated_at: NOW.toISOString(), masked: true,
  estate: { devices: ids.map((id) => ({ device_id: id, hostname: NAMES[id], vendor: "check_point", model: "x", condition: "clear", no_archive: false, critical_fail: 0, last_read_at: NOW.toISOString() })),
    counts: {}, no_archive: 0, compliance_state: "OK", facts: {} },
  exceptions: { failed_jobs: { total: 0, rows: [], reasons: [] } },
}) as unknown as OverviewView;

const base: AttentionInputs = {
  now: NOW, overview: overviewOf(Object.keys(NAMES)),
  failover: { state: "ok", value: { devices: [] as DeviceSummary[], rows: [] as CpFailoverSummary[] } },
  lifecycle: { state: "ok", value: { as_of: NOW.toISOString(), devices: [], summary: {} } as LifecycleFleet },
  changes: { state: "ok", value: { events: [] } as unknown as ChangeFeedPage },
  controls: [],
};

const ok = (body: unknown): SourceRead<unknown> => ({ state: "ok", value: body });
const chip = (device_id: string, state: string, severity: string | null, count = 1) => ({ device_id, state, severity, count, text: "x", coverage: {} });
const unknownChip = (id: string) => chip(id, "UNKNOWN", null, 0);
const chips = (list: unknown[], extra: Record<string, unknown> = {}) => ({
  enabled: true, shadow: false, shadow_until: null, phase: "LIVE", window_days: 7, counts: "", chips: list, truncated: false, ...extra,
});
const result = (logFindings: SourceRead<unknown> | undefined, over: Partial<AttentionInputs> = {}) => buildAttention({ ...base, ...over, logFindings }, undefined);
const coverage = (logFindings: SourceRead<unknown> | undefined, over: Partial<AttentionInputs> = {}) =>
  result(logFindings, over).rows.filter((r) => r.key === "log-coverage-unknown");

describe("log coverage row (rule 25)", () => {
  it("is one Review row with no finding at all: 3 UNKNOWN chips, the count, the words and the log=unknown link", () => {
    const [r, ...rest] = coverage(ok(chips([unknownChip("d1"), unknownChip("d2"), unknownChip("d3")])));
    expect(rest).toEqual([]);
    expect(r.severity).toBe("serious");
    expect(r.module).toBe("inventory");
    expect(r.count).toBe(3);
    expect(r.what).toBe("3 devices have UNKNOWN log coverage: their log windows were not collected, have a gap or could not be read, so no finding there is not proof of a quiet device");
    expect(r.names).toEqual(["FW-TANGO-04", "FW-JULIET-06", "FW-BRAVO-02"]);
    expect(r.more).toBe(0);
    expect(r.href).toBe("?screen=inventory&log=unknown");
    expect(r.linkLabel).toBe("Open Devices");
    expect(r.at).toBeNull();
    expect(r.detail).toContain("Counts devices, not windows");
    expect(r.detail).toContain("Log findings panel");
    expect(r.detail).toContain("Administration > Log detection pipeline");
    // rule 20 has nothing to say here, and the whole answer is not a quiet one
    expect(result(ok(chips([unknownChip("d1")]))).rows.map((x) => x.key)).toEqual(["log-coverage-unknown"]);
  });

  it("says 'device has' for one, and counts a device listed twice once", () => {
    const [one] = coverage(ok(chips([unknownChip("d1")])));
    expect(one.what.startsWith("1 device has UNKNOWN log coverage:")).toBe(true);
    const [twice] = coverage(ok(chips([unknownChip("d1"), unknownChip("d1"), unknownChip("d2")])));
    expect(twice.count).toBe(2);
    expect(twice.names).toEqual(["FW-TANGO-04", "FW-JULIET-06"]);
  });

  it("says 'at least' when the answer was truncated, and the detail says why", () => {
    const [r] = coverage(ok(chips([unknownChip("d1"), unknownChip("d2")], { truncated: true })));
    expect(r.what.startsWith("At least 2 devices have UNKNOWN log coverage:")).toBe(true);
    expect(r.detail).toContain("reached its limit");
  });

  it("caps the names at three and counts the rest", () => {
    const [r] = coverage(ok(chips(["d1", "d2", "d3", "d4", "d5"].map(unknownChip))));
    expect(r.names).toEqual(["FW-TANGO-04", "FW-JULIET-06", "FW-BRAVO-02"]);
    expect(r.more).toBe(2);
    expect(r.count).toBe(5);
  });

  it("never prints an id: a device the overview does not carry is counted, not named", () => {
    const [r] = coverage(ok(chips([unknownChip("d1"), unknownChip("dX-unlisted")])));
    expect(r.count).toBe(2);
    expect(r.names).toEqual(["FW-TANGO-04"]);
    expect(r.detail).toContain("1 device is not in the overview's device list, so it has no name here");
    expect(JSON.stringify(r)).not.toContain("dX-unlisted");
    const none = coverage(ok(chips([unknownChip("dX-unlisted")])), { overview: { ...base.overview, estate: undefined } as unknown as OverviewView })[0];
    expect(none.names).toEqual([]);
    expect(none.count).toBe(1);
  });

  it("gives no row in shadow or off, and the status line says what it said before", () => {
    const shadow = result(ok(chips([unknownChip("d1")], { shadow: true })));
    expect(shadow.rows.filter((r) => r.key === "log-coverage-unknown")).toEqual([]);
    expect(shadow.sources.find((s) => s.key === "logfindings")).toMatchObject({ state: "ok", note: "log findings are in shadow, so open log findings are not counted" });
    const off = result(ok(chips([unknownChip("d1")], { enabled: false })));
    expect(off.rows.filter((r) => r.key === "log-coverage-unknown")).toEqual([]);
    expect(off.sources.find((s) => s.key === "logfindings")?.note).toBe("log detection is off, so open log findings are not counted");
  });

  it("gives no row when no chip is UNKNOWN, and none for an empty list", () => {
    expect(coverage(ok(chips([chip("d1", "FINDINGS", "CRITICAL"), chip("d2", "NO_FINDINGS", null, 0)])))).toEqual([]);
    expect(coverage(ok(chips([])))).toEqual([]);
  });

  it("sits beside rule 20: both rows with findings and UNKNOWN devices, rule 20 unchanged apart from the pointer", () => {
    const rows = result(ok(chips([chip("d1", "FINDINGS", "CRITICAL"), chip("d2", "FINDINGS", "ATTENTION"), unknownChip("d3"), unknownChip("d4")]))).rows;
    expect(rows.map((r) => r.key)).toEqual(["log-findings-open", "log-coverage-unknown"]);
    const [findings, cov] = rows;
    expect(findings.severity).toBe("critical");
    expect(findings.what).toBe("1 device has an open CRITICAL log finding, 1 an open ATTENTION finding (last 7 days)");
    expect(findings.count).toBe(2);
    expect(findings.href).toBe("?screen=inventory&log=critical");
    expect(findings.detail).toContain("2 devices have an UNKNOWN log state (not counted above) (see the log coverage row)");
    expect(cov.count).toBe(2);
    expect(cov.names).toEqual(["FW-BRAVO-02", "FW-ALFA-05"]);
  });

  it("keeps rule 20's sentence without the pointer when the new row is absent (nothing UNKNOWN)", () => {
    const [r] = result(ok(chips([chip("d1", "FINDINGS", "ATTENTION")]))).rows;
    expect(r.detail).not.toContain("log coverage row");
    expect(r.detail).not.toContain("UNKNOWN log state");
  });

  it("gives the one UNKNOWN source row, not a count, when the body is not readable", () => {
    const rows = result(ok({ enabled: true, shadow: false, chips: [unknownChip("d1"), { device_id: "d2" }], truncated: false })).rows;
    expect(rows.map((r) => r.key)).toEqual(["unknown-logfindings"]);
    expect(result({ state: "failed" }).rows.map((r) => r.key)).toEqual(["unknown-logfindings"]);
  });

  it("gives nothing for a refused or skipped read, and nothing when the caller does not read it", () => {
    expect(coverage({ state: "restricted" })).toEqual([]);
    expect(coverage({ state: "skipped" })).toEqual([]);
    expect(coverage(undefined)).toEqual([]);
  });

  it("ranks after rules 22 to 24 and stays Review (Watch is below, Act now above)", () => {
    expect(RULES["log-coverage-unknown"]).toMatchObject({ severity: "serious", module: "inventory", rank: RULES["automatic-reads-off"].rank + 1 });
    const rows = result(ok(chips([chip("d1", "FINDINGS", "ATTENTION"), unknownChip("d2")]))).rows.map((r) => r.key);
    expect(rows).toEqual(["log-findings-open", "log-coverage-unknown"]);
  });

  it("drops the row of a session whose entitlement does not include Inventory", () => {
    const r = buildAttention({ ...base, logFindings: ok(chips([unknownChip("d1")])) }, undefined, ["operations"]);
    expect(r.rows.some((x) => x.key === "log-coverage-unknown")).toBe(false);
  });
});
