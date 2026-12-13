import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { ChangeFeedPage, CpFailoverSummary, DeviceSummary, LifecycleFleet, OverviewView } from "../src/auth/adminApi";
import { buildAttention, MAX_NAMES, RULES, sourceWanted, type AttentionInputs, type SourceRead } from "../src/app-shell/Home/attentionRules";

/**
 * The open log findings row of the Home attention list (design note section 3, rule 20), read from
 * `GET /api/v2/log-findings/chips`. Synthetic bodies; the clock is pinned.
 */
const NOW = new Date("2026-12-09T09:00:00Z");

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
const chips = (list: unknown[], extra: Record<string, unknown> = {}) => ({
  enabled: true, shadow: false, shadow_until: null, phase: "LIVE", window_days: 7, counts: "", chips: list, truncated: false, ...extra,
});
const result = (logFindings: SourceRead<unknown> | undefined, over: Partial<AttentionInputs> = {}, permissions?: readonly string[], entitled?: readonly string[]) =>
  buildAttention({ ...base, ...over, logFindings }, permissions, entitled);
const logRows = (logFindings: SourceRead<unknown> | undefined, over: Partial<AttentionInputs> = {}) =>
  result(logFindings, over).rows.filter((r) => r.key === "log-findings-open" || r.key === "unknown-logfindings");

describe("open log findings row (rule 20)", () => {
  it("is Act now with a CRITICAL, says what it counts with the answer's window, and links to the critical filter", () => {
    const [r] = logRows(ok(chips([chip("d1", "FINDINGS", "CRITICAL"), chip("d2", "FINDINGS", "CRITICAL", 4), chip("d3", "FINDINGS", "ATTENTION"), chip("d4", "NO_FINDINGS", null, 0)])));
    expect(r.key).toBe("log-findings-open");
    expect(r.severity).toBe("critical");
    expect(r.what).toBe("2 devices have an open CRITICAL log finding, 1 an open ATTENTION finding (last 7 days)");
    expect(r.count).toBe(3);
    expect(r.names).toEqual(["FW-TANGO-04", "FW-JULIET-06", "FW-BRAVO-02"]);
    expect(r.more).toBe(0);
    expect(r.module).toBe("inventory");
    expect(r.href).toBe("?screen=inventory&log=critical");
    expect(r.linkLabel).toBe("Open Devices");
    expect(r.at).toBeNull();
    expect(r.atLabel).toBe("—");
  });

  it("is Review with only ATTENTION, and links to the attention filter", () => {
    const [r] = logRows(ok(chips([chip("d1", "FINDINGS", "ATTENTION"), chip("d2", "FINDINGS", "ATTENTION")])));
    expect(r.severity).toBe("serious");
    expect(r.what).toBe("2 devices have an open ATTENTION log finding (last 7 days)");
    expect(r.href).toBe("?screen=inventory&log=attention");
  });

  it("takes the window from the answer, never a constant, and says 'device has' for one", () => {
    expect(logRows(ok(chips([chip("d1", "FINDINGS", "CRITICAL")], { window_days: 14 })))[0].what).toBe("1 device has an open CRITICAL log finding (last 14 days)");
    expect(logRows(ok(chips([chip("d1", "FINDINGS", "CRITICAL")], { window_days: 1 })))[0].what).toBe("1 device has an open CRITICAL log finding (last day)");
    expect(logRows(ok(chips([chip("d1", "FINDINGS", "CRITICAL")], { window_days: undefined })))[0].what).toBe("1 device has an open CRITICAL log finding");
  });

  it("says 'at least' when the answer was truncated, and the detail says the counts are partial", () => {
    const [r] = logRows(ok(chips([chip("d1", "FINDINGS", "CRITICAL"), chip("d2", "FINDINGS", "ATTENTION")], { truncated: true })));
    expect(r.what).toBe("At least 1 device has an open CRITICAL log finding, at least 1 an open ATTENTION finding (last 7 days)");
    expect(r.detail).toContain("per-device counts are partial");
  });

  it("caps the names at three and counts the rest, CRITICAL devices first", () => {
    const [r] = logRows(ok(chips([chip("d6", "FINDINGS", "ATTENTION"), chip("d5", "FINDINGS", "ATTENTION"), chip("d4", "FINDINGS", "CRITICAL"), chip("d3", "FINDINGS", "ATTENTION"), chip("d2", "FINDINGS", "ATTENTION")])));
    expect(MAX_NAMES).toBe(3);
    expect(r.names).toEqual(["FW-ALFA-05", "FW-ROMEO-01", "FW-CHARLIE-03"]);
    expect(r.more).toBe(2);
    expect(r.count).toBe(5);
  });

  it("never prints an id: a device the overview does not carry is counted, not named", () => {
    const [r] = logRows(ok(chips([chip("d1", "FINDINGS", "CRITICAL"), chip("dX-unlisted", "FINDINGS", "ATTENTION")])));
    expect(r.names).toEqual(["FW-TANGO-04"]);
    expect(r.count).toBe(2);
    expect(r.detail).toContain("1 device is not in the overview's device list, so it has no name here");
    expect(JSON.stringify(r)).not.toContain("dX-unlisted");
    const none = logRows(ok(chips([chip("dX-unlisted", "FINDINGS", "CRITICAL")])), { overview: { ...base.overview, estate: undefined } as unknown as OverviewView })[0];
    expect(none.names).toEqual([]);
    expect(none.count).toBe(1);
  });

  it("mentions UNKNOWN chips in the detail without counting them as findings", () => {
    const [r] = logRows(ok(chips([chip("d1", "FINDINGS", "ATTENTION"), chip("d2", "UNKNOWN", null, 0)])));
    expect(r.count).toBe(1);
    expect(r.detail).toContain("1 device has an UNKNOWN log state (not counted above) (see the log coverage row)");
  });

  it("gives no row for INFO-only, no-findings or UNKNOWN-only answers, and none for an empty list", () => {
    expect(logRows(ok(chips([chip("d1", "FINDINGS", "INFO"), chip("d2", "NO_FINDINGS", null, 0), chip("d3", "UNKNOWN", null, 0)])))).toEqual([]);
    expect(logRows(ok(chips([])))).toEqual([]);
  });

  it("gives no row in shadow or when detection is off, and the status line says so (never a zero)", () => {
    const shadow = result(ok(chips([chip("d1", "FINDINGS", "CRITICAL")], { shadow: true })));
    expect(shadow.rows.filter((r) => r.key === "log-findings-open")).toEqual([]);
    expect(shadow.sources.find((s) => s.key === "logfindings")).toMatchObject({ state: "ok", note: "log findings are in shadow, so open log findings are not counted" });
    const off = result(ok(chips([chip("d1", "FINDINGS", "CRITICAL")], { enabled: false })));
    expect(off.rows.filter((r) => r.key === "log-findings-open")).toEqual([]);
    expect(off.sources.find((s) => s.key === "logfindings")?.note).toBe("log detection is off, so open log findings are not counted");
  });

  it("notes a truncated answer in the status line even when nothing is listed", () => {
    const r = result(ok(chips([], { truncated: true })));
    expect(r.rows.filter((x) => x.key === "log-findings-open")).toEqual([]);
    expect(r.sources.find((s) => s.key === "logfindings")?.note).toContain("reached its limit");
  });

  it("is an UNKNOWN row of its own rank when the answer cannot be read", () => {
    const [r] = logRows(ok({ enabled: true, shadow: false, chips: [{ device_id: "d1" }], truncated: false }));
    expect(r.key).toBe("unknown-logfindings");
    expect(r.severity).toBe("unknown");
    expect(r.what).toBe("The log findings could not be read");
    expect(r.rank).toBe(27);
    expect(result(ok({ enabled: true, shadow: false, chips: [{ device_id: "d1" }], truncated: false })).sources.find((s) => s.key === "logfindings")?.state).toBe("failed");
    expect(logRows({ state: "failed" })[0].key).toBe("unknown-logfindings");
  });

  it("gives nothing for a refused or skipped read, and nothing when the caller does not read it", () => {
    expect(logRows({ state: "restricted" })).toEqual([]);
    expect(logRows({ state: "skipped" })).toEqual([]);
    expect(logRows(undefined)).toEqual([]);
    expect(result(undefined).sources.some((s) => s.key === "logfindings")).toBe(false);
  });

  it("ranks after rules 17 to 19 within its severity, and Act now before the Review rows", () => {
    const incidents = ok({ canRelease: false, roleNote: null, incidents: [{ maskedName: "FW-TANGO-04", blocksEstate: false, openedAt: NOW.toISOString() }] });
    const schedules = ok({ containers: [], expiredDetailTotals: { ended: 2, asOf: NOW.toISOString() }, localGateways: {} });
    const review = result(ok(chips([chip("d1", "FINDINGS", "ATTENTION")])), { incidents, schedules }).rows.map((r) => r.key);
    expect(review).toEqual(["failover-incident-open", "policy-schedule-ended", "log-findings-open"]);
    const act = result(ok(chips([chip("d1", "FINDINGS", "CRITICAL")])), { incidents, schedules }).rows.map((r) => r.key);
    expect(act).toEqual(["log-findings-open", "failover-incident-open", "policy-schedule-ended"]);
    expect(RULES["log-findings-open"].rank).toBeGreaterThan(RULES["policy-gateway-coverage"].rank);
  });
});

describe("log findings source entitlement", () => {
  it("is read only for a session entitled to both Operations and Inventory", () => {
    expect(sourceWanted("logfindings", undefined, ["operations", "inventory"])).toBe(true);
    expect(sourceWanted("logfindings", undefined, ["operations"])).toBe(false);
    expect(sourceWanted("logfindings", undefined, ["inventory"])).toBe(false);
    expect(sourceWanted("logfindings", undefined, ["recovery"])).toBe(false);
  });

  it("follows the Devices list's planes when the session lists no modules, and reads for an empty plane list", () => {
    expect(sourceWanted("logfindings", ["Devices", "PacketAnalysis"])).toBe(true);
    expect(sourceWanted("logfindings", ["Devices"])).toBe(false);
    expect(sourceWanted("logfindings", ["PacketAnalysis"])).toBe(false);
    expect(sourceWanted("logfindings", undefined)).toBe(true);
  });

  it("drops the row of a session whose entitlement does not include Inventory", () => {
    const r = result(ok(chips([chip("d1", "FINDINGS", "CRITICAL")])), {}, undefined, ["operations"]);
    expect(r.rows.some((x) => x.key === "log-findings-open")).toBe(false);
  });
});
