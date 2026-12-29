import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { ChangeFeedPage, CpFailoverSummary, DeviceSummary, LifecycleFleet, OverviewView } from "../src/auth/adminApi";
import { buildAttention, RULES, type AttentionInputs, type SourceRead } from "../src/app-shell/Home/attentionRules";
import { parseEndedSchedules } from "../src/app-shell/Home/incidentScheduleAttention";

/**
 * The expiring-schedule row of the Home attention list (design note section 3, rule 27), read from `expiredDetailTotals.expiring` and
 * `expiringHorizonDays` of the stored hygiene summary rule 18 already reads. Synthetic bodies; the clock is pinned.
 */
const NOW = new Date("2026-12-10T09:00:00Z");
const ago = (h: number) => new Date(NOW.getTime() - h * 3_600_000).toISOString();

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(NOW);
});
afterEach(() => vi.useRealTimers());

const base: AttentionInputs = {
  now: NOW,
  overview: { generated_at: NOW.toISOString(), masked: true, estate: { devices: [], counts: {}, no_archive: 0, compliance_state: "OK", facts: {} },
    exceptions: { failed_jobs: { total: 0, rows: [], reasons: [] } } } as unknown as OverviewView,
  failover: { state: "ok", value: { devices: [] as DeviceSummary[], rows: [] as CpFailoverSummary[] } },
  lifecycle: { state: "ok", value: { as_of: NOW.toISOString(), devices: [], summary: {} } as LifecycleFleet },
  changes: { state: "ok", value: { events: [] } as unknown as ChangeFeedPage },
  controls: [],
};

const ok = (body: unknown): SourceRead<unknown> => ({ state: "ok", value: body });
const hygiene = (detail: Record<string, unknown> | undefined) => ({
  containers: [{ sourceId: "s1", state: "READY" }], totals: { expired: 0 }, rules: 10, pending: 0, days: 90, localGateways: {},
  ...(detail ? { expiredDetailTotals: detail } : {}),
});
const result = (schedules: SourceRead<unknown> | undefined, extra: Partial<AttentionInputs> = {}) => buildAttention({ ...base, ...extra, schedules }, undefined);
const expiringRows = (schedules: SourceRead<unknown> | undefined) => result(schedules).rows.filter((r) => r.key === "policy-schedule-expiring");
const noteOf = (schedules: SourceRead<unknown>) => result(schedules).sources.find((s) => s.key === "schedules")?.note;
const ENDED_NOTE = "the schedule split is not available, so rules whose schedule has ended are not counted";
const EXPIRING_NOTE = "the schedule split carries no count of rules ending soon, so rules whose schedule ends within the expiring horizon are not counted";

describe("expiring schedule row (rule 27)", () => {
  it("is a Watch row with both numbers, the server's stamp, the scope sentence and the Policy insights link", () => {
    const [r, ...rest] = expiringRows(ok(hygiene({ ended: 0, expiring: 7, expiringHorizonDays: 14, asOf: ago(2) })));
    expect(rest).toEqual([]);
    expect(r.key).toBe("policy-schedule-expiring");
    expect(r.what).toMatch(/^7 rules have a schedule that ends within the next 14 days \(as of .+\)$/);
    expect(r.what).not.toContain("UNKNOWN");
    expect(r.count).toBe(7);
    expect(r.severity).toBe("warning");
    expect(r.module).toBe("policy");
    expect(r.rank).toBe(27);
    expect(RULES["policy-schedule-expiring"].rank).toBe(27);
    expect(r.at).toBe(ago(2));
    expect(r.names).toEqual([]);
    expect(r.detail).toMatch(/Cisco ASA and FortiGate rules whose schedule is not evaluated are not in this count/);
    expect(r.href).toBe("?screen=policy&tab=insights");
    expect(r.linkLabel).toBe("Open Policy insights");
  });

  it("uses singular words for one rule and one day", () => {
    const [r] = expiringRows(ok(hygiene({ ended: 0, expiring: 1, expiringHorizonDays: 1, asOf: ago(1) })));
    expect(r.what).toMatch(/^1 rule has a schedule that ends within the next 1 day \(as of /);
  });

  it("says 'the stored expiring horizon' when the answer carries no usable horizon", () => {
    for (const horizon of [undefined, null, "14", -3, 2.5, 0]) {
      const [r] = expiringRows(ok(hygiene({ ended: 0, expiring: 4, ...(horizon === undefined ? {} : { expiringHorizonDays: horizon }), asOf: ago(1) })));
      expect(r.what, String(horizon)).toMatch(/^4 rules have a schedule that ends within the stored expiring horizon \(as of /);
      expect(r.what).not.toMatch(/\d+ days/);
    }
  });

  it("says the instant is UNKNOWN when the server sent none or an unreadable one, and shows no age", () => {
    for (const asOf of [undefined, "not a time", 5]) {
      const [r] = expiringRows(ok(hygiene({ ended: 0, expiring: 3, expiringHorizonDays: 14, ...(asOf === undefined ? {} : { asOf }) })));
      expect(r.what).toBe("3 rules have a schedule that ends within the next 14 days (as of UNKNOWN)");
      expect(r.at).toBeNull();
    }
  });

  it("gives no row, and no note, when none ends soon", () => {
    const body = ok(hygiene({ ended: 2, expiring: 0, expiringHorizonDays: 14, asOf: ago(1) }));
    expect(expiringRows(body)).toEqual([]);
    expect(noteOf(body)).toBeUndefined();
  });

  it("gives no row and a status note when the answer carries no expiring count (never a zero, never all clear)", () => {
    for (const detail of [{ ended: 2, expiringHorizonDays: 14, asOf: ago(1) }, { ended: 2, expiring: null, asOf: ago(1) }]) {
      const res = result(ok(hygiene(detail)));
      expect(res.rows.filter((r) => r.key === "policy-schedule-expiring")).toEqual([]);
      const status = res.sources.find((s) => s.key === "schedules");
      expect(status?.state).toBe("ok");
      expect(status?.note).toBe(EXPIRING_NOTE);
    }
  });

  it("gives no row and the one existing split note when the whole split is missing", () => {
    for (const body of [hygiene(undefined), { ...hygiene(undefined), expiredDetailTotals: null }]) {
      const res = result(ok(body));
      expect(res.rows.filter((r) => r.key === "policy-schedule-expiring" || r.key === "policy-schedule-ended")).toEqual([]);
      expect(res.sources.find((s) => s.key === "schedules")?.note).toBe(ENDED_NOTE);
    }
  });

  it("gives no row for a negative, fractional or non-numeric expiring count, and says it is not counted", () => {
    for (const expiring of [-1, 2.5, "7", true, NaN]) {
      const body = ok(hygiene({ ended: 0, expiring, expiringHorizonDays: 14, asOf: ago(1) }));
      expect(expiringRows(body), String(expiring)).toEqual([]);
      expect(noteOf(body), String(expiring)).toBe(EXPIRING_NOTE);
    }
  });

  it("gives two rows, never one summed row, when rules have ended and rules end soon", () => {
    const res = result(ok(hygiene({ ended: 3, expiring: 7, expiringHorizonDays: 14, asOf: ago(1) })));
    const rows = res.rows.filter((r) => r.key === "policy-schedule-ended" || r.key === "policy-schedule-expiring");
    expect(rows.map((r) => [r.key, r.count])).toEqual([["policy-schedule-ended", 3], ["policy-schedule-expiring", 7]]);
    expect(rows[0].what).toMatch(/^3 rules have a schedule that has ended/);
    expect(rows[1].what).toMatch(/^7 rules have a schedule that ends within the next 14 days/);
    expect(res.rows.some((r) => r.count === 10)).toBe(false);
  });

  it("sorts after the ended row, after Act now and Review rows, and after the lower-ranked Watch rows", () => {
    const incidents = ok({ canRelease: false, roleNote: null, incidents: [{ maskedName: "FW-TANGO-04", blocksEstate: true, openedAt: ago(1) }] });
    const body = hygiene({ ended: 3, expiring: 7, expiringHorizonDays: 14, asOf: ago(1) });
    const gateways = { ...body, localGateways: { cisco_asa: { enrolled: 2, listed: 0, noStoredConfiguration: 2, notReadable: 0 } } };
    const keys = result(ok(gateways), { incidents }).rows.map((r) => r.key);
    expect(keys).toEqual(["failover-incident-open", "policy-schedule-ended", "policy-gateway-coverage", "policy-schedule-expiring"]);
    expect(RULES["policy-schedule-expiring"].rank).toBeGreaterThan(RULES["policy-schedule-ended"].rank);
    expect(RULES["policy-schedule-expiring"].rank).toBeGreaterThan(RULES["policy-gateway-coverage"].rank);
  });

  it("keeps the existing UNKNOWN schedules row and adds no expiring row when the summary read failed or is not a summary", () => {
    for (const read of [{ state: "failed" } as const, ok(null), ok({ totals: {} })]) {
      const rows = result(read).rows.filter((r) => r.key.startsWith("unknown-schedules") || r.key === "policy-schedule-expiring" || r.key === "policy-schedule-ended");
      expect(rows.map((r) => r.key)).toEqual(["unknown-schedules"]);
      expect(rows[0].severity).toBe("unknown");
    }
  });

  it("adds no row and no source for a session or read that is skipped", () => {
    expect(expiringRows({ state: "skipped" })).toEqual([]);
    expect(expiringRows(undefined)).toEqual([]);
  });
});

describe("parseEndedSchedules expiring fields", () => {
  const body = (detail: unknown) => ({ containers: [], expiredDetailTotals: detail });

  it("reads the expiring count and the horizon as whole non-negative integers", () => {
    expect(parseEndedSchedules(body({ ended: 1, expiring: 7, expiringHorizonDays: 14, asOf: "2026-12-10T08:00:00Z" })))
      .toEqual({ ended: 1, expiring: 7, horizonDays: 14, asOf: "2026-12-10T08:00:00Z" });
    expect(parseEndedSchedules(body({ ended: 0, expiring: 0, expiringHorizonDays: 0 }))).toEqual({ ended: 0, expiring: 0, horizonDays: 0, asOf: null });
  });

  it("gives null, never zero, for anything else", () => {
    for (const bad of [undefined, null, -1, 1.5, "7", NaN, Infinity]) {
      const p = parseEndedSchedules(body({ ended: 1, expiring: bad, expiringHorizonDays: bad }));
      expect(p, String(bad)).toMatchObject({ ended: 1, expiring: null, horizonDays: null });
    }
  });

  it("gives null for both when the split is missing", () => {
    expect(parseEndedSchedules({ containers: [] })).toEqual({ ended: null, expiring: null, horizonDays: null, asOf: null });
    expect(parseEndedSchedules(body({ expiring: 4, expiringHorizonDays: 14 }))).toEqual({ ended: null, expiring: null, horizonDays: null, asOf: null });
  });

  it("is null for a body that is not a hygiene summary", () => {
    expect(parseEndedSchedules(null)).toBeNull();
    expect(parseEndedSchedules({ totals: {} })).toBeNull();
  });
});
