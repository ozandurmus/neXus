import { describe, expect, it } from "vitest";

import type { ChangeFeedPage, CpFailoverSummary, DeviceSummary, LifecycleFleet, OverviewView } from "../src/auth/adminApi";
import {
  buildAttention, MAX_NAMES, RULES, severityCounts, sourceWanted, type AttentionInputs, type SourceRead,
} from "../src/app-shell/Home/attentionRules";
import { parseEndedSchedules, parseIncidentsAttention } from "../src/app-shell/Home/incidentScheduleAttention";

/**
 * The open failover incident row and the ended-schedule row of the Home attention list (design note section 3, rules 17 and 18).
 * Synthetic bodies in the shape of `GET /api/v2/cp-failover/incidents` and `GET /api/v2/policy/hygiene-summary`; every date is
 * built from `NOW`, which is passed to `buildAttention` explicitly.
 */
const NOW = new Date("2026-12-08T09:00:00Z");
const ago = (h: number) => new Date(NOW.getTime() - h * 3_600_000).toISOString();

const overview = {
  generated_at: NOW.toISOString(), masked: true, estate: { devices: [], counts: {}, no_archive: 0, compliance_state: "OK", facts: {} },
  exceptions: { failed_jobs: { total: 0, rows: [], reasons: [] } },
} as unknown as OverviewView;

const base: AttentionInputs = {
  now: NOW, overview,
  failover: { state: "ok", value: { devices: [] as DeviceSummary[], rows: [] as CpFailoverSummary[] } },
  lifecycle: { state: "ok", value: { as_of: NOW.toISOString(), devices: [], summary: {} } as LifecycleFleet },
  changes: { state: "ok", value: { events: [] } as unknown as ChangeFeedPage },
  controls: [],
};

const ok = (body: unknown): SourceRead<unknown> => ({ state: "ok", value: body });
const incident = (name: string | undefined, blocksEstate: boolean, openedAt: string, ref = `INC-${name ?? "x"}`) => ({
  incidentRef: ref, clusterId: "c1", unitId: "u1", cluster_member_ref: "CLS-ROMEO-01", maskedName: name, vendor: "checkpoint",
  reason: "UNRESOLVED_SEND", openedAt, incidentActive: true, blocksEstate, unresolvedSends: blocksEstate ? 1 : 0, members: [],
});
const incidentsBody = (...incidents: unknown[]) => ({ canRelease: false, roleNote: null, incidents });
const hygiene = (detail: Record<string, unknown> | undefined) => ({
  containers: [{ sourceId: "s1", state: "READY" }], totals: { expired: 0 }, rules: 10, pending: 0, days: 90, localGateways: {},
  ...(detail ? { expiredDetailTotals: detail } : {}),
});

const incidentRows = (incidents: SourceRead<unknown> | undefined, permissions?: readonly string[], entitled?: readonly string[]) =>
  buildAttention({ ...base, incidents }, permissions, entitled).rows.filter((r) => r.key === "failover-incident-open" || r.key === "unknown-incidents");
const scheduleRows = (schedules: SourceRead<unknown> | undefined, permissions?: readonly string[], entitled?: readonly string[]) =>
  buildAttention({ ...base, schedules }, permissions, entitled).rows.filter((r) => r.key === "policy-schedule-ended" || r.key === "unknown-schedules");

describe("open failover incident row", () => {
  it("is Act now when an incident blocks every failover, and says how many block", () => {
    const [r] = incidentRows(ok(incidentsBody(incident("FW-TANGO-04", true, ago(5)), incident("FW-JULIET-06", false, ago(2)))));
    expect(r.key).toBe("failover-incident-open");
    expect(r.severity).toBe("critical");
    expect(r.what).toBe("2 failover incidents open; 1 blocks every failover in the estate");
    expect(r.count).toBe(2);
    expect(r.names).toEqual(["FW-TANGO-04", "FW-JULIET-06"]);
    expect(r.module).toBe("operations");
    expect(r.href).toBe("?screen=operations");
    expect(r.linkLabel).toBe("Open failover incidents");
  });

  it("says 'block' for several blocking incidents", () => {
    const [r] = incidentRows(ok(incidentsBody(incident("FW-TANGO-04", true, ago(5)), incident("FW-JULIET-06", true, ago(2)))));
    expect(r.what).toBe("2 failover incidents open; 2 block every failover in the estate");
  });

  it("is Review without a blocking incident and does not mention blocking", () => {
    const [r] = incidentRows(ok(incidentsBody(incident("FW-BRAVO-02", false, ago(3)))));
    expect(r.severity).toBe("serious");
    expect(r.what).toBe("1 failover incident open");
    expect(r.what).not.toContain("block");
  });

  it("uses the oldest openedAt as 'since'", () => {
    const [r] = incidentRows(ok(incidentsBody(incident("FW-TANGO-04", false, ago(2)), incident("FW-JULIET-06", false, ago(30)), incident("FW-BRAVO-02", false, ago(7)))));
    expect(r.at).toBe(ago(30));
    expect(r.atKind).toBe("age");
    expect(r.atLabel).toBe("oldest opened");
  });

  it("names masked unit names only, capped with 'more', never an id", () => {
    const many = ["FW-ALFA-05", "FW-BRAVO-02", "FW-CHARLIE-03", "FW-DELTA-01", "FW-ECHO-07"].map((n, i) => incident(n, false, ago(i + 1), `INC-opaque-${i}`));
    const [r] = incidentRows(ok(incidentsBody(...many)));
    expect(r.names).toHaveLength(MAX_NAMES);
    expect(r.more).toBe(2);
    expect(r.count).toBe(5);
    expect(JSON.stringify(r)).not.toContain("INC-opaque");
    expect(JSON.stringify(r)).not.toContain("CLS-ROMEO-01");
  });

  it("says so when an incident carries no unit name instead of showing an id", () => {
    const [r] = incidentRows(ok(incidentsBody(incident(undefined, false, ago(1)))));
    expect(r.names).toEqual([]);
    expect(r.detail).toBe("1 incident has no unit name in the answer");
    expect(JSON.stringify(r)).not.toContain("CLS-ROMEO-01");
  });

  it("gives no row for zero open incidents", () => {
    expect(incidentRows(ok(incidentsBody()))).toEqual([]);
  });

  it("is the UNKNOWN source row when the read failed, and when the body is not a list of incidents", () => {
    for (const read of [{ state: "failed" } as const, ok({ nothing: true }), ok(incidentsBody({ maskedName: "FW-TANGO-04", openedAt: ago(1) }))]) {
      const rows = incidentRows(read);
      expect(rows).toHaveLength(1);
      expect(rows[0].key).toBe("unknown-incidents");
      expect(rows[0].severity).toBe("unknown");
      expect(rows[0].what).toBe("The failover incidents could not be read");
    }
  });

  it("gives nothing for a restricted or skipped read, and nothing when the input is not passed", () => {
    expect(incidentRows({ state: "restricted" })).toEqual([]);
    expect(incidentRows({ state: "skipped" })).toEqual([]);
    expect(incidentRows(undefined)).toEqual([]);
    expect(buildAttention(base, undefined).sources.map((s) => s.key)).not.toContain("incidents");
  });

  it("is listed in the source status for every read state", () => {
    const states = (read: SourceRead<unknown>) => buildAttention({ ...base, incidents: read }, undefined).sources.find((s) => s.key === "incidents")?.state;
    expect(states(ok(incidentsBody()))).toBe("ok");
    expect(states({ state: "failed" })).toBe("failed");
    expect(states({ state: "restricted" })).toBe("restricted");
    expect(states({ state: "skipped" })).toBe("skipped");
    expect(states(ok({}))).toBe("failed");
  });

  it("is filtered out for a session without the Operations module", () => {
    const body = ok(incidentsBody(incident("FW-TANGO-04", true, ago(1))));
    expect(incidentRows(body, undefined, ["inventory", "policy"])).toEqual([]);
    expect(incidentRows(body, undefined, ["operations"])).toHaveLength(1);
    expect(incidentRows({ state: "failed" }, undefined, ["inventory"])).toEqual([]);
  });

  it("ranks the blocking incident among the Act now rows and counts it in the severity line", () => {
    const result = buildAttention({ ...base, incidents: ok(incidentsBody(incident("FW-TANGO-04", true, ago(1)))) }, undefined);
    expect(result.rows[0].key).toBe("failover-incident-open");
    expect(severityCounts(result.rows)).toEqual([{ severity: "critical", count: 1 }]);
    expect(RULES["failover-incident-open"].rank).toBeGreaterThan(RULES["zone-matrix-violations"].rank);
  });

  it("parses only what it can prove", () => {
    expect(parseIncidentsAttention({ incidents: [] })).toEqual([]);
    expect(parseIncidentsAttention(null)).toBeNull();
    expect(parseIncidentsAttention({ incidents: "x" })).toBeNull();
    expect(parseIncidentsAttention(incidentsBody(incident("  FW-TANGO-04 ", false, "not-a-date")))?.[0]).toEqual({ name: "FW-TANGO-04", blocksEstate: false, openedAt: "not-a-date" });
  });
});

describe("ended schedule row", () => {
  it("counts the ended rules with the server's asOf and says what it counts", () => {
    const [r] = scheduleRows(ok(hygiene({ ended: 12, expiring: 4, asOf: ago(6), expiringHorizonDays: 14 })));
    expect(r.key).toBe("policy-schedule-ended");
    expect(r.severity).toBe("serious");
    expect(r.count).toBe(12);
    expect(r.what).toMatch(/^12 rules have a schedule that has ended \(as of .*\)$/);
    expect(r.what).not.toContain("UNKNOWN");
    expect(r.detail).toContain("Cisco ASA and FortiGate rules whose schedule is not evaluated are not in this count");
    expect(r.detail).toContain("stored schedule was evaluated");
    expect(r.at).toBe(ago(6));
    expect(r.atLabel).toBe("analysed");
    expect(r.module).toBe("policy");
    expect(r.href).toBe("?screen=policy&tab=insights");
    expect(r.linkLabel).toBe("Open Policy insights");
    expect(r.names).toEqual([]);
  });

  it("uses the singular for one rule", () => {
    const [r] = scheduleRows(ok(hygiene({ ended: 1, expiring: 0, asOf: ago(1) })));
    expect(r.what).toMatch(/^1 rule has a schedule that has ended/);
  });

  it("says the instant is UNKNOWN when the server sent none, and shows no age", () => {
    const [r] = scheduleRows(ok(hygiene({ ended: 3, expiring: 0 })));
    expect(r.what).toMatch(/^3 rules have a schedule that has ended \(as of UNKNOWN\)$/);
    expect(r.at).toBeNull();
  });

  it("gives no row when none has ended", () => {
    expect(scheduleRows(ok(hygiene({ ended: 0, expiring: 5, asOf: ago(1) })))).toEqual([]);
  });

  it("gives no row and a status note when the summary carries no schedule split (never a zero)", () => {
    for (const body of [hygiene(undefined), hygiene({ expiring: 2, asOf: ago(1) }), hygiene({ ended: "7", expiring: 2 })]) {
      const result = buildAttention({ ...base, schedules: ok(body) }, undefined);
      expect(result.rows.filter((r) => r.key === "policy-schedule-ended" || r.key === "unknown-schedules")).toEqual([]);
      const status = result.sources.find((s) => s.key === "schedules");
      expect(status?.state).toBe("ok");
      expect(status?.note).toBe("the schedule split is not available, so rules whose schedule has ended are not counted");
    }
  });

  it("has no note when the split is present", () => {
    const status = buildAttention({ ...base, schedules: ok(hygiene({ ended: 0, expiring: 0, asOf: ago(1) })) }, undefined).sources.find((s) => s.key === "schedules");
    expect(status?.note).toBeUndefined();
  });

  it("is the UNKNOWN source row when the read failed or the body is not a hygiene summary", () => {
    for (const read of [{ state: "failed" } as const, ok(null), ok({ totals: {} })]) {
      const rows = scheduleRows(read);
      expect(rows).toHaveLength(1);
      expect(rows[0].key).toBe("unknown-schedules");
      expect(rows[0].severity).toBe("unknown");
      expect(rows[0].what).toBe("The policy hygiene summary could not be read");
    }
  });

  it("gives nothing for a restricted or skipped read, and nothing when the input is not passed", () => {
    expect(scheduleRows({ state: "restricted" })).toEqual([]);
    expect(scheduleRows({ state: "skipped" })).toEqual([]);
    expect(scheduleRows(undefined)).toEqual([]);
    expect(buildAttention({ ...base, schedules: { state: "skipped" } }, undefined).sources.find((s) => s.key === "schedules")?.state).toBe("skipped");
  });

  it("is filtered out for a session without the Policy module", () => {
    const body = ok(hygiene({ ended: 2, expiring: 0, asOf: ago(1) }));
    expect(scheduleRows(body, undefined, ["operations", "inventory"])).toEqual([]);
    expect(scheduleRows(body, undefined, ["policy"])).toHaveLength(1);
    expect(scheduleRows({ state: "failed" }, undefined, ["operations"])).toEqual([]);
  });

  it("parses only what it can prove", () => {
    expect(parseEndedSchedules(hygiene({ ended: 2, expiring: 1, asOf: "2026-12-08T03:00:00Z" }))).toEqual({ ended: 2, expiring: 1, horizonDays: null, asOf: "2026-12-08T03:00:00Z" });
    expect(parseEndedSchedules(hygiene({ ended: -1, expiring: 1 }))).toEqual({ ended: null, expiring: null, horizonDays: null, asOf: null });
    expect(parseEndedSchedules({ containers: "x" })).toBeNull();
  });
});

describe("sourceWanted for the two sources", () => {
  it("asks Operations for the incidents and Policy for the hygiene summary, by entitlement", () => {
    expect(sourceWanted("incidents", [], ["operations"])).toBe(true);
    expect(sourceWanted("incidents", [], ["policy", "inventory"])).toBe(false);
    expect(sourceWanted("schedules", [], ["policy"])).toBe(true);
    expect(sourceWanted("schedules", [], ["operations", "inventory"])).toBe(false);
  });

  it("falls back to the plane when entitlements are not passed", () => {
    expect(sourceWanted("incidents", [], undefined)).toBe(true);
    expect(sourceWanted("schedules", ["Policy"], undefined)).toBe(true);
    expect(sourceWanted("schedules", ["Devices"], undefined)).toBe(false);
  });
});
