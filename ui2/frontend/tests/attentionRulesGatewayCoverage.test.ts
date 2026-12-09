import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { ChangeFeedPage, CpFailoverSummary, DeviceSummary, LifecycleFleet, OverviewView } from "../src/auth/adminApi";
import { buildAttention, RULES, severityCounts, SEVERITY_WORD, type AttentionInputs, type SourceRead } from "../src/app-shell/Home/attentionRules";
import { parseGatewayCoverage } from "../src/app-shell/Home/incidentScheduleAttention";
import { missingGatewaysSentence } from "../src/product-modules/policy/PolicyHygieneFleet";

/**
 * The gateway coverage row of the Home attention list (design note section 3, rule 19): enrolled Cisco ASA / FortiGate gateways that
 * are not in the stored policy counts, read from `localGateways` of `GET /api/v2/policy/hygiene-summary`. Synthetic bodies only.
 */
const NOW = new Date("2026-12-09T09:00:00Z");
const ago = (h: number) => new Date(NOW.getTime() - h * 3_600_000).toISOString();

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(NOW);
});
afterEach(() => vi.useRealTimers());

const overview = {
  generated_at: NOW.toISOString(), masked: true, estate: { devices: [], counts: {}, no_archive: 0, compliance_state: "OK", facts: {} },
  exceptions: { failed_jobs: { total: 0, rows: [], reasons: [] } },
} as unknown as OverviewView;

const base: AttentionInputs = {
  now: new Date(), overview,
  failover: { state: "ok", value: { devices: [] as DeviceSummary[], rows: [] as CpFailoverSummary[] } },
  lifecycle: { state: "ok", value: { as_of: NOW.toISOString(), devices: [], summary: {} } as LifecycleFleet },
  changes: { state: "ok", value: { events: [] } as unknown as ChangeFeedPage },
  controls: [],
};

const ok = (body: unknown): SourceRead<unknown> => ({ state: "ok", value: body });
const vendor = (enrolled: number, noStoredConfiguration: number, notReadable: number) => ({ enrolled, listed: enrolled - noStoredConfiguration - notReadable, noStoredConfiguration, notReadable });
const hygiene = (localGateways?: unknown) => ({
  containers: [{ sourceId: "s1", state: "READY" }], totals: { expired: 0 }, rules: 10, pending: 0, days: 90,
  expiredDetailTotals: { ended: 0, expiring: 0, asOf: ago(1), expiringHorizonDays: 14 },
  ...(localGateways === undefined ? {} : { localGateways }),
});
const result = (schedules: SourceRead<unknown> | undefined, permissions?: readonly string[], entitled?: readonly string[]) =>
  buildAttention({ ...base, schedules }, permissions, entitled);
const coverageRows = (schedules: SourceRead<unknown> | undefined) =>
  result(schedules).rows.filter((r) => r.key === "policy-gateway-coverage" || r.key === "unknown-schedules");
const NOTE = "the gateway coverage is not available, so gateways missing from the policy counts are not counted";

describe("gateway coverage row", () => {
  it("counts Cisco ASA gateways only, with both vendors named and the UNKNOWN sentence", () => {
    const [r] = coverageRows(ok(hygiene({ cisco_asa: vendor(5, 2, 1) })));
    expect(r.key).toBe("policy-gateway-coverage");
    expect(r.count).toBe(3);
    expect(r.what).toBe("3 enrolled Cisco ASA / FortiGate gateways are not in the policy counts: 2 have no stored configuration yet, 1 has a stored configuration that could not be read.");
    expect(r.detail).toBe("Their policy is UNKNOWN, not 'no findings'.");
  });

  it("counts FortiGate gateways only", () => {
    const [r] = coverageRows(ok(hygiene({ fortinet: vendor(4, 0, 2) })));
    expect(r.count).toBe(2);
    expect(r.what).toBe("2 enrolled Cisco ASA / FortiGate gateways are not in the policy counts: 2 have a stored configuration that could not be read.");
  });

  it("is one row for both vendors, with the total and both vendor words", () => {
    const rows = coverageRows(ok(hygiene({ cisco_asa: vendor(3, 1, 0), fortinet: vendor(6, 2, 3) })));
    expect(rows).toHaveLength(1);
    expect(rows[0].count).toBe(6);
    expect(rows[0].what).toContain("6 enrolled Cisco ASA / FortiGate gateways");
    expect(rows[0].what).toContain("3 have no stored configuration yet, 3 have a stored configuration that could not be read");
  });

  it("says 'gateway is' for a single missing gateway", () => {
    const [r] = coverageRows(ok(hygiene({ fortinet: vendor(2, 1, 0) })));
    expect(r.what).toBe("1 enrolled Cisco ASA / FortiGate gateway is not in the policy counts: 1 has no stored configuration yet.");
  });

  it("gives no row and no note when every enrolled gateway is in the counts", () => {
    const body = hygiene({ cisco_asa: vendor(5, 0, 0), fortinet: vendor(2, 0, 0) });
    expect(coverageRows(ok(body))).toEqual([]);
    expect(result(ok(body)).sources.find((s) => s.key === "schedules")?.note).toBeUndefined();
  });

  it("counts the vendor the body carries when the other is missing from it (no claim about the missing vendor)", () => {
    const [r] = coverageRows(ok(hygiene({ cisco_asa: vendor(2, 2, 0) })));
    expect(r.count).toBe(2);
    expect(coverageRows(ok(hygiene({})))).toEqual([]);
    expect(result(ok(hygiene({}))).sources.find((s) => s.key === "schedules")?.note).toBeUndefined();
  });

  it("gives no row and a status note when the summary does not carry the coverage (never a zero)", () => {
    for (const body of [hygiene(undefined), { ...hygiene(undefined), localGateways: null }]) {
      const res = result(ok(body));
      expect(res.rows.filter((r) => r.key === "policy-gateway-coverage" || r.key === "unknown-schedules")).toEqual([]);
      const status = res.sources.find((s) => s.key === "schedules");
      expect(status?.state).toBe("ok");
      expect(status?.note).toBe(NOTE);
    }
  });

  it("gives no row and the same note for malformed values", () => {
    const bad: unknown[] = [
      { cisco_asa: vendor(5, -1, 0) }, { fortinet: { ...vendor(5, 1, 0), notReadable: 1.5 } }, { fortinet: { ...vendor(5, 1, 0), noStoredConfiguration: "2" } },
      { cisco_asa: { enrolled: 3, listed: 3, noStoredConfiguration: 0 } }, { cisco_asa: "3" }, { cisco_asa: [1, 2] }, "all", [1], 7,
      { cisco_asa: vendor(5, 1, 0), fortinet: { ...vendor(5, 1, 0), listed: null } },
    ];
    for (const localGateways of bad) {
      const res = result(ok(hygiene(localGateways)));
      expect(res.rows.filter((r) => r.key === "policy-gateway-coverage" || r.key === "unknown-schedules"), JSON.stringify(localGateways)).toEqual([]);
      expect(res.sources.find((s) => s.key === "schedules")?.note, JSON.stringify(localGateways)).toBe(NOTE);
    }
  });

  it("joins the schedule-split note and the coverage note when neither is available", () => {
    const body = { containers: [], totals: {}, rules: 0, pending: 0, days: 90 };
    expect(result(ok(body)).sources.find((s) => s.key === "schedules")?.note)
      .toBe(`the schedule split is not available, so rules whose schedule has ended are not counted; ${NOTE}`);
  });

  it("keeps D03's one UNKNOWN row and adds nothing when the summary read failed or is not a summary", () => {
    for (const read of [{ state: "failed" } as const, ok(null), ok({ localGateways: { cisco_asa: vendor(5, 2, 0) } })]) {
      const res = result(read);
      expect(res.rows.filter((r) => r.key === "policy-gateway-coverage")).toEqual([]);
      expect(res.rows.filter((r) => r.key === "unknown-schedules")).toHaveLength(1);
      expect(res.sources.find((s) => s.key === "schedules")?.note).toBeUndefined();
    }
  });

  it("has no since and prints no time", () => {
    const [r] = coverageRows(ok(hygiene({ cisco_asa: vendor(5, 2, 0) })));
    expect(r.at).toBeNull();
    expect(r.atLabel).toBe("—");
  });

  it("is a Watch row of rank 19 in Policy, linking to Policy insights", () => {
    const [r] = coverageRows(ok(hygiene({ cisco_asa: vendor(5, 2, 0) })));
    expect(r.severity).toBe("warning");
    expect(SEVERITY_WORD[r.severity]).toBe("Watch");
    expect(r.rank).toBe(19);
    expect(RULES["policy-gateway-coverage"].rank).toBe(19);
    expect(r.module).toBe("policy");
    expect(r.href).toBe("?screen=policy&tab=insights");
    expect(r.linkLabel).toBe("Open Policy insights");
  });

  it("sorts after Review and UNKNOWN rows, and after the lower-ranked Watch rows", () => {
    const ended = hygiene({ cisco_asa: vendor(5, 2, 0) });
    (ended.expiredDetailTotals as { ended: number }).ended = 3;
    const res = buildAttention({ ...base, schedules: ok(ended), incidents: { state: "failed" },
      changes: { state: "ok", value: { events: [{ id: "e1", occurredAt: ago(2), actor: null, category: "POLICY", deviceName: "FW-TANGO-04" }] } as unknown as ChangeFeedPage } }, undefined);
    const keys = res.rows.map((r) => r.key);
    expect(keys.indexOf("policy-schedule-ended")).toBeLessThan(keys.indexOf("unknown-incidents"));
    expect(keys.indexOf("unknown-incidents")).toBeLessThan(keys.indexOf("policy-gateway-coverage"));
    expect(keys[keys.length - 1]).toBe("policy-gateway-coverage");
    expect(severityCounts(res.rows).find((s) => s.severity === "warning")?.count).toBeGreaterThanOrEqual(1);
  });

  it("carries no gateway name, hostname or address (counts only)", () => {
    const body = hygiene({ cisco_asa: { ...vendor(5, 2, 1), hostname: "FW-TANGO-04", address: "192.0.2.10" }, fortinet: vendor(3, 1, 0) });
    const [r] = coverageRows(ok(body));
    expect(r.names).toEqual([]);
    expect(r.more).toBe(0);
    expect(JSON.stringify(r)).not.toMatch(/FW-TANGO|192\.0\.2/);
  });

  it("is not shown to a session without the policy module, and is not read for it", () => {
    const body = ok(hygiene({ cisco_asa: vendor(5, 2, 0) }));
    expect(result(body, undefined, ["operations"]).rows.filter((r) => r.key === "policy-gateway-coverage")).toEqual([]);
    expect(result({ state: "skipped" }, undefined, ["operations"]).rows.filter((r) => r.key === "policy-gateway-coverage")).toEqual([]);
    expect(result(body, undefined, ["policy"]).rows.filter((r) => r.key === "policy-gateway-coverage")).toHaveLength(1);
  });
});

describe("parseGatewayCoverage and the shared 'who is missing' rule", () => {
  it("separates read, not read and unreadable", () => {
    expect(parseGatewayCoverage({}).state).toBe("not_read");
    expect(parseGatewayCoverage(null).state).toBe("not_read");
    expect(parseGatewayCoverage({ localGateways: { fortinet: vendor(1, 1, 0) } })).toEqual({ state: "read", cisco_asa: null, fortinet: vendor(1, 1, 0) });
    expect(parseGatewayCoverage({ localGateways: { fortinet: vendor(-1, 0, 0) } }).state).toBe("unreadable");
  });

  it("agrees with the Policy hygiene sentence on the count of missing gateways", () => {
    const lg = { cisco_asa: vendor(5, 2, 1), fortinet: vendor(3, 0, 2) };
    const [r] = coverageRows(ok(hygiene(lg)));
    expect(missingGatewaysSentence(lg)).toMatch(/^5 enrolled Cisco ASA \/ FortiGate gateways are not in these counts: 2 have no stored configuration yet, 3 have a stored configuration that could not be read\./);
    expect(r.count).toBe(5);
  });
});
