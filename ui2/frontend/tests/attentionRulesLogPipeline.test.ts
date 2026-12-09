import { describe, expect, it } from "vitest";

import type { ChangeFeedPage, CpFailoverSummary, DeviceSummary, LifecycleFleet, OverviewView } from "../src/auth/adminApi";
import { buildAttention, RULES, sourceWanted, STUCK_PASS_MULTIPLIER, type AttentionInputs, type SourceRead } from "../src/app-shell/Home/attentionRules";

/**
 * The log detection pipeline row of the Home attention list (design note section 3, rule 21), read from
 * `GET /api/v2/log-findings/pipeline`. Synthetic bodies; the time is passed in, never read from the clock.
 */
const NOW = new Date("2026-12-09T09:00:00Z");
const ADMIN_HREF = "?screen=administration&tab=platform&section=log-detection-pipeline";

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
const ALL = ["MASKING_UNAVAILABLE", "UNREADABLE", "STORE_UNAVAILABLE", "LINE_TOO_LONG", "LINE_COUNT_MISMATCH", "UNSUPPORTED", "PRUNED", "NOT_APPLICABLE"];
const pipeline = (over: Record<string, unknown> = {}, counts: Record<string, number> = {}, chunks: Record<string, unknown> = {}) => ({
  pass_minutes: 5, enabled: true, shadow: false, state: "COMPLETE", headline: "synthetic",
  chunks: { stored: 100, indexed: 100, pending: 0, not_indexed: 0, statuses: ALL.map((status) => ({ status, chunks: counts[status] ?? 0, meaning: "synthetic" })), ...chunks },
  newest_indexed_at: "2026-12-09T08:55:00Z", newest_indexed_age_minutes: 5, ...over,
});
const result = (logPipeline: SourceRead<unknown> | undefined, over: Partial<AttentionInputs> = {}, permissions?: readonly string[], entitled?: readonly string[]) =>
  buildAttention({ ...base, ...over, logPipeline }, permissions, entitled);
const rows = (logPipeline: SourceRead<unknown> | undefined, over: Partial<AttentionInputs> = {}) =>
  result(logPipeline, over).rows.filter((r) => r.key === "log-pipeline-blind" || r.key === "unknown-logpipeline");
const BOUNDARY = STUCK_PASS_MULTIPLIER * 5;
const stuck = (age: number | null, pending = 4, extra: Record<string, unknown> = {}) =>
  pipeline({ state: "INDEXING", newest_indexed_age_minutes: age, newest_indexed_at: age === null ? null : "2026-12-09T05:00:00Z", ...extra }, {}, { pending });

describe("log pipeline row (rule 21)", () => {
  it("gives no row when detection is off, and the status line says so", () => {
    const r = result(ok({ ...pipeline({ state: "OFF", enabled: false }), chunks: null, newest_indexed_age_minutes: null, newest_indexed_at: null }));
    expect(r.rows.filter((x) => x.key === "log-pipeline-blind")).toEqual([]);
    expect(r.sources.find((s) => s.key === "logpipeline")).toMatchObject({ state: "ok", note: "log detection is off, so the log detection indexer is not checked" });
  });

  it("gives no row when nothing is wrong or when no chunk is stored", () => {
    expect(rows(ok(pipeline()))).toEqual([]);
    expect(rows(ok(pipeline({ state: "INDEXING" }, {}, { pending: 3, indexed: 97 })))).toEqual([]);
    expect(rows(ok(pipeline({ state: "NO_CHUNKS", newest_indexed_age_minutes: null, newest_indexed_at: null }, {}, { stored: 0, indexed: 0 })))).toEqual([]);
    expect(rows(ok(pipeline({}, { UNSUPPORTED: 4, PRUNED: 2, NOT_APPLICABLE: 3 }, { not_indexed: 9 })))).toEqual([]);
  });

  it("is a Review row for refused chunks, counting chunks and naming the statuses", () => {
    const [r] = rows(ok(pipeline({}, { LINE_TOO_LONG: 2, LINE_COUNT_MISMATCH: 1, UNSUPPORTED: 5 }, { not_indexed: 8 })), { canReadAdministration: true });
    expect(r.key).toBe("log-pipeline-blind");
    expect(r.severity).toBe("serious");
    expect(r.what).toBe("3 log chunks could not be read, so their device-days are not evaluated (statuses: LINE_TOO_LONG 2, LINE_COUNT_MISMATCH 1)");
    expect(r.count).toBe(3);
    expect(r.module).toBe("operations");
    expect(r.rank).toBe(21);
    expect(r.href).toBe(ADMIN_HREF);
    expect(r.linkLabel).toBe("Open Log detection pipeline");
    expect(r.detail).toContain("Counts chunks, not devices");
    expect(r.detail).toContain("5 chunks with the status UNSUPPORTED, PRUNED or NOT_APPLICABLE are not counted above");
    expect(r.at).toBeNull();
  });

  it("says 'chunk' and 'its' for exactly one", () => {
    const [r] = rows(ok(pipeline({}, { UNREADABLE: 1 })));
    expect(r.what).toBe("1 log chunk could not be read, so its device-day is not evaluated (statuses: UNREADABLE 1)");
  });

  it("counts the retried statuses as faults too", () => {
    const [r] = rows(ok(pipeline({}, { MASKING_UNAVAILABLE: 1, STORE_UNAVAILABLE: 2 })));
    expect(r.what).toContain("3 log chunks could not be read");
    expect(r.what).toContain("MASKING_UNAVAILABLE 1, STORE_UNAVAILABLE 2");
  });

  it("is stuck only above the multiplier of the server's pass minutes (boundary and one minute either side)", () => {
    expect(STUCK_PASS_MULTIPLIER).toBe(12);
    expect(rows(ok(stuck(BOUNDARY - 1)))).toEqual([]);
    expect(rows(ok(stuck(BOUNDARY)))).toEqual([]);
    const [r] = rows(ok(stuck(BOUNDARY + 1)));
    expect(r.key).toBe("log-pipeline-blind");
    expect(r.severity).toBe("serious");
    expect(r.what).toBe("The log detection indexer looks stuck: 4 chunks are waiting and the newest indexed chunk was indexed 61 minutes ago");
    expect(r.detail).toContain("nothing was indexed for more than 12 times the 5-minute pass the server reports");
    expect(r.at).toBe("2026-12-09T05:00:00Z");
    expect(r.atLabel).toBe("newest chunk indexed");
  });

  it("follows the server's pass length, not a fixed number of minutes", () => {
    expect(rows(ok(stuck(61, 4, { pass_minutes: 10 })))).toEqual([]);
    expect(rows(ok(stuck(121, 4, { pass_minutes: 10 })))).toHaveLength(1);
  });

  it("is not stuck with nothing waiting, and not asserted without an age (the status line says so)", () => {
    expect(rows(ok(stuck(BOUNDARY + 500, 0)))).toEqual([]);
    const none = result(ok(stuck(null, 6)));
    expect(none.rows.filter((r) => r.key === "log-pipeline-blind")).toEqual([]);
    expect(none.sources.find((s) => s.key === "logpipeline")?.note).toContain("no chunk is indexed yet");
  });

  it("is one row when chunks were refused and the indexer is stuck", () => {
    const both = rows(ok(pipeline({ state: "INDEXING", newest_indexed_age_minutes: 600, newest_indexed_at: "2026-12-08T23:00:00Z" }, { LINE_TOO_LONG: 1 }, { pending: 2 })));
    expect(both).toHaveLength(1);
    expect(both[0].what).toBe("1 log chunk could not be read, so its device-day is not evaluated (statuses: LINE_TOO_LONG 1); the log detection indexer looks stuck: 2 chunks are waiting and the newest indexed chunk was indexed about 10 hours ago");
  });

  it("still shows in shadow and says so", () => {
    const [r] = rows(ok(pipeline({ shadow: true }, { UNREADABLE: 2 })));
    expect(r.what).toBe("2 log chunks could not be read, so their device-days are not evaluated (statuses: UNREADABLE 2) (log detection is in shadow)");
  });

  it("never says healthy, ok or complete", () => {
    for (const body of [pipeline({}, { LINE_TOO_LONG: 2, UNSUPPORTED: 3 }), stuck(BOUNDARY + 30), pipeline({ shadow: true, state: "COMPLETE" }, { UNREADABLE: 1 })]) {
      const text = JSON.stringify(rows(ok(body)));
      expect(text).not.toMatch(/healthy|\bok\b|complete/i);
    }
  });

  it("links to the Devices list when the session cannot open Administration, and says so in the detail", () => {
    const [r] = rows(ok(pipeline({}, { LINE_TOO_LONG: 1 })), { canReadAdministration: false });
    expect(r.href).toBe("?screen=inventory");
    expect(r.linkLabel).toBe("Open Devices");
    expect(r.detail).toContain("the per-status table is under Administration, which this session cannot open");
    const [a] = rows(ok(pipeline({}, { LINE_TOO_LONG: 1 })), { canReadAdministration: true });
    expect(a.detail).not.toContain("cannot open");
  });

  it("is an UNKNOWN row of its own rank when the answer cannot be read", () => {
    for (const read of [ok({ ...pipeline({ state: "UNKNOWN", enabled: null, shadow: null }), chunks: null }), ok({ state: "INDEXING" }), ok(pipeline({ state: "MAYBE" })), { state: "failed" } as SourceRead<unknown>]) {
      const [r] = rows(read, { canReadAdministration: true });
      expect(r.key).toBe("unknown-logpipeline");
      expect(r.severity).toBe("unknown");
      expect(r.what).toBe("The log detection indexer state could not be read");
      expect(r.rank).toBe(28);
      expect(r.href).toBe(ADMIN_HREF);
    }
    expect(result(ok({ state: "INDEXING" })).sources.find((s) => s.key === "logpipeline")?.state).toBe("failed");
    expect(rows({ state: "failed" }, { canReadAdministration: false })[0].href).toBe("?screen=inventory");
  });

  it("gives nothing for a refused or skipped read, and nothing when the caller does not read it", () => {
    expect(rows({ state: "restricted" })).toEqual([]);
    expect(rows({ state: "skipped" })).toEqual([]);
    expect(rows(undefined)).toEqual([]);
    expect(result(undefined).sources.some((s) => s.key === "logpipeline")).toBe(false);
  });

  it("ranks after rule 20 within Review, with Act now above it", () => {
    const chips = { enabled: true, shadow: false, window_days: 7, truncated: false, chips: [{ device_id: "d1", state: "FINDINGS", severity: "ATTENTION", count: 1 }] };
    const both = buildAttention({ ...base, logFindings: ok(chips), logPipeline: ok(pipeline({}, { LINE_TOO_LONG: 1 })) }, undefined).rows.map((r) => r.key);
    expect(both).toEqual(["log-findings-open", "log-pipeline-blind"]);
    const critical = { ...chips, chips: [{ device_id: "d1", state: "FINDINGS", severity: "CRITICAL", count: 1 }] };
    expect(buildAttention({ ...base, logFindings: ok(critical), logPipeline: ok(pipeline({}, { LINE_TOO_LONG: 1 })) }, undefined).rows.map((r) => r.key)).toEqual(["log-findings-open", "log-pipeline-blind"]);
    expect(RULES["log-pipeline-blind"].rank).toBeGreaterThan(RULES["log-findings-open"].rank);
  });
});

describe("log pipeline source entitlement", () => {
  it("needs Operations plus either Administration or Inventory (the link it can follow)", () => {
    expect(sourceWanted("logpipeline", undefined, ["operations", "inventory"])).toBe(true);
    expect(sourceWanted("logpipeline", undefined, ["operations"], true)).toBe(true);
    expect(sourceWanted("logpipeline", undefined, ["operations"], false)).toBe(false);
    expect(sourceWanted("logpipeline", undefined, ["operations"])).toBe(false);
    expect(sourceWanted("logpipeline", undefined, ["inventory"], true)).toBe(false);
    expect(sourceWanted("logpipeline", undefined, ["recovery", "inventory"])).toBe(false);
  });

  it("follows the planes when the session lists no modules", () => {
    expect(sourceWanted("logpipeline", ["Devices", "PacketAnalysis"])).toBe(true);
    expect(sourceWanted("logpipeline", ["Devices"])).toBe(false);
    expect(sourceWanted("logpipeline", ["Devices"], undefined, true)).toBe(true);
  });

  it("drops the row of a session whose entitlement does not include Operations", () => {
    const r = result(ok(pipeline({}, { LINE_TOO_LONG: 1 })), {}, undefined, ["inventory"]);
    expect(r.rows.some((x) => x.key === "log-pipeline-blind")).toBe(false);
  });
});
