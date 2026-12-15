import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { ChangeFeedPage, CpFailoverSummary, DeviceSummary, LifecycleFleet, OverviewView } from "../src/auth/adminApi";
import { buildAttention, RULES, type AttentionInputs, type SourceRead } from "../src/app-shell/Home/attentionRules";

/**
 * The log collection refused row of the Home attention list (design note section 3, rule 26): runs refused for lack of artefact space,
 * read from the `collection` section of the pipeline answer rule 21 reads. Synthetic bodies; the clock is pinned.
 */
const NOW = new Date("2026-12-14T09:00:00Z");
const ADMIN_HREF = "?screen=administration&tab=platform&section=log-detection-pipeline";

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(NOW);
});
afterEach(() => vi.useRealTimers());

const base: AttentionInputs = {
  now: NOW,
  overview: { generated_at: NOW.toISOString(), masked: true,
    estate: { devices: [{ device_id: "d1", hostname: "FW-TANGO-04", vendor: "check_point", model: "x", condition: "clear", no_archive: false, critical_fail: 0, last_read_at: NOW.toISOString() }],
      counts: {}, no_archive: 0, compliance_state: "OK", facts: {} },
    exceptions: { failed_jobs: { total: 0, rows: [], reasons: [] } } } as unknown as OverviewView,
  failover: { state: "ok", value: { devices: [] as DeviceSummary[], rows: [] as CpFailoverSummary[] } },
  lifecycle: { state: "ok", value: { as_of: NOW.toISOString(), devices: [], summary: {} } as LifecycleFleet },
  changes: { state: "ok", value: { events: [] } as unknown as ChangeFeedPage },
  controls: [],
};

const ok = (body: unknown): SourceRead<unknown> => ({ state: "ok", value: body });
const ALL = ["MASKING_UNAVAILABLE", "UNREADABLE", "STORE_UNAVAILABLE", "LINE_TOO_LONG", "LINE_COUNT_MISMATCH", "UNSUPPORTED", "PRUNED", "NOT_APPLICABLE"];
const collection = (lowSpace: number, sources: Array<[string, number]> = [], over: Record<string, unknown> = {}) => ({
  window_days: 7, runs: 40, devices: 9, not_collected_runs: 12, not_collected_devices: 6,
  by_outcome: [{ outcome: "COLLECTED", runs: 28, devices: 8, low_space_runs: 0, meaning: "synthetic" },
    { outcome: "STORAGE_REFUSED", runs: 12, devices: 6, low_space_runs: lowSpace, meaning: "synthetic" }],
  sources: sources.map(([source_key, low_space_runs]) => ({ source_key, runs: 10, outcomes: {}, low_space_runs, newest_run_at: null, newest_run_age_minutes: null })),
  sentence: "synthetic", counts: "synthetic", ...over,
});
const live = (over: Record<string, unknown> = {}) => ({
  pass_minutes: 5, enabled: true, shadow: false, state: "COMPLETE", headline: "synthetic",
  chunks: { stored: 100, indexed: 100, pending: 0, not_indexed: 0, statuses: ALL.map((status) => ({ status, chunks: 0, meaning: "synthetic" })) },
  newest_indexed_at: "2026-12-14T08:55:00Z", newest_indexed_age_minutes: 5, ...over,
});
const off = (over: Record<string, unknown> = {}) => ({ pass_minutes: 5, enabled: false, shadow: null, state: "OFF", headline: "synthetic", chunks: null, newest_indexed_at: null, newest_indexed_age_minutes: null, ...over });
const FIVE = collection(5, [["cp_messages", 3], ["cp_fwd_elg", 0], ["pan_system", 2]]);

const result = (logPipeline: SourceRead<unknown> | undefined, over: Partial<AttentionInputs> = {}) => buildAttention({ ...base, ...over, logPipeline }, undefined);
const refused = (logPipeline: SourceRead<unknown> | undefined, over: Partial<AttentionInputs> = {}) =>
  result(logPipeline, over).rows.filter((r) => r.key === "log-collection-refused");

describe("log collection refused row (rule 26)", () => {
  it("gives no row when no run was refused for lack of space", () => {
    expect(refused(ok(live({ collection: collection(0, [["cp_messages", 0]]) })))).toEqual([]);
  });

  it("is one Review row with the run count, the window and the source words, and counts runs not devices", () => {
    const [r, ...rest] = refused(ok(live({ collection: FIVE })), { canReadAdministration: true });
    expect(rest).toEqual([]);
    expect(r.severity).toBe("serious");
    expect(r.module).toBe("operations");
    expect(r.rank).toBe(26);
    expect(r.count).toBe(5);
    expect(r.what).toBe("Log collection was refused for lack of space on the artefact volume in 5 runs of the last 7 days (sources: cp_messages, pan_system)");
    expect(r.at).toBeNull();
    expect(r.atLabel).toBe("—");
    expect(r.detail).toContain("Counts runs");
    expect(r.detail).toContain("not devices");
    expect(r.detail).toContain("no finding there is not proof of a quiet device");
    expect(r.detail).toContain("15 % free by default");
    expect(r.detail).toContain("old windows stay UNKNOWN");
    expect(r.detail).toContain("whether or not log detection is on");
  });

  it("says 'run' and 'last day' for exactly one run in one day", () => {
    const [r] = refused(ok(live({ collection: collection(1, [["cp_messages", 1]], { window_days: 1 }) })));
    expect(r.what).toBe("Log collection was refused for lack of space on the artefact volume in 1 run of the last day (sources: cp_messages)");
  });

  it("gives the row in shadow, live and OFF", () => {
    expect(refused(ok(live({ shadow: true, collection: FIVE })))).toHaveLength(1);
    expect(refused(ok(live({ collection: FIVE })))).toHaveLength(1);
    const r = result(ok(off({ collection: FIVE })));
    expect(r.rows.filter((x) => x.key === "log-collection-refused")).toHaveLength(1);
    // the OFF status line keeps its words
    expect(r.sources.find((s) => s.key === "logpipeline")).toMatchObject({ state: "ok", note: "log detection is off, so the log detection indexer is not checked" });
  });

  it("gives no row and no zero for a missing or server-marked unreadable section, and rule 21 is unchanged", () => {
    expect(refused(ok(live()))).toEqual([]);
    expect(refused(ok(live({ collection: { state: "UNKNOWN", sentence: "synthetic" } })))).toEqual([]);
    expect(refused(ok(off({ collection: { state: "UNKNOWN", sentence: "synthetic" } })))).toEqual([]);
    const rows = result(ok(live({ collection: { state: "UNKNOWN", sentence: "synthetic" } }))).rows;
    expect(rows.map((r) => r.key)).toEqual([]);
  });

  it("leaves rule 21's UNKNOWN source row when the answer as a whole is unreadable", () => {
    const rows = result(ok(live({ collection: collection(5, [], { window_days: "x" }) }))).rows;
    expect(rows.map((r) => r.key)).toEqual(["unknown-logpipeline"]);
  });

  it("does not disturb rule 21's own row", () => {
    const counts = ALL.map((status) => ({ status, chunks: status === "UNREADABLE" ? 2 : 0, meaning: "synthetic" }));
    const rows = result(ok(live({ collection: FIVE, chunks: { stored: 100, indexed: 98, pending: 0, not_indexed: 2, statuses: counts } }))).rows;
    expect(rows.map((r) => r.key)).toEqual(["log-pipeline-blind", "log-collection-refused"]);
  });

  it("targets the pipeline panel with Administration rights and the Devices list without", () => {
    const [a] = refused(ok(live({ collection: FIVE })), { canReadAdministration: true });
    expect(a.href).toBe(ADMIN_HREF);
    expect(a.linkLabel).toBe("Open Log detection pipeline");
    expect(a.detail).not.toContain("which this session cannot open");
    const [d] = refused(ok(live({ collection: FIVE })), { canReadAdministration: false });
    expect(d.href).toBe("?screen=inventory");
    expect(d.linkLabel).toBe("Open Devices");
    expect(d.detail).toContain("the collection table is under Administration, which this session cannot open");
  });

  it("gives nothing for a failed, refused or skipped read (a failed read is rule 21's UNKNOWN row)", () => {
    expect(refused({ state: "restricted" })).toEqual([]);
    expect(refused({ state: "skipped" })).toEqual([]);
    expect(refused(undefined)).toEqual([]);
    expect(result({ state: "failed" }).rows.map((r) => r.key)).toEqual(["unknown-logpipeline"]);
  });

  it("ranks directly after rule 25 and stays Review, in table order", () => {
    expect(RULES["log-collection-refused"]).toMatchObject({ severity: "serious", module: "operations", plane: null, rank: RULES["log-coverage-unknown"].rank + 1 });
    const ranks = Object.values(RULES).map((r) => r.rank);
    expect(ranks).toEqual([...ranks].sort((a, b) => a - b));
  });

  describe("with rule 25", () => {
    const chips = { enabled: true, shadow: false, shadow_until: null, phase: "LIVE", window_days: 7, counts: "", truncated: false,
      chips: [{ device_id: "d1", state: "UNKNOWN", severity: null, count: 0, text: "x", coverage: {} }] };
    const both = (pipe: unknown) => buildAttention({ ...base, logFindings: ok(chips), logPipeline: ok(pipe) }, undefined);

    it("points the two rows at each other when both are present", () => {
      const rows = both(live({ collection: FIVE })).rows;
      expect(rows.map((r) => r.key)).toEqual(["log-coverage-unknown", "log-collection-refused"]);
      expect(rows[0].detail).toContain("under Administration > Log detection pipeline (see the log collection row)");
    });

    it("leaves rule 25's sentence as it was when rule 26 is absent", () => {
      for (const pipe of [live(), live({ collection: collection(0) }), live({ collection: { state: "UNKNOWN", sentence: "x" } })]) {
        const [r] = both(pipe).rows;
        expect(r.key).toBe("log-coverage-unknown");
        expect(r.detail).toContain("under Administration > Log detection pipeline");
        expect(r.detail).not.toContain("log collection row");
      }
    });
  });
});
