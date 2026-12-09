import { describe, expect, it } from "vitest";

import type { ChangeFeedPage, CpFailoverSummary, DeviceSummary, LifecycleFleet, OverviewView } from "../src/auth/adminApi";
import { buildAttention, MAX_NAMES, RULES, sourceWanted, type AttentionInputs, type SourceRead } from "../src/app-shell/Home/attentionRules";

/**
 * The script runs rows of the Home attention list (design note section 3, rule 22), read from `GET /api/v2/scripts`.
 * Synthetic bodies; the time is passed in, never read from the clock.
 */
const NOW = new Date("2026-12-09T09:00:00Z");
const HREF = "?screen=operations&tab=script-execution";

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
const script = (name: string, over: Record<string, unknown> = {}) => ({
  script_id: `id-${name}`, name, enabled: true, schedule: null, last_run_outcome: "SUCCESS", last_run_at: "2026-12-09T08:00:00Z", ...over,
});
const failed = (name: string, outcome: "FAILURE" | "TIMED_OUT", at: string, over: Record<string, unknown> = {}) => script(name, { last_run_outcome: outcome, last_run_at: at, ...over });
const list = (scripts: unknown[], runner = true) => ({ runner_available: runner, scripts });
const result = (scriptRuns: SourceRead<unknown> | undefined, over: Partial<AttentionInputs> = {}, permissions?: readonly string[], entitled?: readonly string[]) =>
  buildAttention({ ...base, ...over, scriptRuns }, permissions, entitled);
const rows = (scriptRuns: SourceRead<unknown> | undefined, over: Partial<AttentionInputs> = {}) =>
  result(scriptRuns, over).rows.filter((r) => r.key === "script-runs" || r.key === "script-runs-runner" || r.key === "unknown-scriptruns");

describe("script runs rows (rule 22)", () => {
  it("gives no row when every enabled script's latest run succeeded or none finished, and says what the source did not count", () => {
    const r = result(ok(list([script("SCRIPT-ALPHA"), script("SCRIPT-BRAVO", { last_run_outcome: null, last_run_at: null }), failed("SCRIPT-DELTA", "FAILURE", "2026-12-09T07:00:00Z", { enabled: false })])));
    expect(r.rows).toEqual([]);
    expect(r.sources.find((s) => s.key === "scriptruns")).toMatchObject({
      state: "ok", note: "1 enabled script has no finished run yet; 1 disabled script is not counted" });
  });

  it("is a Review row for one FAILURE and one TIMED_OUT, with the outcome word per name and the age of the oldest run", () => {
    const [r, ...rest] = rows(ok(list([
      failed("SCRIPT-ALPHA", "FAILURE", "2026-12-08T09:00:00Z"), failed("SCRIPT-BRAVO", "TIMED_OUT", "2026-12-09T05:00:00Z"), script("SCRIPT-CHARLIE"),
    ])));
    expect(rest).toEqual([]);
    expect(r.key).toBe("script-runs");
    expect(r.severity).toBe("serious");
    expect(r.module).toBe("operations");
    expect(r.rank).toBe(22);
    expect(r.what).toBe("2 enabled scripts failed their latest run");
    expect(r.count).toBe(2);
    expect(r.names).toEqual(["SCRIPT-BRAVO (TIMED_OUT)", "SCRIPT-ALPHA (FAILURE)"]);
    expect(r.more).toBe(0);
    expect(r.at).toBe("2026-12-08T09:00:00Z");
    expect(r.atKind).toBe("age");
    expect(r.atLabel).toBe("oldest failed run finished");
    expect(r.href).toBe(HREF);
    expect(r.linkLabel).toBe("Open Script execution");
    expect(r.detail).toContain("counts enabled scripts, not runs");
    expect(r.detail).toContain("oldest of these runs finished");
  });

  it("says 'script' and 'its' for exactly one", () => {
    const [r] = rows(ok(list([failed("SCRIPT-ALPHA", "TIMED_OUT", "2026-12-09T05:00:00Z")])));
    expect(r.what).toBe("1 enabled script failed its latest run");
    expect(r.names).toEqual(["SCRIPT-ALPHA (TIMED_OUT)"]);
  });

  it("lists up to the cap and then '+N more'", () => {
    const many = ["A", "B", "C", "D", "E"].map((n, i) => failed(`SCRIPT-${n}`, "FAILURE", `2026-12-09T0${i}:00:00Z`));
    const [r] = rows(ok(list(many)));
    expect(r.count).toBe(5);
    expect(r.names).toHaveLength(MAX_NAMES);
    expect(r.names[0]).toBe("SCRIPT-E (FAILURE)");
    expect(r.more).toBe(5 - MAX_NAMES);
  });

  it("does not count a disabled script that failed", () => {
    expect(rows(ok(list([failed("SCRIPT-DELTA", "FAILURE", "2026-12-09T07:00:00Z", { enabled: false })])))).toEqual([]);
  });

  it("gives the runner row only with the runner down and an enabled scheduled script, and puts it before the failure row", () => {
    const scheduled = script("SCRIPT-ALPHA", { schedule: "0 2 * * *" });
    const out = rows(ok(list([scheduled, script("SCRIPT-BRAVO", { schedule: "30 3 * * 1" }), failed("SCRIPT-CHARLIE", "FAILURE", "2026-12-09T05:00:00Z")], false)));
    expect(out.map((r) => r.key)).toEqual(["script-runs-runner", "script-runs"]);
    expect(out[0].what).toBe("The script runner is not available; 2 enabled scheduled scripts will not run");
    expect(out[0].severity).toBe("serious");
    expect(out[0].rank).toBe(out[1].rank);
    expect(out[0].at).toBeNull();
    expect(out[0].atLabel).toBe("—");
    expect(out[0].href).toBe(HREF);
    // a runner that is there, or no enabled scheduled script, gives no runner row
    expect(rows(ok(list([scheduled], true)))).toEqual([]);
    expect(rows(ok(list([script("SCRIPT-ALPHA"), script("SCRIPT-BRAVO", { enabled: false, schedule: "0 2 * * *" })], false)))).toEqual([]);
    expect(result(ok(list([script("SCRIPT-ALPHA")], false))).sources.find((s) => s.key === "scriptruns")?.note).toContain("no enabled script has a schedule");
    expect(rows(ok(list([script("SCRIPT-ALPHA", { schedule: "0 2 * * *" })], false)))[0].what).toBe("The script runner is not available; 1 enabled scheduled script will not run");
  });

  it("orders the runner row first whatever the counts, and keeps both after rules 20 and 21", () => {
    const many = ["A", "B", "C", "D"].map((n) => failed(`SCRIPT-${n}`, "FAILURE", "2026-12-09T05:00:00Z"));
    const keys = (b: unknown) => result(ok(b)).rows.map((r) => r.key);
    expect(keys(list([script("SCRIPT-X", { schedule: "0 2 * * *" }), ...many], false))).toEqual(["script-runs-runner", "script-runs"]);
    const chips = { enabled: true, shadow: false, window_days: 7, truncated: false, chips: [{ device_id: "d1", state: "FINDINGS", severity: "ATTENTION", count: 1 }] };
    const pipeline = { pass_minutes: 5, enabled: true, shadow: false, state: "COMPLETE", newest_indexed_at: "2026-12-09T08:55:00Z", newest_indexed_age_minutes: 5,
      chunks: { stored: 10, indexed: 9, pending: 0, not_indexed: 1, statuses: [{ status: "LINE_TOO_LONG", chunks: 1, meaning: "synthetic" }] } };
    const all = buildAttention({ ...base, logFindings: ok(chips), logPipeline: ok(pipeline), scriptRuns: ok(list(many)) }, undefined).rows.map((r) => r.key);
    expect(all).toEqual(["log-findings-open", "log-pipeline-blind", "script-runs"]);
    expect(RULES["script-runs"].rank).toBeGreaterThan(RULES["log-pipeline-blind"].rank);
  });

  it("never says healthy, ok, passing or that a script works", () => {
    for (const body of [list([failed("SCRIPT-ALPHA", "FAILURE", "2026-12-09T05:00:00Z"), script("SCRIPT-B", { schedule: "0 2 * * *" })], false), list([script("SCRIPT-ALPHA")]), list([script("SCRIPT-A", { enabled: false })])]) {
      const r = result(ok(body));
      const text = JSON.stringify([r.rows, r.sources.map((x) => x.note)]);
      expect(text).not.toMatch(/healthy|\bok\b|passing|\bworks?\b|\bworking\b/i);
    }
  });

  it("is an UNKNOWN row of its own rank when the answer cannot be read, never a zero", () => {
    for (const read of [ok({ runner_available: true }), ok({ scripts: [] }), ok(list([script("SCRIPT-ALPHA", { last_run_outcome: "CANCELLED" })])), ok(list([script("SCRIPT-ALPHA", { last_run_at: "never" })])), ok(null), { state: "failed" } as SourceRead<unknown>]) {
      const [r] = rows(read);
      expect(r.key).toBe("unknown-scriptruns");
      expect(r.severity).toBe("unknown");
      expect(r.what).toBe("The script run state could not be read");
      expect(r.rank).toBe(29);
      expect(r.href).toBe(HREF);
    }
    expect(result(ok({ runner_available: true })).sources.find((s) => s.key === "scriptruns")?.state).toBe("failed");
  });

  it("gives nothing for a refused or skipped read, and nothing when the caller does not read it", () => {
    expect(rows({ state: "restricted" })).toEqual([]);
    expect(rows({ state: "skipped" })).toEqual([]);
    expect(rows(undefined)).toEqual([]);
    expect(result(undefined).sources.some((s) => s.key === "scriptruns")).toBe(false);
  });

  it("drops the row of a session whose entitlement does not include Operations", () => {
    const r = result(ok(list([failed("SCRIPT-ALPHA", "FAILURE", "2026-12-09T05:00:00Z")])), {}, undefined, ["inventory"]);
    expect(r.rows.some((x) => x.key === "script-runs")).toBe(false);
  });
});

describe("script runs source entitlement", () => {
  it("needs the Operations module", () => {
    expect(sourceWanted("scriptruns", undefined, ["operations"])).toBe(true);
    expect(sourceWanted("scriptruns", undefined, ["operations", "inventory"])).toBe(true);
    expect(sourceWanted("scriptruns", undefined, ["inventory", "recovery"])).toBe(false);
    expect(sourceWanted("scriptruns", undefined, [])).toBe(false);
  });

  it("is asked for a session that lists no modules, like the other Operations reads", () => {
    expect(sourceWanted("scriptruns", ["Operations"])).toBe(true);
  });
});
