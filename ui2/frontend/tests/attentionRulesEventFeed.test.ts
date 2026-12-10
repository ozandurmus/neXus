import { describe, expect, it } from "vitest";

import type { ChangeFeedPage, CpFailoverSummary, DeviceSummary, LifecycleFleet, OverviewView } from "../src/auth/adminApi";
import { buildAttention, RULES, sourceWanted, type AttentionInputs, type SourceRead } from "../src/app-shell/Home/attentionRules";

/**
 * The event feed row of the Home attention list (design note section 3, rule 23), read from `GET /api/v2/event-trigger/status`.
 * Synthetic bodies; the time is passed in, never read from the clock.
 */
const NOW = new Date("2026-12-09T09:00:00Z");
const HREF = "?screen=operations&tab=event-trigger";
const FALLBACK = "Policy collection continues on its schedule (6-hourly policy, daily configuration)";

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
const source = (livenessState: string, ref = "SRC-1") => ({ sourceRef: ref, vendor: "CHECK_POINT", transport: "UDP", livenessState, livenessHealthy: livenessState === "CONNECTED" });
const receiver = (over: Record<string, unknown> = {}, configured: Record<string, unknown> = { transport: "UDP", port: 5514 }) => ({
  configured, effective: configured, listening: true, problem: "NONE", warnings: [], mayWrite: false, ...over,
});
const status = (over: Record<string, unknown> = {}) => ({
  masked: true, generatedAt: "2026-12-09T08:55:00Z", killSwitch: { globalEnabled: true }, sourceStatusAvailable: true, eventSourceConfigured: true,
  sources: [source("CONNECTED")], sourcesMore: 0, receiver: receiver(), ...over,
});
const sources = (...words: string[]) => words.map((w, i) => source(w, `SRC-${i + 1}`));
const result = (eventFeed: SourceRead<unknown> | undefined, over: Partial<AttentionInputs> = {}, permissions?: readonly string[], entitled?: readonly string[]) =>
  buildAttention({ ...base, ...over, eventFeed }, permissions, entitled);
const rows = (eventFeed: SourceRead<unknown> | undefined) => result(eventFeed).rows.filter((r) => r.key === "event-feed-dead" || r.key === "unknown-eventfeed");

describe("event feed row (rule 23)", () => {
  it("gives no row when nothing is configured and nothing is enrolled, and the status line says so", () => {
    const r = result(ok(status({ sources: [], eventSourceConfigured: false, receiver: receiver({ listening: false, problem: "NOT_CONFIGURED" }, { transport: null, port: null }) })));
    expect(r.rows).toEqual([]);
    expect(r.sources.find((s) => s.key === "eventfeed")).toMatchObject({ state: "ok", note: "no event receiver is configured and no source is enrolled, so the event feed is not checked" });
  });

  it("gives no row when the receiver listens and every source is connected, heartbeat OK or passive", () => {
    expect(rows(ok(status({ sources: sources("CONNECTED", "HEARTBEAT_OK", "PASSIVE_NO_HEARTBEAT") })))).toEqual([]);
  });

  it("names passive sources as liveness not measurable in the status line, never as faults", () => {
    const r = result(ok(status({ sources: sources("PASSIVE_NO_HEARTBEAT", "PASSIVE_NO_HEARTBEAT", "CONNECTED") })));
    expect(r.rows).toEqual([]);
    expect(r.sources.find((s) => s.key === "eventfeed")).toMatchObject({
      state: "ok", note: "2 enrolled event sources have liveness not measurable (PASSIVE_NO_HEARTBEAT), not counted as faults" });
  });

  it("is a Review row when the receiver is not listening, with the problem word and the fallback sentence", () => {
    const [r, ...rest] = rows(ok(status({ receiver: receiver({ listening: false, problem: "BIND_FAILED" }) })));
    expect(rest).toEqual([]);
    expect(r.key).toBe("event-feed-dead");
    expect(r.severity).toBe("serious");
    expect(r.module).toBe("operations");
    expect(r.rank).toBe(23);
    expect(r.what).toBe(`Event feed: the receiver is not listening (BIND_FAILED). ${FALLBACK}`);
    expect(r.count).toBe(1);
    expect(r.names).toEqual([]);
    expect(r.href).toBe(HREF);
    expect(r.linkLabel).toBe("Open Event trigger");
    expect(r.at).toBe("2026-12-09T08:55:00Z");
    expect(r.atLabel).toBe("status read");
  });

  it("says 'not listening' without a word when the receiver reports no problem, and names a dedupe key problem while listening", () => {
    expect(rows(ok(status({ receiver: receiver({ listening: false }) })))[0].what).toBe(`Event feed: the receiver is not listening. ${FALLBACK}`);
    expect(rows(ok(status({ receiver: receiver({ problem: "DEDUPE_KEY_MISSING" }) })))[0].what).toBe(`Event feed: the receiver reports DEDUPE_KEY_MISSING. ${FALLBACK}`);
  });

  it("counts enrolled sources that are disconnected, stale or degraded, as one row, never split by vendor", () => {
    const body = status({ sources: [...sources("DISCONNECTED", "HEARTBEAT_STALE", "DEGRADED", "CONNECTED", "PASSIVE_NO_HEARTBEAT"), { ...source("DISCONNECTED", "SRC-9"), vendor: "PALO_ALTO" }] });
    const [r, ...rest] = rows(ok(body));
    expect(rest).toEqual([]);
    expect(r.what).toBe(`Event feed: 4 of 6 enrolled event sources not delivering (disconnected, stale or degraded). ${FALLBACK}`);
    expect(r.count).toBe(4);
    expect(r.detail).toContain("Counts enrolled event sources, not devices");
    expect(r.detail).toContain("1 source has liveness not measurable (PASSIVE_NO_HEARTBEAT), not counted as faults");
  });

  it("combines the receiver and the sources in one row and counts both", () => {
    const [r, ...rest] = rows(ok(status({ sources: sources("HEARTBEAT_STALE", "CONNECTED"), receiver: receiver({ listening: false, problem: "BIND_FAILED" }) })));
    expect(rest).toEqual([]);
    expect(r.what).toBe(`Event feed: the receiver is not listening (BIND_FAILED); 1 of 2 enrolled event sources not delivering (disconnected, stale or degraded). ${FALLBACK}`);
    expect(r.count).toBe(2);
  });

  it("reads 'at least' when the status did not list every source", () => {
    const [r] = rows(ok(status({ sources: sources("DEGRADED", "CONNECTED"), sourcesMore: 5 })));
    expect(r.what).toBe(`Event feed: at least 1 of at least 2 enrolled event sources not delivering (disconnected, stale or degraded). ${FALLBACK}`);
    expect(r.detail).toContain("the counts are at least these numbers");
  });

  it("says that unlisted sources may hide a fault when none listed is faulty", () => {
    const r = result(ok(status({ sourcesMore: 2 })));
    expect(r.rows).toEqual([]);
    expect(r.sources.find((s) => s.key === "eventfeed")?.note).toBe("the status lists only part of the sources, so sources that are not delivering may be missing");
  });

  it("is an UNKNOWN row, never a row about faults and never 'all well', when the answer is unreadable", () => {
    for (const bad of [{}, status({ sources: [source("ALIVE")] }), status({ receiver: receiver({ problem: "NEW_WORD" }) }), "nope", null]) {
      const [r, ...rest] = rows(ok(bad));
      expect(rest).toEqual([]);
      expect(r.key).toBe("unknown-eventfeed");
      expect(r.severity).toBe("unknown");
      expect(r.what).toBe("The event feed state could not be read");
      expect(r.href).toBe(HREF);
    }
    expect(result(ok({})).sources.find((s) => s.key === "eventfeed")?.state).toBe("failed");
  });

  it("is an UNKNOWN row when the status read failed", () => {
    const r = result({ state: "failed" });
    expect(r.rows.map((x) => x.key)).toEqual(["unknown-eventfeed"]);
    expect(r.sources.find((s) => s.key === "eventfeed")?.state).toBe("failed");
  });

  it("is an UNKNOWN row when the server could not read the sources, did not report the receiver, or calls a source UNKNOWN", () => {
    expect(rows(ok(status({ sourceStatusAvailable: false, sources: [], receiver: receiver() })))[0].what)
      .toBe("The event feed state could not be fully read: the server could not read the enrolled event sources");
    expect(rows(ok(status({ receiver: null })))[0].what).toBe("The event feed state could not be fully read: the server did not report the receiver");
    expect(rows(ok(status({ sources: sources("UNKNOWN", "UNKNOWN") })))[0].what)
      .toBe("The event feed state could not be fully read: 2 enrolled event sources have UNKNOWN liveness");
  });

  it("keeps the fault row and notes what is unknown when both happen", () => {
    const r = result(ok(status({ sources: sources("DISCONNECTED", "UNKNOWN") })));
    expect(r.rows.map((x) => x.key)).toEqual(["event-feed-dead"]);
    expect(r.sources.find((s) => s.key === "eventfeed")).toMatchObject({ state: "ok", note: "1 enrolled event source has UNKNOWN liveness" });
  });

  it("adds nothing for a refusal, a skipped read, or a caller that does not read the source", () => {
    expect(result({ state: "restricted" }).rows).toEqual([]);
    expect(result({ state: "skipped" }).rows).toEqual([]);
    expect(result({ state: "skipped" }).sources.find((s) => s.key === "eventfeed")?.state).toBe("skipped");
    const none = result(undefined);
    expect(none.rows).toEqual([]);
    expect(none.sources.map((s) => s.key)).not.toContain("eventfeed");
  });

  it("keeps rule 23 after rule 22 in the table and ranks it among the Review rows", () => {
    expect(RULES["event-feed-dead"]).toMatchObject({ rank: 23, severity: "serious", module: "operations", href: HREF, linkLabel: "Open Event trigger" });
    expect(RULES["event-feed-dead"].rank).toBeGreaterThan(RULES["script-runs"].rank);
  });

  it("leaves every other row and source of rules 1-22 as they are for the same inputs", () => {
    const withoutFeed = buildAttention({ ...base }, undefined, undefined);
    const withFeed = buildAttention({ ...base, eventFeed: ok(status()) }, undefined, undefined);
    expect(withFeed.rows).toEqual(withoutFeed.rows);
    expect(withFeed.sources.filter((s) => s.key !== "eventfeed")).toEqual(withoutFeed.sources);
  });

  it("is filtered out for a session without the Operations module", () => {
    const body = ok(status({ receiver: receiver({ listening: false }) }));
    expect(result(body, {}, undefined, ["inventory"]).rows.filter((r) => r.key === "event-feed-dead")).toEqual([]);
    expect(result(body, {}, undefined, ["operations"]).rows.filter((r) => r.key === "event-feed-dead")).toHaveLength(1);
  });

  it("reads the status only for a session entitled to Operations", () => {
    expect(sourceWanted("eventfeed", undefined, ["operations"])).toBe(true);
    expect(sourceWanted("eventfeed", undefined, ["inventory", "policy", "recovery"])).toBe(false);
    expect(sourceWanted("eventfeed", [])).toBe(true);
  });
});
