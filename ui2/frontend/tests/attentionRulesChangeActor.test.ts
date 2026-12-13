import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { ChangeFeedPage, CpFailoverSummary, DeviceSummary, LifecycleFleet, OverviewView } from "../src/auth/adminApi";
import { buildAttention, HOME_CHANGE_FEED_LIMIT, type AttentionInputs, type AttentionRow } from "../src/app-shell/Home/attentionRules";

/**
 * Rule 15 (`change-unknown-actor`) counts what the feed's server-side `actor=unknown` filter returned, and says "at least N" whenever the
 * feed was cut (`next_cursor`), a USER source was only partly read, or the service did not echo the filter. An incomplete empty answer is
 * an UNKNOWN row, never silence. Synthetic bodies; the clock is pinned (Date only).
 */
const NOW = new Date("2026-12-13T09:00:00Z");
const ago = (d: number) => new Date(NOW.getTime() - d * 86_400_000).toISOString();

const base: AttentionInputs = {
  now: NOW,
  overview: { generated_at: NOW.toISOString(), masked: true, estate: { devices: [], counts: {}, no_archive: 0, compliance_state: "OK", facts: {} },
    exceptions: { failed_jobs: { total: 0, rows: [], reasons: [] } } } as unknown as OverviewView,
  failover: { state: "ok", value: { devices: [] as DeviceSummary[], rows: [] as CpFailoverSummary[] } },
  lifecycle: { state: "ok", value: { as_of: NOW.toISOString(), devices: [], summary: {} } as LifecycleFleet },
  changes: { state: "ok", value: { events: [] } as unknown as ChangeFeedPage },
  controls: [],
};

const ev = (n: number, actor: string | null = null) => ({ key: `c${n}`, kind: "USER", actor, device_name: `FW-TANGO-0${n}`, device_id: `d${n}`, time: ago(n) });
const cov = (state: string, kind = "USER") => ({ source: "policy_rule_history", kind, state, note: "", events: 3 });
const rowOf = (page: Record<string, unknown>): AttentionRow | undefined =>
  buildAttention({ ...base, changes: { state: "ok", value: page as unknown as ChangeFeedPage } }, undefined).rows.find((r) => r.key === "change-unknown-actor");
const served = (events: unknown[], extra: Record<string, unknown> = {}) => ({ actor: "unknown", next_cursor: "", coverage: [cov("OK")], events, ...extra });

beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(NOW); });
afterEach(() => { vi.useRealTimers(); });

describe("rule 15: the unknown-actor count is the server's filtered count", () => {
  it("a complete answer with three changes says exactly 3", () => {
    const r = rowOf(served([ev(1), ev(2), ev(3)]));
    expect(r).toMatchObject({ severity: "warning", count: 3, what: "3 changes in the last 7 days without a known actor", detail: null, at: ago(1) });
    expect(r?.what).not.toContain("at least");
  });

  it("takes the server's filtered events as sent: a named actor is not re-filtered when the filter was echoed", () => {
    expect(rowOf(served([ev(1), ev(2, "ops-07")]))?.count).toBe(2);
  });

  it("a non-empty next_cursor makes it 'at least N' and says the feed was cut", () => {
    const r = rowOf(served([ev(1), ev(2)], { next_cursor: "cursor-2" }));
    expect(r).toMatchObject({ severity: "warning", count: 2, what: "at least 2 changes in the last 7 days without a known actor" });
    expect(r?.detail).toContain(`the feed returned its first ${HOME_CHANGE_FEED_LIMIT} changes`);
  });

  it.each(["PARTIAL", "UNAVAILABLE", "OFF", "EMPTY", "NOT_PERMITTED", "SOMETHING_NEW"])("a USER source in state %s makes it 'at least N'", (state) => {
    const r = rowOf(served([ev(1)], { coverage: [cov("OK"), cov(state)] }));
    expect(r?.what).toBe("at least 1 change in the last 7 days without a known actor");
    expect(r?.detail).toContain("1 source of user changes was only partly read");
  });

  it("a source of another kind that is only partly read does not turn the count into a lower bound", () => {
    expect(rowOf(served([ev(1)], { coverage: [cov("OK"), cov("PARTIAL", "NEXUS_JOB")] }))?.what).toBe("1 change in the last 7 days without a known actor");
  });

  it("an older service (no actor echo) is filtered here and counted as a lower bound", () => {
    const r = rowOf({ next_cursor: "", coverage: [cov("OK")], events: [ev(1), ev(2, "ops-07"), ev(3, "UNKNOWN (observed by collection)")] });
    expect(r).toMatchObject({ count: 2, what: "at least 2 changes in the last 7 days without a known actor" });
    expect(r?.detail).toContain("did not confirm the actor filter");
  });
});

describe("rule 15: an empty answer", () => {
  it("complete and empty: no row", () => {
    expect(rowOf(served([]))).toBeUndefined();
  });

  it("empty with a cursor: the could-not-read UNKNOWN row, never silence", () => {
    const r = rowOf(served([], { next_cursor: "cursor-2" }));
    expect(r).toMatchObject({ severity: "unknown", count: 0, at: null, what: "No change without a known actor was found in the part of the feed that could be read" });
    expect(r?.detail).toContain("the feed returned its first");
  });

  it("empty with a partly read USER source: the same UNKNOWN row", () => {
    const r = rowOf(served([], { coverage: [cov("PARTIAL")] }));
    expect(r).toMatchObject({ severity: "unknown", count: 0, what: "No change without a known actor was found in the part of the feed that could be read" });
    expect(r?.detail).toContain("only partly read");
  });

  it("an older service with nothing left after the client filter and no cut: no row", () => {
    expect(rowOf({ next_cursor: "", coverage: [cov("OK")], events: [ev(1, "ops-07")] })).toBeUndefined();
  });
});
