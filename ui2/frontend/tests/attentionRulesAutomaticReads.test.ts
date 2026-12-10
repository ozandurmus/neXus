import { describe, expect, it } from "vitest";

import type { ChangeFeedPage, CpFailoverSummary, DeviceSummary, LifecycleFleet, OverviewView } from "../src/auth/adminApi";
import { buildAttention, RULES, type AttentionInputs, type SourceRead } from "../src/app-shell/Home/attentionRules";

/**
 * The scheduled reads row of the Home attention list (design note section 3, rule 24), read from the change feed's
 * `automatic_reads` block. Synthetic bodies; the time is passed in, never read from the clock.
 */
const NOW = new Date("2026-12-10T09:00:00Z");
const CONFIG_FEEDS = "configuration, all vendors; Cisco ASA and FortiGate policy follows it";
const POLICY_FEEDS = "policy, Check Point and Palo Alto: runs after each scheduled discovery";

const base: AttentionInputs = {
  now: NOW,
  overview: { generated_at: NOW.toISOString(), masked: true, estate: { devices: [], counts: {}, no_archive: 0, compliance_state: "OK", facts: {} },
    exceptions: { failed_jobs: { total: 0, rows: [], reasons: [] } } } as unknown as OverviewView,
  failover: { state: "ok", value: { devices: [] as DeviceSummary[], rows: [] as CpFailoverSummary[] } },
  lifecycle: { state: "ok", value: { as_of: NOW.toISOString(), devices: [], summary: {} } as LifecycleFleet },
  changes: { state: "ok", value: { events: [] } as unknown as ChangeFeedPage },
  controls: [],
};

const item = (family: "configuration_refresh" | "discovery_refresh", state: string, over: Record<string, unknown> = {}) => ({
  family,
  label: family === "configuration_refresh" ? "Configuration refresh" : "Discovery refresh",
  feeds: family === "configuration_refresh" ? CONFIG_FEEDS : POLICY_FEEDS,
  state, will_run: state === "ON", next_window_at: state === "ON" ? "2026-12-11T00:00+03:00" : null, ...over,
});
const block = (items: unknown[]) => ({ as_of: "2026-12-10T09:00:00Z", items, note: "A manual read is not predicted here." });
const feed = (automatic_reads: unknown): SourceRead<ChangeFeedPage> => ({ state: "ok", value: { events: [], automatic_reads } as unknown as ChangeFeedPage });
const result = (changes: SourceRead<ChangeFeedPage>, permissions?: readonly string[], entitled?: readonly string[]) =>
  buildAttention({ ...base, changes }, permissions, entitled);
const rows = (changes: SourceRead<ChangeFeedPage>) => result(changes).rows.filter((r) => r.key === "automatic-reads-off");

describe("scheduled reads row (rule 24)", () => {
  it("is a Review row naming one switched-off family by the server's label and what it feeds, with no time", () => {
    const [r, ...rest] = rows(feed(block([item("configuration_refresh", "OFF"), item("discovery_refresh", "ON")])));
    expect(rest).toEqual([]);
    expect(r.severity).toBe("serious");
    expect(r.module).toBe("policy");
    expect(r.rank).toBe(24);
    expect(r.what).toBe(`Scheduled reads are switched off: Configuration refresh (${CONFIG_FEEDS})`);
    expect(r.what).not.toContain("Discovery refresh");
    expect(r.count).toBe(1);
    expect(r.at).toBeNull();
    expect(r.detail).toContain("Configuration refresh: switched off: nothing is read on a schedule");
    expect(r.detail).toContain("nothing is pulled automatically for these until they are switched on; manual collection still works");
    expect(r.detail).toContain("as of 2026-12-10T09:00:00Z");
    expect(r.detail).not.toMatch(/next window|2026-12-11/);
    expect(r.href).toBe("?screen=changes&view=feed");
    expect(r.linkLabel).toBe("Open Changes");
    expect(RULES["automatic-reads-off"].rank).toBe(24);
  });

  it("names a LOCKED family as switched off by the deployment", () => {
    const [r] = rows(feed(block([item("configuration_refresh", "ON"), item("discovery_refresh", "LOCKED")])));
    expect(r.what).toBe(`Scheduled reads are switched off: Discovery refresh (${POLICY_FEEDS})`);
    expect(r.detail).toContain("Discovery refresh: switched off by the deployment: nothing is read on a schedule");
  });

  it("puts both families in one row, never two", () => {
    const found = rows(feed(block([item("configuration_refresh", "OFF"), item("discovery_refresh", "LOCKED")])));
    expect(found).toHaveLength(1);
    expect(found[0].what).toBe(`Scheduled reads are switched off: Configuration refresh (${CONFIG_FEEDS}); Discovery refresh (${POLICY_FEEDS})`);
    expect(found[0].count).toBe(2);
    expect(found[0].detail).toContain("Configuration refresh: switched off:");
    expect(found[0].detail).toContain("Discovery refresh: switched off by the deployment:");
  });

  it("gives no row when every family is on", () => {
    expect(rows(feed(block([item("configuration_refresh", "ON"), item("discovery_refresh", "ON")])))).toEqual([]);
  });

  it("gives no row when the block is absent or null", () => {
    expect(rows({ state: "ok", value: { events: [] } as unknown as ChangeFeedPage })).toEqual([]);
    expect(rows(feed(null))).toEqual([]);
    expect(rows(feed(undefined))).toEqual([]);
  });

  it("gives no row for zero items, and nothing that reads as all on", () => {
    const r = result(feed(block([])));
    expect(r.rows.filter((x) => x.key === "automatic-reads-off")).toEqual([]);
    expect(JSON.stringify(r.rows)).not.toMatch(/all on|are on|is on/i);
  });

  it("gives the UNKNOWN row when a family is UNKNOWN and none is off", () => {
    const [r, ...rest] = rows(feed(block([item("configuration_refresh", "ON"), item("discovery_refresh", "UNKNOWN", { will_run: null })])));
    expect(rest).toEqual([]);
    expect(r.severity).toBe("unknown");
    expect(r.what).toBe("The scheduled read switches could not be read");
    expect(r.rank).toBe(24);
  });

  it("gives one row with an 'and N unknown' tail for OFF plus UNKNOWN", () => {
    const found = rows(feed(block([item("configuration_refresh", "OFF"), item("discovery_refresh", "UNKNOWN", { will_run: null })])));
    expect(found).toHaveLength(1);
    expect(found[0].severity).toBe("serious");
    expect(found[0].what).toBe(`Scheduled reads are switched off: Configuration refresh (${CONFIG_FEEDS}) and 1 unknown`);
    expect(found[0].detail).toContain("1 scheduled read has a switch state that could not be read");
  });

  it("treats an unrecognised state word, a missing state and a non-object item as UNKNOWN", () => {
    for (const bad of [item("discovery_refresh", "PAUSED"), item("discovery_refresh", "on"), { family: "x" }, null, "OFF"]) {
      const [r, ...rest] = rows(feed(block([item("configuration_refresh", "ON"), bad])));
      expect(rest).toEqual([]);
      expect(r.severity).toBe("unknown");
      expect(r.what).toBe("The scheduled read switches could not be read");
    }
  });

  it("treats a block that is not an object with an items array as UNKNOWN, never all on", () => {
    for (const bad of ["on", [], { as_of: "2026-12-10T09:00:00Z" }, { items: "ON" }]) {
      const [r] = rows(feed(bad));
      expect(r.severity).toBe("unknown");
    }
  });

  it("leaves the failed change feed read as the one UNKNOWN changes row, with no rule 24 row", () => {
    const r = result({ state: "failed" });
    expect(r.rows.map((x) => x.key)).toEqual(["unknown-changes"]);
  });

  it("is not asked for or shown to a session without the Policy module", () => {
    const r = result(feed(block([item("configuration_refresh", "OFF")])), undefined, ["inventory", "operations"]);
    expect(r.rows.filter((x) => x.key === "automatic-reads-off")).toEqual([]);
  });

  it("shows the same row to a masked session: only the server's labels, no device names", () => {
    const masked = buildAttention({ ...base, overview: { ...base.overview, masked: true } as OverviewView,
      changes: feed(block([item("configuration_refresh", "OFF")])) }, undefined, ["policy"]);
    const r = masked.rows.find((x) => x.key === "automatic-reads-off");
    expect(r?.names).toEqual([]);
    expect(r?.what).toBe(`Scheduled reads are switched off: Configuration refresh (${CONFIG_FEEDS})`);
  });

  it("keeps rule 15 working beside it, from the same read", () => {
    const changes: SourceRead<ChangeFeedPage> = { state: "ok", value: {
      events: [{ kind: "USER", actor: null, time: "2026-12-10T08:00:00Z", device_name: "FW-TANGO-04", device_id: "dev-1" }],
      automatic_reads: block([item("discovery_refresh", "OFF")]) } as unknown as ChangeFeedPage };
    expect(result(changes).rows.map((x) => x.key).sort()).toEqual(["automatic-reads-off", "change-unknown-actor"]);
  });
});
