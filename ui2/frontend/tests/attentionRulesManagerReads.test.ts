import { describe, expect, it } from "vitest";

import type { ChangeFeedPage, CpFailoverSummary, DeviceSummary, LifecycleFleet, OverviewView } from "../src/auth/adminApi";
import { buildAttention, type AttentionInputs, type SourceRead } from "../src/app-shell/Home/attentionRules";

/** A manager that is old only because its reads are paused (V458) says so instead of raising an age row. */
const NOW = new Date("2026-11-13T09:00:00Z");
const ago = (h: number) => new Date(NOW.getTime() - h * 3_600_000).toISOString();

type EstateDevice = NonNullable<NonNullable<OverviewView["estate"]>["devices"]>[number];
const manager = (extra: Partial<EstateDevice>): EstateDevice => ({
  device_id: "m1", hostname: "FW-TANGO-04", vendor: "check_point", model: null, condition: "clear", no_archive: false,
  critical_fail: 0, last_read_at: ago(1), backup_target: true, last_backup_at: ago(10), ...extra,
});

function inputs(device: EstateDevice): AttentionInputs {
  const overview = { generated_at: NOW.toISOString(), masked: true, evidence: {}, attention: {}, exceptions: {}, inventory_age: {},
    compliance: { state: "OK" }, platform: {}, nexus: {}, estate: { devices: [device], compliance_state: "OK" } } as unknown as OverviewView;
  const failover: SourceRead<{ devices: DeviceSummary[]; rows: CpFailoverSummary[] }> = { state: "ok", value: { devices: [], rows: [] } };
  const lifecycle: SourceRead<LifecycleFleet> = { state: "ok", value: { as_of: NOW.toISOString(), devices: [], summary: {} } };
  const changes = { state: "ok", value: { events: [] } as unknown as ChangeFeedPage } as SourceRead<ChangeFeedPage>;
  return { now: NOW, overview, failover, lifecycle, changes, controls: [] };
}
const build = (extra: Partial<EstateDevice>) => buildAttention(inputs(manager(extra)), undefined);
const keys = (extra: Partial<EstateDevice>) => build(extra).rows.map((r) => r.key);

describe("attention rules: paused manager reads", () => {
  it("raises no age row for evidence that was fresh when the reads were paused, and says why", () => {
    const result = build({ reads_paused_at: ago(100), last_read_at: ago(101), last_backup_at: ago(200) });
    expect(result.rows.map((r) => r.key)).not.toContain("not-read");
    expect(result.rows.map((r) => r.key)).not.toContain("backup-stale");
    expect(result.sources.find((s) => s.key === "overview")?.note).toContain("reads are paused");
  });

  it("says the same for the 24 to 72 hour band", () => {
    expect(keys({ reads_paused_at: ago(40), last_read_at: ago(41) })).not.toContain("read-ageing");
    expect(keys({ reads_paused_at: null, last_read_at: ago(41) })).toContain("read-ageing");
  });

  it("keeps the warning for evidence that was already old, or never read, when paused", () => {
    expect(keys({ reads_paused_at: ago(2), last_read_at: ago(100) })).toContain("not-read");
    expect(keys({ reads_paused_at: ago(2), last_read_at: null })).toContain("not-read");
    expect(keys({ reads_paused_at: ago(2), last_backup_at: ago(400) })).toContain("backup-stale");
    expect(build({ reads_paused_at: ago(2) }).sources.find((s) => s.key === "overview")?.note).toBeUndefined();
  });
});
