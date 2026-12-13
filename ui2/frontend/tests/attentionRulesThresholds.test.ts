import { describe, expect, it } from "vitest";

import type { ChangeFeedPage, CpFailoverSummary, DeviceSummary, LifecycleDevice, LifecycleFleet, OverviewView } from "../src/auth/adminApi";
import {
  buildAttention, DEFAULT_ATTENTION_THRESHOLDS, licenseState, thresholdsOf,
  type AttentionInputs, type AttentionRow, type AttentionThresholds, type SourceRead,
} from "../src/app-shell/Home/attentionRules";

/** The thresholds of the Home attention list are operator settings: default numbers reproduce the old constants, other numbers move rows, counts and sentences. */
const NOW = new Date("2026-12-08T09:00:00Z");
const ago = (h: number) => new Date(NOW.getTime() - h * 3_600_000).toISOString();
const days = (d: number) => ago(d * 24);

type EstateDevice = NonNullable<NonNullable<OverviewView["estate"]>["devices"]>[number];
const dev = (n: number, extra: Partial<EstateDevice> = {}): EstateDevice => ({
  device_id: `d${n}`, hostname: `FW-TANGO-${String(n).padStart(2, "0")}`, vendor: "check_point", model: null, condition: "clear",
  no_archive: false, critical_fail: 0, last_read_at: ago(1), backup_target: true, last_backup_at: ago(1), ...extra,
});

function overview(devices: EstateDevice[]): OverviewView {
  return {
    generated_at: NOW.toISOString(), masked: true,
    denominators: { active_devices: devices.length, gateways: devices.length, clusters: 0, backup_targets: devices.length },
    evidence: { inventory: { at: ago(1), state: "OK" }, configuration: { at: ago(1), state: "OK" }, compliance: { at: ago(2), state: "OK" },
      backup: { at: ago(3), state: "OK" }, jobs: { at: ago(1), state: "OK" }, platform_facts: { at: ago(1), state: "OK" } },
    attention: { failed_jobs_24h: { count: 0, terminal_24h: 0, state: "OK" }, stale_inventory: { count: 0, state: "OK" },
      cluster_diff: { count: 0, state: "OK" }, config_changed: { count: 0, state: "OK" }, backup_missing: { count: 0, state: "OK" } },
    exceptions: { failed_jobs: { total: 0, rows: [], reasons: [] }, config_changes: { total: 0, rows: [] }, cluster_diff: { total: 0, unknown: 0, all_refs: [], rows: [] } },
    inventory_age: { lt24h: devices.length, h24_72: 0, gt72h: 0, never: 0, of: devices.length },
    compliance: { state: "OK" },
    platform: { devices: devices.length, clusters: 0, evidence_at: ago(1) },
    nexus: {},
    estate: { devices, counts: { critical: 0, ageing: 0, partly_assessed: 0, not_assessed: 0, clear: devices.length }, no_archive: 0, compliance_state: "OK",
      facts: { critical: { k: 0, n: devices.length }, backups: { a: devices.length, b: devices.length }, evidence: { r: devices.length, d: devices.length, never: 0 } } },
  } as OverviewView;
}

const life = (n: number, daysRemaining: number | null, extra: Partial<LifecycleDevice> = {}): LifecycleDevice => ({
  device_id: `d${n}`, hostname: `FW-TANGO-${String(n).padStart(2, "0")}`, cluster_member_ref: null, vendor: "check_point", model: null,
  software_version: "R81.20", hardware: {} as LifecycleDevice["hardware"], software: {} as LifecycleDevice["software"], status: "OK", risk: "LOW",
  support_days: null, next_milestone: null, nearest_license: null, license_status: "OK", support_contract_status: "OK",
  licenses: daysRemaining === null ? [] : [{ label: "Threat Prevention", status: "DATED", days_remaining: daysRemaining, expiry: days(-daysRemaining) }], ...extra,
});

const lifecycle = (devices: LifecycleDevice[]): SourceRead<LifecycleFleet> => ({ state: "ok", value: { as_of: NOW.toISOString(), devices, summary: {} } });
const changeEvent = (n: number, daysAgo: number) => ({ key: `c${n}`, kind: "USER", actor: null, device_name: `FW-TANGO-${String(n).padStart(2, "0")}`, device_id: `d${n}`, time: days(daysAgo) });

function inputs(devices: EstateDevice[], life_: LifecycleDevice[], changes: ReturnType<typeof changeEvent>[], thresholds?: AttentionThresholds): AttentionInputs {
  return {
    now: NOW, overview: overview(devices), thresholds,
    failover: { state: "ok", value: { devices: [] as DeviceSummary[], rows: [] as CpFailoverSummary[] } },
    lifecycle: lifecycle(life_), changes: { state: "ok", value: { events: changes, actor: "unknown", next_cursor: "", coverage: [] } as unknown as ChangeFeedPage }, controls: [],
  };
}
const find = (rows: readonly AttentionRow[], key: string) => rows.find((r) => r.key === key);

// d1: 6 days old, d2: 9, d3: 13, d4: 15 (backups); licenses end in 5 / 20 / 35 / 50 / 70 days; changes 1, 2, 4, 6 days ago.
const DEVICES = [dev(1, { last_backup_at: days(6) }), dev(2, { last_backup_at: days(9) }), dev(3, { last_backup_at: days(13) }), dev(4, { last_backup_at: days(15) })];
const LIFE = [life(1, 5), life(2, 20), life(3, 35), life(4, 50), life(5, 70)];
const CHANGES = [changeEvent(1, 1), changeEvent(2, 2), changeEvent(3, 4), changeEvent(4, 6)];

describe("attention thresholds: the defaults are today's numbers", () => {
  it("exports 7 / 30 / 7 and an absent thresholds input behaves exactly like the defaults", () => {
    expect(DEFAULT_ATTENTION_THRESHOLDS).toEqual({ backupStaleDays: 7, licenseSoonDays: 30, changeWindowDays: 7 });
    const without = buildAttention(inputs(DEVICES, LIFE, CHANGES), undefined);
    const withDefaults = buildAttention(inputs(DEVICES, LIFE, CHANGES, DEFAULT_ATTENTION_THRESHOLDS), undefined);
    expect(withDefaults).toEqual(without);
  });

  it("default sentences and rows (7 days, 30 days, 31 to 60 days, 7 days)", () => {
    const rows = buildAttention(inputs(DEVICES, LIFE, CHANGES), undefined).rows;
    expect(find(rows, "backup-stale")).toMatchObject({ count: 3, what: "3 backup targets' newest backups are older than 7 days", names: ["FW-TANGO-04", "FW-TANGO-03", "FW-TANGO-02"] });
    expect(find(rows, "license-30")).toMatchObject({ count: 2, what: "2 devices have a license or subscription expiring within 30 days", names: ["FW-TANGO-01", "FW-TANGO-02"] });
    expect(find(rows, "license-60")).toMatchObject({ count: 2, what: "2 devices have a license or subscription expiring in 31–60 days", names: ["FW-TANGO-03", "FW-TANGO-04"] });
    expect(find(rows, "change-unknown-actor")).toMatchObject({ count: 4, what: "4 changes in the last 7 days without a known actor" });
  });

  it("boundaries are inclusive exactly as before: older than N days, within N days", () => {
    const edge = [dev(1, { last_backup_at: days(7) }), dev(2, { last_backup_at: ago(7 * 24 + 1) })];
    expect(find(buildAttention(inputs(edge, [], []), undefined).rows, "backup-stale")?.names).toEqual(["FW-TANGO-02"]);
    expect(licenseState(life(1, 30))?.state).toBe("soon");
    expect(licenseState(life(1, 31))?.state).toBe("watch");
    expect(licenseState(life(1, 60))?.state).toBe("watch");
    expect(licenseState(life(1, 61))).toBeNull();
  });
});

describe("attention thresholds: operator numbers move rows, counts and sentences", () => {
  const T: AttentionThresholds = { backupStaleDays: 14, licenseSoonDays: 45, changeWindowDays: 3 };

  it("backup_stale_days=14 lists only the targets older than 14 days and prints 14", () => {
    const row = find(buildAttention(inputs(DEVICES, LIFE, CHANGES, T), undefined).rows, "backup-stale");
    expect(row).toMatchObject({ count: 1, what: "1 backup target's newest backup is older than 14 days", names: ["FW-TANGO-04"] });
    expect(find(buildAttention(inputs([dev(1, { last_backup_at: days(14) })], [], [], T), undefined).rows, "backup-stale")).toBeUndefined();
  });

  it("license_soon_days=45 moves the soon band to 45 days and the watch band to 46 to 60 days", () => {
    const rows = buildAttention(inputs(DEVICES, LIFE, CHANGES, T), undefined).rows;
    expect(find(rows, "license-30")).toMatchObject({ count: 3, key: "license-30", what: "3 devices have a license or subscription expiring within 45 days", names: ["FW-TANGO-01", "FW-TANGO-02", "FW-TANGO-03"] });
    expect(find(rows, "license-60")).toMatchObject({ count: 1, what: "1 device has a license or subscription expiring in 46–60 days", names: ["FW-TANGO-04"] });
    expect(licenseState(life(1, 45), T)?.state).toBe("soon");
    expect(licenseState(life(1, 46), T)?.state).toBe("watch");
    expect(licenseState(life(1, 60), T)?.state).toBe("watch");
    expect(licenseState(life(1, 61), T)).toBeNull();
  });

  it("license_soon_days=59 leaves a one-day watch band; the upper edge stays the Lifecycle 60 days", () => {
    const top: AttentionThresholds = { ...DEFAULT_ATTENTION_THRESHOLDS, licenseSoonDays: 59 };
    expect(licenseState(life(1, 59), top)?.state).toBe("soon");
    expect(licenseState(life(1, 60), top)?.state).toBe("watch");
    expect(find(buildAttention(inputs([dev(1)], [life(1, 60)], [], top), undefined).rows, "license-60")?.what)
      .toBe("1 device has a license or subscription expiring in 60 days");
  });

  it("change_window_days=3 words the change row with 3 days (the feed is asked for that window)", () => {
    const row = find(buildAttention(inputs(DEVICES, LIFE, CHANGES, T), undefined).rows, "change-unknown-actor");
    expect(row?.what).toBe("4 changes in the last 3 days without a known actor");
    expect(find(buildAttention(inputs(DEVICES, LIFE, CHANGES, { ...T, changeWindowDays: 1 }), undefined).rows, "change-unknown-actor")?.what)
      .toBe("4 changes in the last 1 day without a known actor");
  });

  it("a rule that throws prints the number in force in its could-not-be-evaluated row", () => {
    const broken = inputs(DEVICES, LIFE, [], T);
    const direct = buildAttention({ ...broken, lifecycle: { state: "ok", value: { as_of: NOW.toISOString(), devices: null, summary: {} } as unknown as LifecycleFleet } }, undefined).rows;
    const text = direct.map((r) => r.what).join("|");
    expect(text).toContain("licenses expiring within 45 days");
    expect(text).toContain("licenses expiring in 46–60 days");
  });
});

describe("attention thresholds: reading the settings answer", () => {
  it("takes the three numbers of a whole answer", () => {
    expect(thresholdsOf({ backup_stale_days: 14, license_soon_days: 45, change_window_days: 3, can_write: true }))
      .toEqual({ backupStaleDays: 14, licenseSoonDays: 45, changeWindowDays: 3 });
  });

  it.each([
    null, undefined, {}, { backup_stale_days: 14, license_soon_days: 45 },
    { backup_stale_days: 0, license_soon_days: 45, change_window_days: 3 }, { backup_stale_days: 91, license_soon_days: 45, change_window_days: 3 },
    { backup_stale_days: 14, license_soon_days: 60, change_window_days: 3 }, { backup_stale_days: 14, license_soon_days: 45, change_window_days: 32 },
    { backup_stale_days: "14", license_soon_days: 45, change_window_days: 3 }, { backup_stale_days: 14.5, license_soon_days: 45, change_window_days: 3 },
  ])("returns null (defaults, never a mix) for %j", (answer) => {
    expect(thresholdsOf(answer)).toBeNull();
  });
});
