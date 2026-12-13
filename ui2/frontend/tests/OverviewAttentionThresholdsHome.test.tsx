import { render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { OverviewScreen } from "../src/app-shell/Home/OverviewScreen";
import type { OverviewView } from "../src/auth/adminApi";

/**
 * Home reads the attention thresholds once with the other sources: the list names devices by the numbers in force and prints
 * them; when the settings cannot be read the defaults apply and one muted line says so (never a silent default, never a failed Home).
 * The clock is pinned (Date only) so every fixture date is relative to a fixed now.
 */
const NOW = new Date("2026-12-08T09:00:00Z");
const ago = (d: number) => new Date(NOW.getTime() - d * 86_400_000).toISOString();
const iso = NOW.toISOString();

const ESTATE = {
  devices: [
    { device_id: "d1", hostname: "FW-TANGO-01", vendor: "check_point", model: null, condition: "clear", no_archive: false, critical_fail: 0, last_read_at: iso, backup_target: true, last_backup_at: ago(10) },
    { device_id: "d2", hostname: "FW-TANGO-02", vendor: "check_point", model: null, condition: "clear", no_archive: false, critical_fail: 0, last_read_at: iso, backup_target: true, last_backup_at: ago(20) },
  ],
  counts: { critical: 0, ageing: 0, partly_assessed: 0, not_assessed: 0, clear: 2 }, no_archive: 0, compliance_state: "OK",
  facts: { critical: { k: 0, n: 2 }, backups: { a: 2, b: 2 }, evidence: { r: 2, d: 2, never: 0 } },
};

const OVERVIEW = {
  generated_at: iso, masked: true,
  denominators: { active_devices: 2, gateways: 2, clusters: 0, backup_targets: 2 },
  evidence: { inventory: { at: iso, state: "OK" }, configuration: { at: iso, state: "OK" }, compliance: { at: iso, state: "OK" }, backup: { at: iso, state: "OK" }, jobs: { at: iso, state: "OK" }, platform_facts: { at: iso, state: "OK" } },
  attention: { failed_jobs_24h: { count: 0, terminal_24h: 0, state: "OK" }, stale_inventory: { count: 0, of: 2, state: "OK" }, cluster_diff: { count: 0, of: 0, unknown: 0, state: "OK" },
    config_changed: { count: 0, of: 2, state: "OK" }, backup_missing: { count: 0, of: 2, state: "OK" } },
  exceptions: { failed_jobs: { total: 0, rows: [], reasons: [] }, config_changes: { total: 0, rows: [] }, cluster_diff: { total: 0, unknown: 0, all_refs: [], rows: [] } },
  inventory_age: { lt24h: 2, h24_72: 0, gt72h: 0, never: 0, of: 2 },
  compliance: { state: "UNKNOWN", reason: "not_evaluated" },
  platform: { devices: 2, check_point: 2, palo_alto: 0, clusters: 0, hotfix_levels: [], evidence_at: iso },
  nexus: { completed_24h: 0, running: 0, oldest_running_submitted_at: null, last_inventory: {} },
  estate: ESTATE,
} as unknown as OverviewView;

const SETTINGS = (backup: number, license: number, changes: number) => ({
  backup_stale_days: backup, license_soon_days: license, change_window_days: changes,
  defaults: { backup_stale_days: 7, license_soon_days: 30, change_window_days: 7 },
  min: { backup_stale_days: 1, license_soon_days: 1, change_window_days: 1 }, max: { backup_stale_days: 90, license_soon_days: 59, change_window_days: 31 },
  updated_at: null, can_write: false,
});

const LIFECYCLE = { as_of: iso, summary: {}, devices: [{ device_id: "d1", hostname: "FW-TANGO-01", cluster_member_ref: null, vendor: "check_point", licenses: [{ label: "Threat Prevention", status: "DATED", days_remaining: 40, expiry: ago(-40) }] }] };
const CHANGES = { actor: "unknown", next_cursor: "", coverage: [{ source: "policy_rule_history", kind: "USER", state: "OK", note: "", events: 1 }], events: [{ key: "c1", kind: "USER", actor: null, device_name: "FW-TANGO-01", device_id: "d1", time: ago(2) }] };

let feedUrls: string[] = [];
function stub(settings: (() => Response) | null) {
  feedUrls = [];
  vi.stubGlobal("fetch", vi.fn().mockImplementation((input: RequestInfo | URL) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : (input as Request).url;
    if (url.startsWith("/api/v2/overview/attention-settings")) return Promise.resolve(settings ? settings() : new Response("{}", { status: 500 }));
    if (url.startsWith("/api/v2/changes/feed")) feedUrls.push(url);
    const payload = url.includes("/compliance/controls") ? { total_controls: 0, controls: [] }
      : url === "/devices" ? { devices: [] }
      : url.includes("/cp-failover/summary") ? []
      : url.startsWith("/api/v2/lifecycle") ? LIFECYCLE
      : url.startsWith("/api/v2/changes/feed") ? CHANGES
      : url.startsWith("/api/v2/zone-matrix/summary") ? { state: "NO_ACTIVE_VERSION", state_text: "none", headline: null, staleness_threshold: null, policies: [] }
      // The event feed (rule 23): nothing configured and nothing enrolled, so no row and no extra UNKNOWN row pushing the others behind "Show all".
      : url.startsWith("/api/v2/event-trigger/status") ? { sourceStatusAvailable: true, sources: [], sourcesMore: 0, receiver: { configured: { transport: null, port: null }, listening: false, problem: "NOT_CONFIGURED" } }
      : OVERVIEW;
    return Promise.resolve(new Response(JSON.stringify(payload), { status: 200 }));
  }));
}
const ok = (body: unknown) => () => new Response(JSON.stringify(body), { status: 200 });

beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(NOW); });
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });

describe("Home attention list with the stored thresholds", () => {
  it("names devices and prints the numbers of the stored settings, and asks the change feed for that window", async () => {
    stub(ok(SETTINGS(14, 45, 3)));
    render(<OverviewScreen />);
    const list = await screen.findByTestId("attention-list");
    // backups of 10 and 20 days: only the 20-day one is older than 14 days
    const backup = (await within(list).findByText("1 backup target's newest backup is older than 14 days")).closest("[data-attention]") as HTMLElement;
    expect(within(backup).getByText("FW-TANGO-02")).toBeInTheDocument();
    // a license ending in 40 days is "soon" at 45 days
    expect(await within(list).findByText("1 device has a license or subscription expiring within 45 days")).toBeInTheDocument();
    expect(await within(list).findByText("1 change in the last 3 days without a known actor")).toBeInTheDocument();
    expect(screen.queryByTestId("attention-default-thresholds")).toBeNull();
    const from = new URL(feedUrls[0], "http://localhost").searchParams.get("from");
    expect(from).toBe(new Date(NOW.getTime() - 3 * 86_400_000).toISOString());
    // the server is asked for exactly the unknown-actor changes the Timeline link lists
    const query = new URL(feedUrls[0], "http://localhost").searchParams;
    expect(query.get("actor")).toBe("unknown");
    expect(query.get("kinds")).toBe("USER");
  });

  it("with the default numbers both devices are old and the license is in the watch band, as before", async () => {
    stub(ok(SETTINGS(7, 30, 7)));
    render(<OverviewScreen />);
    const list = await screen.findByTestId("attention-list");
    expect(await within(list).findByText("2 backup targets' newest backups are older than 7 days")).toBeInTheDocument();
    expect(await within(list).findByText("1 device has a license or subscription expiring in 31–60 days")).toBeInTheDocument();
    expect(await within(list).findByText("1 change in the last 7 days without a known actor")).toBeInTheDocument();
    expect(screen.queryByTestId("attention-default-thresholds")).toBeNull();
    expect(new URL(feedUrls[0], "http://localhost").searchParams.get("from")).toBe(new Date(NOW.getTime() - 7 * 86_400_000).toISOString());
  });

  it.each([
    ["a failed read", () => null],
    ["a refused read", () => ({ ok: false })],
    ["an answer with a number out of range", () => ({ settings: SETTINGS(14, 60, 3) })],
  ])("uses the defaults and says so in one muted line after %s", async (_name, kind) => {
    const k = kind() as null | { ok?: boolean; settings?: unknown };
    stub(k === null ? null : k.settings ? ok(k.settings) : () => new Response("{}", { status: 403 }));
    render(<OverviewScreen />);
    const list = await screen.findByTestId("attention-list");
    expect(await within(list).findByText("2 backup targets' newest backups are older than 7 days")).toBeInTheDocument();
    const line = await within(list).findByTestId("attention-default-thresholds");
    expect(line).toHaveTextContent("default thresholds in use");
    expect(new URL(feedUrls[0], "http://localhost").searchParams.get("from")).toBe(new Date(NOW.getTime() - 7 * 86_400_000).toISOString());
  });
});
