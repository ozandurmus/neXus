import { render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import { m3Theme } from "../src/theme/m3Theme";
import { STATUS } from "../src/ui-kit/Charts";
import { EstateDetails, FRESHNESS_DONUT_COLOR, runningJobsSummary } from "../src/app-shell/Home/OverviewScreen";
import { CATEGORICAL_SERIES, RankedBars, majorVersionVerdict, reportedVersionVerdict } from "../src/app-shell/Home/RankedBars";
import { InventoryScreen, deviceListCaption } from "../src/product-modules/inventory/InventoryScreen";
import type { DeviceSummary, OverviewView } from "../src/auth/adminApi";

/**
 * UI review 2026-12-07, Lane J (Devices fleet panel layout):
 * - Freshness card full width & balanced with Collection activity; donut uses neutral/warn colours (no green/red)
 * - Non-semantic categorical palette for software/hardware ranked bars (no amber/orange-red/status-green)
 * - "Other vendors · version as reported" laid out in a 2-column grid with bounded label column
 * - Plain verdict wording (never "All K" when other devices report no version) and clean running-jobs wording
 * - Policy installed metadata structured as label-value facts rather than mono timestamps inside running prose
 * - Device list caption counts evidenced devices and calls out stale (>72 h) / ageing reads instead of "Live"
 * - Compact Devices header toolbar (outlined secondary actions, single primary fill) and SelectField filters
 */
const NOW = new Date("2026-12-07T12:00:00Z");
const hoursAgo = (h: number) => new Date(NOW.getTime() - h * 3_600_000).toISOString();
const json = (body: unknown, status = 200) => Promise.resolve(new Response(JSON.stringify(body), { status }));
const mount = (node: React.ReactElement) => render(<ThemeProvider theme={m3Theme}>{node}</ThemeProvider>);
beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(NOW); });
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); window.history.replaceState(null, "", "/"); });

function rgbHue(hex: string): number {
  const r = parseInt(hex.slice(1, 3), 16) / 255;
  const g = parseInt(hex.slice(3, 5), 16) / 255;
  const b = parseInt(hex.slice(5, 7), 16) / 255;
  const max = Math.max(r, g, b);
  const min = Math.min(r, g, b);
  if (max === min) return -1;
  const d = max - min;
  let h = max === r ? ((g - b) / d + (g < b ? 6 : 0)) : max === g ? ((b - r) / d + 2) : ((r - g) / d + 4);
  h *= 60;
  return h;
}

function sampleOverview(over: Partial<OverviewView> = {}): OverviewView {
  return {
    generated_at: NOW.toISOString(),
    masked: true,
    denominators: { active_devices: 136, gateways: 134, clusters: 40, backup_targets: 130 },
    evidence: {
      inventory: { at: NOW.toISOString(), state: "OK" },
      configuration: { at: NOW.toISOString(), state: "OK" },
      compliance: { at: null, state: "UNKNOWN" },
      backup: { at: NOW.toISOString(), state: "OK" },
      jobs: { at: NOW.toISOString(), state: "OK" },
      platform_facts: { at: NOW.toISOString(), state: "OK" },
    },
    attention: {
      failed_jobs_24h: { count: 0, terminal_24h: 100, state: "OK" },
      stale_inventory: { count: 2, of: 136, state: "OK" },
      cluster_diff: { count: 0, of: 40, unknown: 0, state: "OK" },
      config_changed: { count: 0, of: 136, state: "OK" },
      backup_missing: { count: 0, of: 130, state: "OK" },
    },
    exceptions: {
      failed_jobs: { total: 0, rows: [], reasons: [] },
      config_changes: { total: 0, rows: [] },
      cluster_diff: { total: 0, unknown: 0, all_refs: [], rows: [] },
    },
    inventory_age: { lt24h: 130, h24_72: 4, gt72h: 2, never: 0, of: 136 },
    compliance: { state: "UNKNOWN", reason: "not_evaluated" },
    platform: {
      devices: 136,
      check_point: 63,
      palo_alto: 40,
      clusters: 40,
      evidence_at: NOW.toISOString(),
      hotfix_levels: [],
      versions: {
        check_point: {
          major: [{ label: "R81.20", count: 50 }, { label: "R81.10", count: 10 }, { label: "Gaia Embedded", count: 3 }],
          minor: [{ label: "R81.20 Jumbo Take 119", count: 50 }],
          model: [{ label: "Check Point 6600", count: 63 }],
        },
        palo_alto: {
          major: [{ label: "11.1", count: 40 }],
          minor: [{ label: "11.1.10", count: 40 }],
          model: [{ label: "PA-5440", count: 40 }],
        },
      },
    },
    policy_install: {
      state: "OK",
      of: 105,
      today: 12,
      yesterday: 20,
      days_2_7: 60,
      older: 10,
      unknown: 3,
      oldest_at: "2026-11-28T06:00:00Z",
      newest_at: "2026-12-07T08:00:00Z",
      last_read_at: NOW.toISOString(),
    },
    nexus: {
      completed_24h: 1424,
      running: 8,
      oldest_running_submitted_at: null,
      last_inventory: { check_point: hoursAgo(2), palo_alto: hoursAgo(3) },
    },
    ...over,
  };
}

describe("Lane J: freshness card, categorical palette, Other vendors alignment, wording", () => {
  it("renders Data freshness per device full-width with Collection activity and never uses green or red for freshness slices", () => {
    expect(FRESHNESS_DONUT_COLOR.fresh).not.toBe(STATUS.good);
    expect(FRESHNESS_DONUT_COLOR.stale).not.toBe(STATUS.critical);
    const staleHue = rgbHue(FRESHNESS_DONUT_COLOR.stale);
    expect(staleHue).toBeGreaterThanOrEqual(25);
    expect(staleHue).toBeLessThanOrEqual(55); // amber warn, never fault red

    mount(<EstateDetails data={sampleOverview()} onDevicesScreen />);
    const card = screen.getByTestId("freshness-card");
    // Full-width card sits directly inside EstateDetails stack (no orphaned 2-col half-empty grid wrapper).
    expect(card.parentElement?.style.gridTemplateColumns ?? "").toBe("");
    const activity = within(card).getByTestId("collection-activity");
    expect(activity.textContent).toContain("Completed (24 h)1,424");
    expect(activity.textContent).toContain("Running now8 · oldest start UNKNOWN");
    expect(activity.textContent).not.toContain("oldest running none");
    expect(within(card).getByRole("link", { name: /jobs/ })).toHaveAttribute("href", "?screen=operations&tab=jobs");
  });

  it("formats runningJobsSummary cleanly across unknown, zero, known-start and unknown-start cases", () => {
    expect(runningJobsSummary(undefined, null)).toBe("UNKNOWN");
    expect(runningJobsSummary(0, null)).toBe("0");
    expect(runningJobsSummary(8, null)).toBe("8 · oldest start UNKNOWN");
    expect(runningJobsSummary(2, new Date(Date.now() - 120_000).toISOString())).toMatch(/^2 · oldest started /);
  });

  it("uses a non-semantic categorical palette with no red, orange-red, amber or status-green hues", () => {
    for (const hex of CATEGORICAL_SERIES) {
      const hue = rgbHue(hex);
      // Outside red/orange-red/amber (0..75 and 335..360) and outside status-green (90..155)
      expect(hue < 75 || hue > 335, `${hex} hue=${hue}`).toBe(false);
      expect(hue >= 90 && hue <= 155, `${hex} hue=${hue}`).toBe(false);
    }
    const { container } = mount(
      <RankedBars title="Major version" rows={[
        { display: "R81.20", count: 50, kind: "named" },
        { display: "R81.10", count: 10, kind: "named" },
      ]} />,
    );
    const bars = [...container.querySelectorAll("[data-bar-fill]")].map((el) => (el as HTMLElement).style.background);
    expect(bars).toHaveLength(2);
    expect(bars[0]).not.toContain("eb6834");
    expect(bars[1]).not.toContain("eb6834");
  });

  it("lays out Other vendors in a two-column grid and never writes 'All 4' under '5 devices'", () => {
    const fleet: DeviceSummary[] = [
      ...Array.from({ length: 4 }, (_, i) => ({
        device_id: `rdw-${i}`, vendor_hint: "radware", enrollment_state: "ENROLLED", hostname: `DEV-ECHO-0${i + 1}`,
        model: "DefensePro", software_version: "8.32", ha_role: null, cluster_member_ref: null, role: "appliance",
      })),
      { device_id: "rdw-5", vendor_hint: "radware", enrollment_state: "ENROLLED", hostname: "DEV-ECHO-05",
        model: "DefensePro", software_version: null, ha_role: null, cluster_member_ref: null, role: "appliance" },
      { device_id: "fgt-1", vendor_hint: "fortinet", enrollment_state: "ENROLLED", hostname: "FW-JULIET-01",
        model: "FortiGate-100F", software_version: "v7.4.12", ha_role: null, cluster_member_ref: null, role: "gateway" },
    ];
    mount(<EstateDetails data={sampleOverview()} onDevicesScreen fleet={fleet} />);
    const grid = screen.getByTestId("reported-versions-grid");
    expect(within(grid).getByText("Radware · 5 devices")).toBeInTheDocument();
    expect(within(grid).getByText("4 of 5 devices report one version: 8.32; 1 device reports no version")).toBeInTheDocument();
    expect(grid.textContent).not.toContain("All 4 devices");
    expect(reportedVersionVerdict([{ label: "8.32", count: 1 }, { label: null, count: 1 }]))
      .toBe("1 of 2 devices reports one version: 8.32; 1 device reports no version");
    expect(majorVersionVerdict("check_point", [{ label: "R81.20", count: 50 }, { label: "R81.10", count: 10 }, { label: "Gaia Embedded", count: 3 }]))
      .toBe("63 devices across 3 major versions; oldest UNKNOWN");
  });

  it("renders Policy installed metadata as structured label-value facts without mixing mono stamps into a prose sentence", () => {
    mount(<EstateDetails data={sampleOverview()} onDevicesScreen />);
    const meta = screen.getByTestId("policy-install-meta");
    expect(within(meta).getByText("Gateways")).toBeInTheDocument();
    expect(within(meta).getByText("105")).toBeInTheDocument();
    expect(within(meta).getByText("Oldest install")).toBeInTheDocument();
    expect(within(meta).getByText("Newest install")).toBeInTheDocument();
    expect(meta.textContent).not.toContain("gateways · oldest install");
  });
});

describe("Lane J: Devices list caption, compact header toolbar, and SelectField filters", () => {
  const dev = (id: string, collectedAt: string | null): DeviceSummary => ({
    device_id: id,
    vendor_hint: "check_point",
    enrollment_state: "ENROLLED",
    hostname: `FW-TANGO-${id}`,
    model: "Quantum 6600",
    software_version: "R81.20",
    ha_role: null,
    cluster_member_ref: null,
    ip_addresses: "192.0.2.10",
    inventory_collected_at: collectedAt,
  });

  it("reports evidenced devices and stale/ageing counts plainly instead of calling stale devices Live", () => {
    const nowMs = NOW.getTime();
    const fresh = [dev("01", hoursAgo(2)), dev("02", hoursAgo(5))];
    expect(deviceListCaption(fresh, nowMs)).toBe("2 devices · 2 with evidence");
    expect(deviceListCaption([...fresh, dev("03", hoursAgo(80)), dev("04", hoursAgo(96))], nowMs))
      .toBe("4 devices · 4 with evidence · 2 over 72 h");
    expect(deviceListCaption([...fresh, dev("05", hoursAgo(36))], nowMs))
      .toBe("3 devices · 3 with evidence · 1 aged 24–72 h");
    expect(deviceListCaption(fresh, nowMs)).not.toContain("Live");
  });

  it("renders compact header actions, honest list caption, and MUI SelectField filters (no raw <select>)", async () => {
    const devices = [dev("01", hoursAgo(2)), dev("02", hoursAgo(80))];
    vi.stubGlobal("fetch", vi.fn((url: string) => url === "/devices"
      ? json({ devices })
      : url === "/api/v2/overview" ? json(sampleOverview()) : json({ error: "NOT_FOUND" }, 404)));
    const { container } = mount(<InventoryScreen />);
    const caption = await screen.findByTestId("device-list-caption");
    expect(caption.textContent).toBe("2 devices · 2 with evidence · 1 over 72 h");
    expect(screen.getByTestId("devices-header-actions")).toBeInTheDocument();
    // Filters use SelectField comboboxes, not raw native <select> elements.
    expect(container.querySelectorAll("select")).toHaveLength(0);
    expect(screen.getByRole("combobox", { name: "Vendor" })).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "Scope" })).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "State" })).toBeInTheDocument();
  });
});
