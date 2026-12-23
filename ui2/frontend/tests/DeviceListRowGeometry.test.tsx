import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import { m3Theme } from "../src/theme/m3Theme";
import type { DeviceSummary, LogFindingChipData } from "../src/auth/adminApi";
import { DeviceList } from "../src/product-modules/inventory/InventoryScreen";

/**
 * Device list rows fit their content and keep one hint at a time (PO 2026-12-23). jsdom has no layout, so these tests
 * hold the style contract that makes a row grow with its content; the pixel measurement is the e2e geometry check in
 * e2e/key-views.spec.ts. Synthetic names only.
 */
afterEach(() => { vi.unstubAllGlobals(); });

const LONG = "FW-TANGO-04-WITH-A-VERY-LONG-SYNTHETIC-NAME-THAT-CANNOT-FIT-ONE-LINE";
const dev = (id: string, hostname: string, extra: Partial<DeviceSummary> = {}): DeviceSummary => ({
  device_id: id, hostname, vendor_hint: "check_point", role: "gateway", enrollment_state: "ENROLLED",
  cluster_member_ref: null, virtual_systems: null, model: "Quantum 6600", software_version: "R81.20", ha_role: null, ...extra,
} as unknown as DeviceSummary);
const devices = [
  dev("m1", `${LONG}-M1`, { cluster_member_ref: `CLS-${LONG}`, ha_role: "ACTIVE", latest_job_state: "EXECUTING", latest_job_type: "INVENTORY" }),
  dev("m2", "FW-ROMEO-01-M2", { cluster_member_ref: `CLS-${LONG}`, ha_role: "STANDBY" }),
  dev("v1", "FW-BRAVO-01-M1", { cluster_member_ref: "CLS-BRAVO-01", virtual_systems: "VS-BRAVO-01-01, VS-BRAVO-01-02" }),
  dev("solo", "FW-JULIET-06", { vendor_hint: "cisco_asa" }),
  dev("vsx", "FW-KILO-05", { vendor_hint: "palo_alto", virtual_systems: "VSYS-KILO-05-01" }),
];
const chip = (id: string): LogFindingChipData => ({
  device_id: id, state: "UNKNOWN", severity: null, count: 0, text: "UNKNOWN: windows not collected",
  coverage: { windows_evaluated: 29, windows_total: 176, by_state: { GAP: 147 }, counts: "recorded windows" },
} as unknown as LogFindingChipData);
const logChips = new Map(["m1", "solo", "mds"].map((id) => [id, chip(id)]));
const props = { selectedDeviceId: null, selectedClusterRef: null, onSelectDevice: vi.fn(), onSelectCluster: vi.fn(), logChips };
const mount = (node: React.ReactElement) => render(<ThemeProvider theme={m3Theme}>{node}</ThemeProvider>);
const rows = (kind: string) => [...document.querySelectorAll<HTMLElement>(`[data-row="${kind}"]`)];

/** A row that can grow: a floor, never a fixed or capped height, and nothing clipped away. */
function expectGrows(row: HTMLElement) {
  const style = getComputedStyle(row);
  expect(style.minHeight).toBe("44px");
  expect(style.height).toBe("");
  expect(style.maxHeight).toBe("");
  expect(style.overflow).not.toBe("hidden");
}

/**
 * Whatever is cut with an ellipsis says itself in full in its own title. MUI's chip label carries the ellipsis style by
 * default; the list's chips hold a count or a short word beside a name that takes only the space left, so they are out.
 */
function expectCutTextTitled(root: HTMLElement) {
  const cut = [...root.querySelectorAll<HTMLElement>("*:not(.MuiChip-label)")].filter((el) => getComputedStyle(el).textOverflow === "ellipsis");
  expect(cut.length).toBeGreaterThan(0);
  for (const el of cut) expect(el.getAttribute("title"), el.textContent ?? "").toBeTruthy();
}

function openEverything() {
  fireEvent.click(screen.getByTitle("Expand members"));
  const rowOf = (name: string, kind: string) => screen.getByText(name).closest<HTMLElement>(`[data-row="${kind}"]`)!;
  fireEvent.click(within(rowOf("CLS-BRAVO-01", "cluster")).getByTitle("Expand virtual systems"));
  fireEvent.click(within(rowOf("FW-KILO-05", "device")).getByTitle("Expand virtual systems"));
}

describe("Device list row geometry", () => {
  it("lets every cluster, member and standalone row grow with its content", () => {
    const { container } = mount(<DeviceList devices={devices} {...props} />);
    openEverything();
    expect(rows("cluster")).toHaveLength(2);
    expect(rows("device")).toHaveLength(4); // two members, one standalone, one with virtual systems
    for (const row of [...rows("cluster"), ...rows("device")]) expectGrows(row);
    expect(screen.getByText("VS-BRAVO-01-02")).toHaveAttribute("title", "VS-BRAVO-01-02");
    expect(screen.getByText("VSYS-KILO-05-01")).toHaveAttribute("title", "VSYS-KILO-05-01");
    expect(screen.getAllByTestId("log-finding-chip-caption")[0].textContent).toContain("29 of 176 windows evaluated");
    expectCutTextTitled(container);
  });

  it("wraps a cluster row's chips and keeps the members chip and the arrow outside any cut", () => {
    mount(<DeviceList devices={devices} {...props} />);
    for (const row of rows("cluster")) {
      const chips = row.querySelector<HTMLElement>("[data-row-chips]")!;
      expect(getComputedStyle(chips).flexWrap).toBe("wrap");
      expect(getComputedStyle(chips).flexShrink).not.toBe("0");
      expect(chips.querySelector('[data-testid="tree-child-count"]')).not.toBeNull();
      const arrow = row.lastElementChild as HTMLElement;
      expect(arrow).toHaveAttribute("aria-expanded");
      expect(arrow).toHaveAttribute("tabindex", "0");
      expect(arrow).toHaveStyle({ flex: "none" });
      expect(chips.contains(arrow)).toBe(false);
    }
  });

  it("opens the members from the keyboard and scrolls to the open device", async () => {
    const scrollIntoView = vi.fn();
    Element.prototype.scrollIntoView = scrollIntoView;
    try {
      const view = mount(<DeviceList devices={devices} {...props} />);
      fireEvent.keyDown(screen.getByTitle("Expand members"), { key: "Enter" });
      expect(screen.getByText("FW-ROMEO-01-M2")).toBeInTheDocument();
      view.rerender(<ThemeProvider theme={m3Theme}><DeviceList devices={devices} {...props} selectedDeviceId="m2" /></ThemeProvider>);
      await waitFor(() => expect(scrollIntoView).toHaveBeenCalledWith({ block: "nearest" }));
    } finally {
      delete (Element.prototype as { scrollIntoView?: unknown }).scrollIntoView;
    }
  });

  it("lets a manager row grow, its chips wrapping under the name", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({
      device_id: "mds", vendor: "check_point", run_id: "r", discovered_at: "2026-09-20T00:00:00Z", counts: {}, domains: [],
    }))));
    const { container } = mount(<DeviceList groupByManager {...props}
      devices={[dev("mds", `MGR-${LONG}`, { role: "management_server" }), dev("solo", "FW-JULIET-06")]} />);
    await waitFor(() => expect(rows("manager-head")).toHaveLength(1));
    const head = rows("manager-head")[0];
    expectGrows(head);
    expect(getComputedStyle(head.querySelector<HTMLElement>("[data-row-content]")!).flexWrap).toBe("wrap");
    expectCutTextTitled(container);
  });
});

describe("Device list hints", () => {
  it("builds no tooltip over the list however many rows the pointer crosses; the hint is the element's own title", async () => {
    mount(<DeviceList devices={devices} {...props} />);
    fireEvent.click(screen.getByTitle("Expand members"));
    const badges = [...document.querySelectorAll<HTMLElement>("[data-vendor]")];
    expect(badges.length).toBeGreaterThan(3);
    for (const badge of badges) expect(badge).toHaveAttribute("title", badge.getAttribute("aria-label")!);
    const hovered = [...badges, ...document.querySelectorAll<HTMLElement>('[data-testid="log-finding-chip"] [data-pill]')];
    for (const el of hovered) fireEvent.mouseOver(el);
    fireEvent.mouseOver(screen.getByTitle(/^In progress: /));
    await new Promise((resolve) => setTimeout(resolve, 300)); // past MUI's enter delay
    expect(screen.queryByRole("tooltip")).toBeNull();
  });
});
