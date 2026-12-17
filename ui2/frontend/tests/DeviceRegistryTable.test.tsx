import { fireEvent, render, screen, within, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { DeviceManagementPane, registryDeclaredName, registryMatches } from "../src/app-shell/admin/DeviceRegistryPanel";
import type { DeviceSummary } from "../src/auth/adminApi";
import { SessionContext, type SessionInfo } from "../src/auth/SessionContext";
import { bodyRowsOf, getByAria, getSortButton } from "./fastQueries";

afterEach(() => vi.unstubAllGlobals());

const device = (n: number, extra: Partial<DeviceSummary> = {}): DeviceSummary => ({
  device_id: `dev-${n}`, vendor_hint: n % 3 === 0 ? "fortinet" : "check_point", enrollment_state: "ENROLLED",
  hostname: `FW-ALPHA-${String(n).padStart(3, "0")}`, model: null, software_version: null, ha_role: null, cluster_member_ref: null,
  inventory_collected_at: "2026-10-18T03:00:00Z", ...extra,
});

function mount(devices: DeviceSummary[]) {
  vi.stubGlobal("fetch", vi.fn((url: string) => Promise.resolve(new Response(JSON.stringify(url.startsWith("/devices") ? { devices } : {}), { status: 200 }))));
  return render(<ThemeProvider theme={m3Theme}><DeviceManagementPane /></ThemeProvider>);
}
const table = () => screen.getByRole("table", { name: "Device registry" });
const hostnames = () => bodyRowsOf(table()).map((row) => row.textContent?.match(/FW-ALPHA-\d{3}/)?.[0]);

const FLEET = [
  device(1), device(2), device(3), device(4, { enrollment_state: "DRAFT", hostname: null, inventory_collected_at: null }),
  device(5, { latest_job_state: "FAILED" }), device(6, { enrollment_state: "UNREACHABLE" }),
];

describe("Administration device registry (UI review 2026-10-18, F-22)", () => {
  it("is a plain table with one row per device and its own column headings", async () => {
    mount(FLEET);
    await screen.findByText("FW-ALPHA-001");
    expect(within(table()).getAllByRole("columnheader").map((c) => c.textContent?.trim()).filter(Boolean))
      .toEqual(["VENDOR", "DEVICE / HOSTNAME", "ENROLLMENT STATE", "LAST COLLECTION"]);
    expect(within(table()).getAllByRole("row")).toHaveLength(1 + FLEET.length);
    expect(screen.getAllByText("Fortinet").length).toBeGreaterThan(0);
    expect(screen.queryByText("fortinet")).toBeNull();
    // X14 / Lane K: vendor column uses the swatch chip with full vendor name (no duplicate short code), single-line LAST COLLECTION stamp, non-overlapping search counter.
    const firstRowCells = within(within(table()).getAllByRole("row")[1]).getAllByRole("cell");
    expect(firstRowCells[1].textContent).toBe("Check Point");
    expect(firstRowCells[1].querySelector('[data-vendor="cp"]')).not.toBeNull();
    expect(firstRowCells[4]).toHaveStyle({ whiteSpace: "nowrap" });
    expect(within(firstRowCells[4]).getByText(/2026-10-18/)).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("6 of 6");
    expect(screen.getByRole("status")).toHaveStyle({ whiteSpace: "nowrap" });
    expect(screen.getByRole("status").parentElement).toHaveStyle({ flexShrink: "0" });
  });

  it("filters by the Enrollment card counts, and a second click on the same count clears the filter", async () => {
    mount(FLEET);
    await screen.findByText("FW-ALPHA-001");
    const group = screen.getByRole("group", { name: "Registry filters" });
    const draft = within(group).getByRole("button", { name: /Draft · not collected/ });
    expect(draft).toHaveAttribute("aria-pressed", "false");
    fireEvent.click(draft);
    expect(draft).toHaveAttribute("aria-pressed", "true");
    expect(within(table()).getAllByRole("row")).toHaveLength(2);
    expect(within(table()).getByText("UNKNOWN hostname")).toBeInTheDocument();
    fireEvent.click(draft);
    expect(within(table()).getAllByRole("row")).toHaveLength(1 + FLEET.length);

    const failed = within(group).getByRole("button", { name: /Last collection failed/ });
    fireEvent.click(failed);
    expect(hostnames().sort()).toEqual(["FW-ALPHA-005", "FW-ALPHA-006"]);
    const enrolled = within(group).getByRole("button", { name: /^Enrolled/ });
    fireEvent.click(enrolled);
    expect(hostnames().sort()).toEqual(["FW-ALPHA-001", "FW-ALPHA-002", "FW-ALPHA-003", "FW-ALPHA-005"]);
  });

  it("matches the counts: every card count is the number of rows its filter opens", () => {
    for (const [filter, count] of [["ENROLLED", 4], ["LAST_FAILED", 2], ["DRAFT", 1]] as const) {
      expect(FLEET.filter((d) => registryMatches(d, filter, "")).length).toBe(count);
    }
  });

  it("searches hostname, vendor name and state, and says how many rows match", async () => {
    mount(FLEET);
    await screen.findByText("FW-ALPHA-001");
    const box = screen.getByRole("textbox", { name: "Search registry" });
    fireEvent.change(box, { target: { value: "fortinet" } });
    expect(hostnames()).toEqual(["FW-ALPHA-003", "FW-ALPHA-006"]);
    expect(screen.getByRole("status")).toHaveTextContent("2 of 6 match");
    fireEvent.change(box, { target: { value: "alpha-005" } });
    expect(hostnames()).toEqual(["FW-ALPHA-005"]);
    fireEvent.change(box, { target: { value: "no such device" } });
    expect(screen.getByText("No device matches these filters.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(hostnames()).toHaveLength(FLEET.length);
  });

  it("pages a large registry and keeps every row reachable", async () => {
    const big = Array.from({ length: 130 }, (_, i) => device(i + 1));
    mount(big);
    await screen.findByText("FW-ALPHA-001");
    expect(within(table()).getAllByRole("row")).toHaveLength(51);
    expect(screen.getByText("1–50 of 130")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole("button", { name: "Go to next page" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Go to next page" }));
    expect(hostnames()[0]).toBe("FW-ALPHA-051");
    await waitFor(() => expect(screen.getByRole("button", { name: "Go to next page" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Go to next page" }));
    expect(hostnames()).toHaveLength(30);
    expect(screen.getByText("101–130 of 130")).toBeInTheDocument();
  });

  it("selects only the rows the filters leave, so a bulk delete never reaches a row that is not in view", async () => {
    mount(FLEET);
    await screen.findByText("FW-ALPHA-001");
    fireEvent.click(within(screen.getByRole("group", { name: "Registry filters" })).getByRole("button", { name: /Draft · not collected/ }));
    fireEvent.click(screen.getByRole("checkbox", { name: "Select all devices" }));
    expect(screen.getByText("1 of 6 selected")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Delete selected (1)" })).toBeInTheDocument();
  });

  it("does not colour an empty count green", async () => {
    mount([device(1, { enrollment_state: "DRAFT" })]);
    await screen.findByText("FW-ALPHA-001");
    const enrolled = within(screen.getByRole("group", { name: "Registry filters" })).getByRole("button", { name: /^Enrolled/ });
    const chip = within(enrolled).getByText("0 devices").closest("[data-pill]") as HTMLElement;
    const css = [...document.querySelectorAll("style")].map((node) => [...((node as HTMLStyleElement).sheet?.cssRules ?? [])].map((r) => r.cssText).join(" ")).join(" ");
    const className = [...chip.classList].find((c) => c.startsWith("css-"))!;
    const rule = css.match(new RegExp(`\\.${className}\\s*\\{[^}]*\\}`))?.[0] ?? "";
    expect(rule).toContain("var(--nx-sc-high)");
    expect(rule).not.toContain("var(--nx-success-container)");
  });
});

describe("column headers order the whole filtered registry, not the page (Product Owner, 2026-11-04)", () => {
  // 120 devices in registry order, named without zero padding; every eighth has no hostname, every fifth no collection time
  const estate = Array.from({ length: 120 }, (_, k) => {
    const n = k + 1;
    return device(n, {
      hostname: n % 8 === 0 ? null : `FW-ALPHA-${n}`,
      inventory_collected_at: n % 5 === 0 ? null : new Date(Date.UTC(2026, 9, 1) + ((n * 37) % 120) * 3_600_000).toISOString(),
    });
  });
  const rows = () => bodyRowsOf(table());
  const names = () => rows().map((row) => row.textContent?.match(/FW-ALPHA-\d+|UNKNOWN hostname/)?.[0]);
  const header = (name: string) => getSortButton(table(), name);
  const next = () => fireEvent.click(getByAria(document.body, "Go to next page"));

  it("sorts DEVICE / HOSTNAME over all 120 rows with numeric collation, continues on page 2, flips, and the third click restores registry order", async () => {
    mount(estate);
    await screen.findByText("FW-ALPHA-1");
    expect(screen.getByText("1–50 of 120")).toBeInTheDocument();
    expect(names().slice(0, 9)).toEqual(["FW-ALPHA-1", "FW-ALPHA-2", "FW-ALPHA-3", "FW-ALPHA-4", "FW-ALPHA-5", "FW-ALPHA-6", "FW-ALPHA-7", "UNKNOWN hostname", "FW-ALPHA-9"]);
    fireEvent.click(header("DEVICE / HOSTNAME"));
    expect(header("DEVICE / HOSTNAME").closest("th")).toHaveAttribute("aria-sort", "ascending");
    const named = Array.from({ length: 120 }, (_, k) => k + 1).filter((n) => n % 8 !== 0).map((n) => `FW-ALPHA-${n}`);
    expect(names()).toEqual(named.slice(0, 50));
    next();
    expect(screen.getByText("51–100 of 120")).toBeInTheDocument();
    expect(names()).toEqual(named.slice(50, 100));
    next();
    // the five remaining names, then the fifteen rows without a hostname
    expect(names()).toEqual([...named.slice(100), ...Array(15).fill("UNKNOWN hostname")]);
    fireEvent.click(header("DEVICE / HOSTNAME"));
    expect(header("DEVICE / HOSTNAME").closest("th")).toHaveAttribute("aria-sort", "descending");
    expect(screen.getByText("1–50 of 120")).toBeInTheDocument();
    expect(names().slice(0, 3)).toEqual(["FW-ALPHA-119", "FW-ALPHA-118", "FW-ALPHA-117"]);
    next(); next();
    expect(names().slice(-15)).toEqual(Array(15).fill("UNKNOWN hostname"));
    fireEvent.click(header("DEVICE / HOSTNAME"));
    expect(header("DEVICE / HOSTNAME").closest("th")).not.toHaveAttribute("aria-sort");
    expect(screen.getByText("1–50 of 120")).toBeInTheDocument();
    expect(names().slice(0, 9)).toEqual(["FW-ALPHA-1", "FW-ALPHA-2", "FW-ALPHA-3", "FW-ALPHA-4", "FW-ALPHA-5", "FW-ALPHA-6", "FW-ALPHA-7", "UNKNOWN hostname", "FW-ALPHA-9"]);
  });

  it("orders LAST COLLECTION by time with never-collected rows last, and goes back to page 1 on a change", async () => {
    mount(estate);
    await screen.findByText("FW-ALPHA-1");
    next();
    expect(screen.getByText("51–100 of 120")).toBeInTheDocument();
    fireEvent.click(header("LAST COLLECTION"));
    expect(screen.getByText("1–50 of 120")).toBeInTheDocument();
    // the oldest collection: 37n = 1 (mod 120) -> n = 13
    expect(names()[0]).toBe("FW-ALPHA-13");
    next(); next();
    // the 24 devices without a collection time close the list whichever way the column points
    expect(rows().slice(-20).every((row) => within(row).getByText("UNKNOWN"))).toBe(true);
    fireEvent.click(header("LAST COLLECTION"));
    expect(screen.getByText("1–50 of 120")).toBeInTheDocument();
    expect(names()[0]).not.toBe("FW-ALPHA-13");
    next(); next();
    expect(rows().slice(-20).every((row) => within(row).getByText("UNKNOWN"))).toBe(true);
    // search still applies before the sort: the ordered list is the filtered one
    fireEvent.change(screen.getByRole("textbox", { name: "Search registry" }), { target: { value: "FW-ALPHA-11" } });
    expect(screen.getByText("1–10 of 10")).toBeInTheDocument();
  });

  it("offers no selection column to a role without the Admin plane, and keeps it for an administrator", async () => {
    const session = (permissions: string[]): SessionInfo => ({ displayName: "Synthetic user", roleTokens: [], permissions, onSignOut: () => {} });
    vi.stubGlobal("fetch", vi.fn((url: string) => Promise.resolve(new Response(JSON.stringify(url.startsWith("/devices") ? { devices: FLEET } : {}), { status: 200 }))));
    const view = render(<ThemeProvider theme={m3Theme}><SessionContext.Provider value={session(["Devices", "Config"])}><DeviceManagementPane /></SessionContext.Provider></ThemeProvider>);
    await screen.findByText("FW-ALPHA-001");
    expect(screen.queryAllByRole("checkbox")).toHaveLength(0);
    view.unmount();
    render(<ThemeProvider theme={m3Theme}><SessionContext.Provider value={session(["Devices", "Admin"])}><DeviceManagementPane /></SessionContext.Provider></ThemeProvider>);
    await screen.findByText("FW-ALPHA-001");
    expect(screen.getAllByRole("checkbox").length).toBe(1 + FLEET.length);
  });

  it("shows a declared name (V401) only while the device reports no hostname, labelled as declared with its source", async () => {
    const nexus = device(7, { vendor_hint: "cisco_nxos", enrollment_state: "DRAFT", hostname: null, inventory_collected_at: null,
      declared_name: "SW-TANGO-07", declared_name_source: "tufin", name_basis: "declared" });
    const observedWins = device(8, { declared_name: "SW-IGNORED-08", declared_name_source: "tufin" });
    mount([nexus, observedWins, device(9, { enrollment_state: "DRAFT", hostname: null, inventory_collected_at: null })]);
    await screen.findByText("SW-TANGO-07");
    expect(within(table()).getByText("declared · tufin")).toBeInTheDocument();
    expect(within(table()).queryByText("SW-IGNORED-08")).toBeNull();
    expect(within(table()).getByText("FW-ALPHA-008")).toBeInTheDocument();
    // a device with neither name still says UNKNOWN hostname, never a declared label
    expect(within(table()).getAllByText("UNKNOWN hostname")).toHaveLength(1);
    expect(registryDeclaredName(observedWins)).toBeNull();
    expect(registryMatches(nexus, "ALL", "tango-07")).toBe(true);
  });
});
