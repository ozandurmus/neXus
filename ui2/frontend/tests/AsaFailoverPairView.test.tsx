import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import { m3Theme } from "../src/theme/m3Theme";
import type { DeviceSummary } from "../src/auth/adminApi";
import { ClusterDetailPanels, asaPairBasis } from "../src/product-modules/inventory/InventoryPanels";
import { DeviceList } from "../src/product-modules/inventory/InventoryScreen";

/** The Cisco ASA failover pair in the Devices list and in its detail. Synthetic names and addresses only. */
afterEach(() => { vi.unstubAllGlobals(); });
const json = (body: unknown, status = 200) => Promise.resolve(new Response(JSON.stringify(body), { status }));
const mount = (node: React.ReactElement) => render(<ThemeProvider theme={m3Theme}>{node}</ThemeProvider>);
const read = new Date(Date.now() - 3 * 3_600_000).toISOString();

const asa = (id: string, hostname: string, extra: Partial<DeviceSummary> = {}): DeviceSummary => ({
  device_id: id, hostname, vendor_hint: "cisco_asa", role: "gateway", enrollment_state: "ENROLLED", model: "FPR-4100",
  software_version: "9.22", cluster_member_ref: "CLS-ROMEO-01", ha_role: null, ip_addresses: "192.0.2.1",
  inventory_collected_at: read, ...extra,
} as unknown as DeviceSummary);
const pair = [asa("m1", "FW-TANGO-04", { ha_role: "active" }), asa("m2", "FW-TANGO-05")];
const listProps = { selectedDeviceId: null, selectedClusterRef: null, onSelectDevice: vi.fn(), onSelectCluster: vi.fn() };

describe("the Devices list", () => {
  it("shows the pair as one entry with two members, the role read's age on the role", () => {
    mount(<DeviceList devices={pair} {...listProps} />);
    const row = screen.getByText("CLS-ROMEO-01").closest('[data-row="cluster"]') as HTMLElement;
    fireEvent.click(within(row).getByTitle("Expand members"));
    expect(screen.getByText("FW-TANGO-04")).toBeInTheDocument();
    expect(screen.getByText("FW-TANGO-05")).toBeInTheDocument();
    expect(screen.getByTitle("role read 3 h ago")).toHaveTextContent("ACTIVE");
    expect(screen.queryByText("HA: peer not confirmed")).toBeNull();
  });

  it("marks one side's claim as not confirmed and joins nothing, even for a look-alike name", () => {
    const alone = asa("s1", "FW-TANGO-06", { cluster_member_ref: null, ha_peer_unconfirmed: true });
    const other = asa("s2", "FW-TANGO-07", { cluster_member_ref: null });
    mount(<DeviceList devices={[alone, other]} {...listProps} />);
    expect(screen.getByText("HA: peer not confirmed").closest("[title]")).toHaveAttribute("title", expect.stringContaining("One side's claim only"));
    expect(document.querySelector('[data-row="cluster"]')).toBeNull();
  });
});

describe("the pair detail", () => {
  it("shows both members, each role with its age, UNKNOWN where the read had none, and what joins them", async () => {
    vi.stubGlobal("fetch", vi.fn((url: string) => url === "/clusters/CLS-ROMEO-01/inventory"
      ? json({ cluster_member_ref: "CLS-ROMEO-01", members: pair.map((m) => ({ device_id: m.device_id, hostname: m.hostname })), contexts: [], virtual_systems: [] })
      : json({ error: "NOT_FOUND" }, 404)));
    mount(<ClusterDetailPanels clusterRef="CLS-ROMEO-01" members={pair} />);
    expect(await screen.findByText(/Pair confirmed by both members/)).toHaveTextContent("does not say the pair is healthy");
    const cards = Array.from(document.querySelectorAll("[data-member-card]")) as HTMLElement[];
    expect(cards).toHaveLength(2);
    expect(cards[0]).toHaveTextContent("ACTIVE");
    expect(cards[0]).toHaveTextContent("role read 3 h ago");
    expect(cards[1]).toHaveTextContent("UNKNOWN");
    expect(cards[1]).toHaveTextContent("no role in the read 3 h ago");
  });

  it("says when a member was never read, and when the pair is incomplete or one-sided", async () => {
    const unread = [asa("m1", "FW-TANGO-04", { inventory_collected_at: null })];
    vi.stubGlobal("fetch", vi.fn((url: string) => url === "/clusters/CLS-ROMEO-01/inventory"
      ? json({ cluster_member_ref: "CLS-ROMEO-01", members: [{ device_id: "m1", hostname: "FW-TANGO-04" }], contexts: [], virtual_systems: [] })
      : json({ error: "NOT_FOUND" }, 404)));
    mount(<ClusterDetailPanels clusterRef="CLS-ROMEO-01" members={unread} />);
    expect(await screen.findByText("Pair incomplete: 1 enrolled member of 2; the other unit is UNKNOWN.")).toBeInTheDocument();
    expect(document.querySelector("[data-member-card]")).toHaveTextContent("role not read yet");
    expect(asaPairBasis(2, true)).toBe("Not a confirmed pair: a member's failover claim is one-sided.");
  });
});
