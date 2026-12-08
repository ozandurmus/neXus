import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import { m3Theme } from "../src/theme/m3Theme";
import { SessionContext, type SessionInfo } from "../src/auth/SessionContext";
import { JobWindowContext } from "../src/app-shell/JobWindow";
import { plural } from "../src/ui-kit/plural";
import {
  ClusterDetailPanels, DeviceInventoryPanels, InterfacesPanel, RoutesPanel, haStatement, interfaceRouteCounts, interfaceRouteLabel, ROUTES_PAGE_SIZE,
} from "../src/product-modules/inventory/InventoryPanels";
import { DeviceIdentityTable } from "../src/product-modules/inventory/DeviceShared";
import { InventoryScreen } from "../src/product-modules/inventory/InventoryScreen";
import { bodyRowsOf, cellsOf, getByAria, getSortButton } from "./fastQueries";
import type { DeviceSummary, InventoryContext } from "../src/auth/adminApi";
import { registerClusterFailoverPanel } from "../src/shared-domain/moduleSlots";
import { CpFailoverPanel as RegisteredCpFailoverPanel } from "../src/product-modules/operations/CpFailoverPanel";
registerClusterFailoverPanel(RegisteredCpFailoverPanel);

/**
 * UI review 2026-10-18: F-5 (tables that fit), F-15 (routes paged at 50), F-7 (one suffix rule and one Collect now per
 * device), P0-3B (a selected virtual system scopes the pane), P0-5B (one HA statement, one denominator, plural counts).
 */
const adminPlanes = ["Devices", "Config", "Compliance", "Operations", "Admin"];
const viewerPlanes = ["Devices", "Config", "Compliance"];
const session = (permissions: readonly string[]): SessionInfo => ({ displayName: "Synthetic user", roleTokens: [], permissions, onSignOut: () => {} });
const as = (permissions: readonly string[] | null, node: React.ReactElement, windowView = { open: true, label: null as string | null }) => (
  <ThemeProvider theme={m3Theme}>
    {permissions === null ? node : (
      <SessionContext.Provider value={session(permissions)}>
        <JobWindowContext.Provider value={windowView}>{node}</JobWindowContext.Provider>
      </SessionContext.Provider>
    )}
  </ThemeProvider>
);
const json = (body: unknown, status = 200) => Promise.resolve(new Response(JSON.stringify(body), { status }));
afterEach(() => vi.unstubAllGlobals());

const route = (i: number) => ({ destination: `198.51.100.${i % 250}/32`, next_hop: `192.0.2.${(i % 200) + 1}`, interface: `ethernet1/${i % 20}`, protocol: "static" });
const iface = (name: string, kind = "physical") => ({ name, kind, state: "up", vlan_id: null, addresses: [{ address: "192.0.2.1/24", family: "ipv4" as const, role: "member" as const }] });

describe("F-15: the routing tab pages at 50", () => {
  const contexts = [{ context: "physical", vs_name: null, ha: null, interfaces: [], routes: Array.from({ length: 371 }, (_, i) => route(i)) }] as unknown as InventoryContext[];

  it("lists 50 of 371 routes with a page counter and reaches every route", async () => {
    render(as(null, <RoutesPanel contexts={contexts} member={{ device_id: "d1", hostname: "FW-TANGO-01" }} />));
    expect(ROUTES_PAGE_SIZE).toBe(50);
    expect(screen.getByText("Routing table · 371 routes")).toBeInTheDocument();
    expect(screen.getByText("1–50 of 371")).toBeInTheDocument();
    expect(screen.getAllByRole("row").slice(1)).toHaveLength(50);
    await waitFor(() => expect(screen.getByRole("button", { name: "Go to next page" })).toBeEnabled());
    for (let page = 2; page <= 8; page++) fireEvent.click(screen.getByRole("button", { name: "Go to next page" }));
    expect(screen.getByText("351–371 of 371")).toBeInTheDocument();
    expect(screen.getAllByRole("row").slice(1)).toHaveLength(21);
    expect(screen.getByRole("button", { name: "Go to next page" })).toBeDisabled();
  });

  it("filters across every route, not just the page, and starts again at page 1", async () => {
    render(as(null, <RoutesPanel contexts={contexts} member={{ device_id: "d1", hostname: "FW-TANGO-01" }} />));
    await waitFor(() => expect(screen.getByRole("button", { name: "Go to next page" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Go to next page" }));
    expect(screen.getByText("51–100 of 371")).toBeInTheDocument();
    fireEvent.change(screen.getByPlaceholderText("Filter routes..."), { target: { value: "198.51.100.249" } });
    const expected = contexts[0].routes.filter((r) => r.destination.includes("198.51.100.249") || (r.next_hop ?? "").includes("198.51.100.249")).length;
    expect(expected).toBeGreaterThan(0);
    expect(screen.getByText(`Routing table · 371 routes · ${expected} match`)).toBeInTheDocument();
    expect(screen.getByText(new RegExp(`^1–${Math.min(expected, 50)} of ${expected}$`))).toBeInTheDocument();
  });

  it("shows no pager for a table that fits one page's worth of routes only as a single page", () => {
    const small = [{ ...contexts[0], routes: contexts[0].routes.slice(0, 7) }] as unknown as InventoryContext[];
    render(as(null, <RoutesPanel contexts={small} member={{ device_id: "d1", hostname: "FW-TANGO-01" }} />));
    expect(screen.getByText("1–7 of 7")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Go to next page" })).toBeDisabled();
  });
});

describe("F-5: columns that must not clip", () => {
  const pa = (over: Partial<DeviceSummary> = {}): DeviceSummary => ({
    device_id: "pa-1", vendor_hint: "palo_alto", enrollment_state: "ENROLLED", hostname: "FW-TANGO-04", model: "PA-5445", software_version: "11.1.10-h7",
    ha_role: "ACTIVE", cluster_member_ref: null, management_ip: "198.51.100.25", serial_number: "SN-00000001", uptime_text: "81 days, 3:23",
    content_versions: { threat: "9001-8888", av: "5000-5555", wildfire: "0", url: "0000.00.00.000" }, ...over,
  });

  it("gives MANAGEMENT ADDRESS a floor and one line, and lets CONTENT VERSIONS wrap", () => {
    render(as(null, <DeviceIdentityTable devices={[pa()]} />));
    const header = screen.getByRole("columnheader", { name: "MANAGEMENT ADDRESS" });
    expect(parseFloat(getComputedStyle(header).minWidth)).toBeGreaterThanOrEqual(100);
    const address = screen.getByText("198.51.100.25").closest("td")!;
    expect(getComputedStyle(address).whiteSpace).toBe("nowrap");
    expect(parseFloat(getComputedStyle(address).minWidth)).toBeGreaterThanOrEqual(100);
    // header cells may wrap, so the table is narrower than one line per header
    expect(getComputedStyle(header).whiteSpace).not.toBe("nowrap");
    const versions = screen.getByRole("columnheader", { name: "CONTENT VERSIONS" });
    expect(parseFloat(getComputedStyle(versions).minWidth)).toBeGreaterThanOrEqual(150);
    const url = screen.getByText(/URL filtering/).closest("span")!;
    expect(getComputedStyle(url).whiteSpace).not.toBe("nowrap");
  });

  it("keeps NETWORK straight after the addresses with a floor, the MAC column last and the scope tag short", () => {
    const ctx = (name: string) => ({ context: name, vs_name: name, ha: null, routes: [], interfaces: [{ ...iface("ethernet1/1"), mac_address: "94:56:41:aa:bb:01", zone: "ZONE-ALPHA-01" }] }) as unknown as InventoryContext;
    render(as(null, <InterfacesPanel contexts={[ctx("vsys1"), ctx("vsys2")]} virtualSystems={["vsys1", "vsys2"]} member={{ device_id: "pa-1", hostname: "FW-TANGO-04" }} isPaloAlto />));
    const headers = screen.getAllByRole("columnheader").map((h) => h.textContent);
    // F-19: the merged view is grouped by VSYS, so the group header carries the name and the column is gone
    expect(headers).toEqual(["Interface", "Kind", "VLAN", "Zone", "Address", "Network", "State", "MAC"]);
    expect(parseFloat(getComputedStyle(screen.getByRole("columnheader", { name: "Network" })).minWidth)).toBeGreaterThanOrEqual(100);
    // the group header's scope tag spans the row and is never cut (post-release review 2026-10-18, R18)
    const tag = screen.getAllByText("vsys1")[0];
    expect(tag).toHaveAttribute("title", "VSYS: vsys1");
    expect(tag).toHaveAttribute("data-scope-tag", "full");
    expect(getComputedStyle(tag).maxWidth).toBe("none");
  });

  it("keeps the routes table's scope cell short, cut by an ellipsis with the full name on hover", () => {
    const route = { destination: "0.0.0.0/0", next_hop: "192.0.2.1", interface: "ethernet1/1", protocol: "static", table: null };
    const ctx = (name: string) => ({ context: name, vs_name: name, ha: null, interfaces: [], routes: [route] }) as unknown as InventoryContext;
    render(as(null, <RoutesPanel contexts={[ctx("vsys1"), ctx("vsys2")]} virtualSystems={["vsys1", "vsys2"]} member={{ device_id: "pa-1", hostname: "FW-TANGO-04" }} isPaloAlto />));
    const tag = screen.getAllByText("vsys1")[0];
    expect(tag).toHaveAttribute("data-scope-tag", "cell");
    expect(getComputedStyle(tag).textOverflow).toBe("ellipsis");
    expect(getComputedStyle(tag).maxWidth).toBe("132px");
  });
});

describe("P0-5B: one denominator, one HA statement, plural counts", () => {
  const ctx = (name: string, interfaces: string[], routes: number) => ({ context: name, interfaces: interfaces.map((n) => ({ kind: n.startsWith("lo") ? "loopback" : "physical" })), routes: Array.from({ length: routes }) });

  it("states both the headline and the interfaces that live in other contexts, never a folded total", () => {
    const contexts = [ctx("root", Array.from({ length: 36 }, (_, i) => `port${i}`), 24), ctx("VS-BRAVO-02-62", Array.from({ length: 14 }, (_, i) => `v${i}`), 3), ctx("VS-BRAVO-02-38", Array.from({ length: 10 }, (_, i) => `w${i}`), 1)];
    // Fortinet's tab groups every VDOM in one table (post-release review 2026-10-18, 1.8), so its denominator is the sum too,
    // with the number of VDOMs said beside it; a single-VDOM device names no scopes.
    expect(interfaceRouteLabel(interfaceRouteCounts(contexts, "fortinet"), "fortinet")).toBe("60 interfaces · in 3 VDOMs · 28 routes");
    expect(interfaceRouteLabel(interfaceRouteCounts([contexts[0]], "fortinet"), "fortinet")).toBe("36 interfaces · 24 routes");
    expect(interfaceRouteLabel(interfaceRouteCounts(contexts, "check_point"), "check_point")).toBe("36 interfaces · 24 in virtual systems · 24 routes");
    // Palo Alto's tab merges every virtual system, so one denominator is the whole sum
    expect(interfaceRouteLabel(interfaceRouteCounts(contexts, "palo_alto"), "palo_alto")).toBe("60 interfaces · 28 routes");
  });

  it("leaves loopbacks out (the table does) and counts one virtual system alone when one is selected", () => {
    const contexts = [ctx("physical", ["eth0", "lo"], 1), ctx("7", ["a", "b", "c"], 2)];
    expect(interfaceRouteLabel(interfaceRouteCounts(contexts, "check_point"), "check_point")).toBe("1 interface · 3 in virtual systems · 1 route");
    expect(interfaceRouteLabel(interfaceRouteCounts(contexts, "check_point", contexts[1]), "check_point")).toBe("3 interfaces · 2 routes");
  });

  it("pluralises exactly one", () => {
    expect(plural(1, "interface")).toBe("1 interface");
    expect(plural(0, "interface")).toBe("0 interfaces");
    expect(plural(2, "management / log server")).toBe("2 management / log servers");
    expect(plural(1, "stored analysis", "stored analyses")).toBe("1 stored analysis");
    expect(plural(2, "stored analysis", "stored analyses")).toBe("2 stored analyses");
    expect(interfaceRouteLabel({ interfaces: 1, elsewhere: 0, routes: 1 }, "fortinet")).toBe("1 interface · 1 route");
  });

  it("says one HA sentence per device and nothing for a management server", () => {
    const base = { ha_role: "primary", cluster_member_ref: null as string | null, ha_peer_unconfirmed: true };
    expect(haStatement(base)).toEqual({ kind: "statement", text: "HA: peer named, not confirmed · observed role PRIMARY" });
    expect(haStatement({ ...base, ha_role: null })).toEqual({ kind: "statement", text: "HA: peer named, not confirmed" });
    expect(haStatement({ ...base, ha_peer_unconfirmed: false })).toEqual({ kind: "role", role: "primary" });
    expect(haStatement({ ...base, ha_peer_unconfirmed: false, ha_role: null })).toBeNull();
    expect(haStatement({ ...base, role: "management_server" })).toBeNull();
  });

  it("shows the HA statement once in the header of a FortiGate and counts in one denominator", async () => {
    const fg: DeviceSummary = { device_id: "fg-1", vendor_hint: "fortinet", role: "gateway", enrollment_state: "ENROLLED", hostname: "FW-BRAVO-02", model: "FortiGate",
      software_version: "7.4", ha_role: "PRIMARY", ha_peer_unconfirmed: true, cluster_member_ref: null };
    vi.stubGlobal("fetch", vi.fn((url: string) => url === "/devices/fg-1/inventory"
      ? json({ device_id: "fg-1", collected_at: "2026-10-18T03:00:00Z", job: null, contexts: [
        { context: "root", vs_name: null, ha: { role: "PRIMARY", cluster_mode: null }, interfaces: Array.from({ length: 4 }, (_, i) => iface(`port${i}`)), routes: [route(1)] },
        { context: "VS-BRAVO-02-62", vs_name: "VS-BRAVO-02-62", ha: null, interfaces: [iface("vdom-a"), iface("vdom-b")], routes: [] }] })
      : json({})));
    render(as(adminPlanes, <DeviceInventoryPanels device={fg} />));
    expect(await screen.findByText("6 interfaces · in 2 VDOMs · 1 route")).toBeInTheDocument();
    expect(screen.getAllByText(/observed role PRIMARY/)).toHaveLength(1);
    expect(screen.queryByText("HA peer named, not confirmed")).toBeNull();
    expect(document.querySelector('[data-role="PRIMARY"]')).toBeNull();
    // the per-context "HA role:" line repeats the header: it is gone
    expect(screen.queryByText("HA role:")).toBeNull();
    // R16: one HA statement -- the form pill does not also call the device Standalone beside its HA sentence
    expect(screen.queryByText("Fortinet · Standalone")).toBeNull();
    expect(screen.getByText("Fortinet")).toBeInTheDocument();
    // 1.8: the Interfaces tab groups the VDOMs, one header row each, and the header's count is their sum
    expect(document.querySelector('[data-vsys-group="VDOM: root"]')).toHaveTextContent("4 interfaces");
    expect(document.querySelector('[data-vsys-group="VDOM: VS-BRAVO-02-62"]')).toHaveTextContent("2 interfaces");
    expect(screen.getByText("Interfaces · 6 of 6 shown · Active only")).toBeInTheDocument();
  });

  it("says Standalone once for a gateway outside a cluster whose collector wrote an UNKNOWN or STANDALONE role (R9)", () => {
    expect(haStatement({ ha_role: "UNKNOWN", cluster_member_ref: null })).toBeNull();
    expect(haStatement({ ha_role: "STANDALONE", cluster_member_ref: null })).toBeNull();
    expect(haStatement({ ha_role: "UNKNOWN", cluster_member_ref: null, ha_peer_unconfirmed: true })).toEqual({ kind: "statement", text: "HA: peer named, not confirmed" });
    // a cluster member whose role was not read keeps the word: UNKNOWN is the honest state of a member
    expect(haStatement({ ha_role: "UNKNOWN", cluster_member_ref: "CLS-ROMEO-01" })).toEqual({ kind: "role", role: "UNKNOWN" });
  });
});

describe("F-7: one suffix rule and one Collect now per device", () => {
  const closed = { open: false, label: "Next window: 12:00" };
  const cp: DeviceSummary = { device_id: "gw-1", vendor_hint: "check_point", role: "gateway", enrollment_state: "ENROLLED", hostname: "FW-TANGO-01", model: "Quantum", software_version: "R81.20", ha_role: null, cluster_member_ref: null };
  const stubGateway = () => vi.stubGlobal("fetch", vi.fn((url: string) => url === "/devices/gw-1/inventory"
    ? json({ device_id: "gw-1", collected_at: "2026-10-18T03:00:00Z", job: null, contexts: [{ context: "physical", vs_name: null, ha: null, interfaces: [iface("eth0")], routes: [] }] })
    : json({})));

  it.each([
    ["a read-only role", viewerPlanes, { open: true, label: null as string | null }, "Collect · Role: not permitted"],
    ["an admin outside the window", adminPlanes, closed, "Collect · Next window: 12:00"],
  ])("suffixes Collect for %s", async (_label, planes, windowView, name) => {
    stubGateway();
    render(as(planes, <DeviceInventoryPanels device={cp} />, windowView));
    const button = await screen.findByRole("button", { name });
    expect(button).toBeDisabled();
    expect(screen.getAllByRole("button", { name: /^Collect\b/ })).toHaveLength(1);
  });

  it("leaves Collect plain and live for an admin inside the window", async () => {
    stubGateway();
    render(as(adminPlanes, <DeviceInventoryPanels device={cp} />));
    expect(await screen.findByRole("button", { name: "Collect" })).toBeEnabled();
  });

  it("hides the two collect buttons from a read-only role and keeps one disabled Add device with the role note", async () => {
    vi.stubGlobal("fetch", vi.fn((url: string) => url === "/devices" ? json({ devices: [cp] }) : json({})));
    render(as(viewerPlanes, <InventoryScreen />));
    expect(await screen.findByRole("button", { name: "Add device · Role: not permitted" })).toBeDisabled();
    expect(screen.queryByRole("button", { name: /Bulk Collect/ })).toBeNull();
    expect(screen.queryByRole("button", { name: /Read configuration, all/ })).toBeNull();
  });

  it("keeps one Collect per cluster page: in the header with M1 / M2 pills, the last read age in the Members & Identity tab", async () => {
    const members: DeviceSummary[] = ["m1", "m2"].map((id, i) => ({ ...cp, device_id: id, hostname: `FW-TANGO-0${i + 1}`, ha_role: i ? "STANDBY" : "ACTIVE", cluster_member_ref: "CLS-ROMEO-01",
      inventory_collected_at: "2026-10-18T03:00:00Z" }));
    vi.stubGlobal("fetch", vi.fn((url: string) => url.includes("/clusters/CLS-ROMEO-01/inventory")
      ? json({ cluster_member_ref: "CLS-ROMEO-01", members, contexts: [{ context: "physical", interfaces: [], routes: [] }], virtual_systems: [] })
      : json({})));
    render(as(adminPlanes, <ClusterDetailPanels clusterRef="CLS-ROMEO-01" members={members} />));
    await screen.findByRole("tablist", { name: "Cluster detail" });
    expect(screen.getAllByRole("button", { name: "Collect" })).toHaveLength(1);
    const pills = within(screen.getByTestId("entity-header")).getByRole("group", { name: "Collect from member" });
    const [m1, m2] = within(pills).getAllByRole("button");
    expect([m1.textContent, m2.textContent]).toEqual(["M1", "M2"]);
    expect(m1).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(m2);
    expect(m2).toHaveAttribute("aria-pressed", "true");
    expect(screen.getAllByRole("button", { name: "Collect" })).toHaveLength(1);
    fireEvent.click(screen.getByRole("tab", { name: "Members & Identity" }));
    expect(screen.getAllByRole("button", { name: "Collect" })).toHaveLength(1);
    expect(screen.getByRole("columnheader", { name: "Last read" })).toBeInTheDocument();
    expect(screen.queryByRole("columnheader", { name: "Action" })).toBeNull();
  });
});

describe("Members & Identity (UI review 2026-11-05, B5)", () => {
  afterEach(() => vi.unstubAllGlobals());
  const members: DeviceSummary[] = ["m1", "m2"].map((id, i) => ({ device_id: id, vendor_hint: "check_point", role: "gateway", enrollment_state: "ENROLLED",
    hostname: `FW-TANGO-0${i + 1}`, model: "Quantum", software_version: "R81.20", ha_role: i ? "STANDBY" : "ACTIVE", cluster_member_ref: "CLS-ROMEO-01" }));
  const stub = () => vi.stubGlobal("fetch", vi.fn((url: string) => url.includes("/clusters/CLS-ROMEO-01/inventory")
    ? json({ cluster_member_ref: "CLS-ROMEO-01", members, contexts: [{ context: "physical", interfaces: [], routes: [] }], virtual_systems: [] })
    : json({})));

  it.each(["identity", "Cluster members", "members & identity"])("opens the merged tab for a link that names %s", async (initialTab) => {
    stub();
    render(as(adminPlanes, <ClusterDetailPanels clusterRef="CLS-ROMEO-01" members={members} initialTab={initialTab} />));
    expect(await screen.findByRole("tab", { name: "Members & Identity", selected: true })).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Cluster members" })).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Member identity" })).toBeInTheDocument();
  });
});

describe("P0-3B: a selected virtual system scopes the pane", () => {
  const vs = ["VS-ROMEO-01-12", "VS-ROMEO-01-13"];
  const members: DeviceSummary[] = ["m1", "m2"].map((id, i) => ({ device_id: id, vendor_hint: "check_point", role: "gateway", enrollment_state: "ENROLLED", hostname: `FW-TANGO-0${i + 1}`,
    model: "Quantum", software_version: "R81.20", ha_role: i ? "STANDBY" : "ACTIVE", cluster_member_ref: "CLS-ROMEO-01", virtual_systems: vs.join(", ") }));
  const cctx = (context: string, vsName: string | null, names: string[]) => ({ context, vs_name: vsName, routes: [],
    interfaces: names.map((name) => ({ name, kind: "physical", addresses: [], presence: "all", differences: [], member_addresses: { m1: [{ address: "192.0.2.1/24", family: "ipv4", role: "member" }], m2: [{ address: "192.0.2.1/24", family: "ipv4", role: "member" }] }, member_states: { m1: "up", m2: "up" } })) });
  const stubCluster = () => vi.stubGlobal("fetch", vi.fn((url: string) => url.includes("/clusters/CLS-ROMEO-01/inventory")
    ? json({ cluster_member_ref: "CLS-ROMEO-01", members, virtual_systems: vs, contexts: [cctx("physical", null, ["Mgmt", "Sync"]), cctx("12", "VS-ROMEO-01-12", ["eth1-12"]), cctx("13", "VS-ROMEO-01-13", ["eth1-13a", "eth1-13b", "eth1-13c"])] })
    : json({})));

  it("heads the pane `parent › VS`, with a switcher, only that VS's tabs and its own counts", async () => {
    stubCluster();
    const onSelectVs = vi.fn();
    render(as(adminPlanes, <ClusterDetailPanels clusterRef="CLS-ROMEO-01" members={members} initialVs="VS-ROMEO-01-13" onSelectVs={onSelectVs} />));
    expect(await screen.findByRole("heading", { name: "CLS-ROMEO-01 › VS-ROMEO-01-13" })).toBeInTheDocument();
    expect(screen.getAllByRole("tab").map((tab) => tab.textContent)).toEqual(["Interfaces", "Routing"]);
    expect(await screen.findByText("3 interfaces · 0 routes")).toBeInTheDocument();
    expect(screen.getByText("eth1-13a")).toBeInTheDocument();
    expect(screen.queryByText("Mgmt")).toBeNull();
    expect(screen.getByRole("combobox", { name: "Switch virtual system" })).toBeInTheDocument();
    // moving to a sibling updates the caller's selection and the pane
    fireEvent.mouseDown(screen.getByRole("combobox", { name: "Switch virtual system" }));
    await waitFor(() => expect(screen.getByRole("option", { name: "VS-ROMEO-01-12" })).toBeEnabled());
    fireEvent.click(await screen.findByRole("option", { name: "VS-ROMEO-01-12" }));
    expect(onSelectVs).toHaveBeenCalledWith("VS-ROMEO-01-12");
    expect(await screen.findByRole("heading", { name: "CLS-ROMEO-01 › VS-ROMEO-01-12" })).toBeInTheDocument();
    expect(screen.getByText("eth1-12")).toBeInTheDocument();
  });

  it("brings the cluster's own tabs back through the parent link", async () => {
    stubCluster();
    const onSelectVs = vi.fn();
    render(as(adminPlanes, <ClusterDetailPanels clusterRef="CLS-ROMEO-01" members={members} initialVs="VS-ROMEO-01-13" onSelectVs={onSelectVs} />));
    fireEvent.click(await screen.findByRole("button", { name: "CLS-ROMEO-01" }));
    expect(onSelectVs).toHaveBeenCalledWith(null);
    // F-21: the title is the cluster's name, without the `CLS >` prefix; the badge and tree keep the kind.
    expect(await screen.findByRole("heading", { name: "CLS-ROMEO-01" })).toBeInTheDocument();
    expect(screen.getAllByRole("tab").map((tab) => tab.textContent)).toEqual(["Interfaces", "Routing", "Members & Identity", "Configuration", "Member differences", "Logs", "Failover"].filter((name) => name !== "Configuration"));
    expect(screen.queryByRole("combobox", { name: "Switch virtual system" })).toBeNull();
  });

  it("bolds the selected vsys in a Palo Alto member card", async () => {
    const pan: DeviceSummary[] = ["p1", "p2"].map((id, i) => ({ ...members[i], device_id: id, vendor_hint: "palo_alto", cluster_member_ref: "CLS-JULIET-01", virtual_systems: "vsys1, vsys2" }));
    vi.stubGlobal("fetch", vi.fn((url: string) => url.includes("/clusters/CLS-JULIET-01/inventory")
      ? json({ cluster_member_ref: "CLS-JULIET-01", members: pan, virtual_systems: ["vsys1", "vsys2"], contexts: [cctx("vsys1", "vsys1", ["ethernet1/1"]), cctx("vsys2", "vsys2", ["ethernet1/2"])] })
      : json({})));
    render(as(adminPlanes, <ClusterDetailPanels clusterRef="CLS-JULIET-01" members={pan} initialVs="vsys2" />));
    await screen.findByRole("heading", { name: "CLS-JULIET-01 › vsys2" });
    const card = document.querySelector('[data-member-card="p1"]') as HTMLElement;
    // The card names the count and the selected virtual system; the whole list stays on hover (post-release review 2026-10-20, N1).
    expect(within(card).getByText("vsys2")).toHaveStyle({ fontWeight: "700" });
    expect(within(card).queryByText("vsys1")).toBeNull();
    expect(card.querySelector("[data-member-vsys]")).toHaveTextContent("2 virtual systems · vsys2");
    expect(card.querySelector("[data-member-vsys]")).toHaveAttribute("title", "VSYS: vsys1, vsys2");
  });

  it("heads a standalone device's virtual system `device › VSYS` and scopes its tabs too", async () => {
    const standalone: DeviceSummary = { device_id: "pa-1", vendor_hint: "palo_alto", role: "gateway", enrollment_state: "ENROLLED", hostname: "FW-TANGO-04", model: "PA-440",
      software_version: "11.0", ha_role: null, cluster_member_ref: null, virtual_systems: "vsys1, vsys2" };
    vi.stubGlobal("fetch", vi.fn((url: string) => url === "/devices/pa-1/inventory"
      ? json({ device_id: "pa-1", collected_at: "2026-10-18T03:00:00Z", job: null, virtual_systems: ["vsys1", "vsys2"], contexts: [
        { context: "vsys1", vs_name: "vsys1", ha: null, interfaces: [iface("ethernet1/1")], routes: [] },
        { context: "vsys2", vs_name: "vsys2", ha: null, interfaces: [iface("ethernet1/2"), iface("ethernet1/3")], routes: [route(1)] }] })
      : json({})));
    render(as(adminPlanes, <DeviceInventoryPanels device={standalone} initialVs="vsys2" />));
    expect(await screen.findByRole("heading", { name: "FW-TANGO-04 › vsys2" })).toBeInTheDocument();
    expect(await screen.findByText("2 interfaces · 1 route")).toBeInTheDocument();
    expect(screen.getAllByRole("tab").map((tab) => tab.textContent)).toEqual(["Interfaces", "Routing"]);
    await waitFor(() => expect(screen.getByText("ethernet1/3")).toBeInTheDocument());
  });
});

describe("routing table headers order every filtered route, not the page (Product Owner, 2026-11-04)", () => {
  // 120 routes in a scrambled collection order (7 is coprime with 120), so the default order is not the numeric one;
  // every sixth route has no next hop.
  const scrambled = Array.from({ length: 120 }, (_, k) => {
    const i = ((k * 7) % 120) + 1;
    return { destination: `198.51.100.${i}/32`, next_hop: i % 6 === 0 ? null : `192.0.2.${i}`, interface: `ethernet1/${i % 20}`, protocol: i % 2 ? "static" : "connected" };
  });
  const contexts = [{ context: "physical", vs_name: null, ha: null, interfaces: [], routes: scrambled }] as unknown as InventoryContext[];
  // plain-selector forms of the row, cell, header-button and pager lookups (same elements; see fastQueries.ts)
  const rows = () => bodyRowsOf();
  const column = (index: number) => rows().map((row) => cellsOf(row)[index].textContent);
  const header = (name: string) => getSortButton(document.body, name);
  const next = () => fireEvent.click(getByAria(document.body, "Go to next page"));
  const mount = () => render(as(null, <RoutesPanel contexts={contexts} member={{ device_id: "d1", hostname: "FW-TANGO-01" }} />));

  it("sorts Destination over all 120 routes with numeric collation, continues on page 2, flips, and the third click restores collection order", () => {
    mount();
    expect(column(0).slice(0, 3)).toEqual(["198.51.100.1/32", "198.51.100.8/32", "198.51.100.15/32"]);
    fireEvent.click(header("Destination"));
    expect(header("Destination").closest("th")).toHaveAttribute("aria-sort", "ascending");
    expect(column(0)).toEqual(Array.from({ length: 50 }, (_, i) => `198.51.100.${i + 1}/32`));
    next();
    expect(screen.getByText("51–100 of 120")).toBeInTheDocument();
    expect(column(0)).toEqual(Array.from({ length: 50 }, (_, i) => `198.51.100.${i + 51}/32`));
    fireEvent.click(header("Destination"));
    expect(header("Destination").closest("th")).toHaveAttribute("aria-sort", "descending");
    expect(screen.getByText("1–50 of 120")).toBeInTheDocument();
    expect(column(0).slice(0, 3)).toEqual(["198.51.100.120/32", "198.51.100.119/32", "198.51.100.118/32"]);
    fireEvent.click(header("Destination"));
    expect(header("Destination").closest("th")).not.toHaveAttribute("aria-sort");
    expect(column(0).slice(0, 3)).toEqual(["198.51.100.1/32", "198.51.100.8/32", "198.51.100.15/32"]);
  });

  it("puts routes without a next hop last in both directions, resets to page 1, and sorts the filtered list", () => {
    mount();
    next();
    expect(screen.getByText("51–100 of 120")).toBeInTheDocument();
    fireEvent.click(header("Next hop"));
    expect(screen.getByText("1–50 of 120")).toBeInTheDocument();
    expect(column(1).slice(0, 2)).toEqual(["192.0.2.1", "192.0.2.2"]);
    next(); next();
    expect(screen.getByText("101–120 of 120")).toBeInTheDocument();
    expect(column(1)).toEqual(Array(20).fill("—"));
    fireEvent.click(header("Next hop"));
    expect(column(1).slice(0, 2)).toEqual(["192.0.2.119", "192.0.2.118"]);
    next(); next();
    expect(column(1)).toEqual(Array(20).fill("—"));
    fireEvent.change(screen.getByPlaceholderText("Filter routes..."), { target: { value: "198.51.100.11" } });
    // 198.51.100.11/32, 198.51.100.110/32 .. 198.51.100.119/32: eleven routes, still newest-first by next hop, the one without a next hop (198.51.100.114/32) last
    expect(screen.getByText("1–11 of 11")).toBeInTheDocument();
    expect(column(0)[0]).toBe("198.51.100.119/32");
    expect(column(0)[10]).toBe("198.51.100.114/32");
  });
});

describe("PO priority 5 (2026-12-01): the cluster page Failover tab for every vendor", () => {
  const member = (vendor: string, id: string, i: number): DeviceSummary => ({ device_id: id, vendor_hint: vendor, role: "gateway", enrollment_state: "ENROLLED", hostname: `FW-TANGO-0${i + 1}`,
    model: "Model", software_version: "1.0", ha_role: i ? "STANDBY" : "ACTIVE", cluster_member_ref: "CLS-ROMEO-01" }) as DeviceSummary;
  const unit = (vendor: string) => ({ clusterId: "opaque-cluster", unitId: "opaque-cluster", cluster_member_ref: "CLS-ROMEO-01", vendor, mode: "HA", masked: false,
    canApprove: false, canStart: false, canSchedule: false, canRunReadiness: true, failoverRefusal: "FAILOVER_VENDOR_NOT_AVAILABLE",
    members: [{ device_id: "m1", hostname: "FW-TANGO-01", ha_role: "ACTIVE" }, { device_id: "m2", hostname: "FW-TANGO-02", ha_role: "STANDBY" }] });
  const summaryRow = (vendor: string, extra: Record<string, unknown> = {}) => ({ ...unit(vendor), activeWindow: false, lastRunState: null, lastRunOutcome: null, lastRunAt: null,
    canRunReadiness: true, readinessAvailable: true, readiness: null, ...extra });
  const pair = (vendor: string, extra: Record<string, unknown> = {}) => ({ vendor, state: "HEALTHY", reason: null, sync: "UNKNOWN", syncReason: "NOT_COLLECTED", syncObservedAt: null, syncBasis: null,
    members: [{ device_id: "m1", role: "active" }, { device_id: "m2", role: "standby" }], ...extra });
  const open = async (vendor: string, summary: unknown) => {
    const members = ["m1", "m2"].map((id, i) => member(vendor, id, i));
    const calls: string[] = [];
    vi.stubGlobal("fetch", vi.fn((url: string) => {
      calls.push(url);
      if (url.includes("/clusters/CLS-ROMEO-01/inventory")) return json({ cluster_member_ref: "CLS-ROMEO-01", members, contexts: [{ context: "physical", interfaces: [], routes: [] }], virtual_systems: [] });
      if (url.includes("/units?")) return json([unit(vendor)]);
      if (url === "/api/v2/cp-failover/summary") return summary === "UNREADABLE" ? json({ error: "SYNTHETIC" }, 500) : json(summary);
      return json({});
    }));
    render(as(adminPlanes, <ClusterDetailPanels clusterRef="CLS-ROMEO-01" members={members} />));
    await screen.findByRole("tablist", { name: "Cluster detail" });
    return calls;
  };

  it.each([["cisco_asa", "Cisco ASA", "asa-failover"], ["fortinet", "FortiGate", "fgt-failover"]])(
    "a %s cluster has the Failover tab, read-only, with the pair verdict in the detail header", async (vendor, label, path) => {
      const calls = await open(vendor, [summaryRow(vendor, { haView: pair(vendor, { state: "DEGRADED", reason: "ROLES_NOT_COMPLEMENTARY" }) })]);
      // The summary is read when the tab is opened, not with the page.
      expect(calls).not.toContain("/api/v2/cp-failover/summary");
      fireEvent.click(screen.getByRole("tab", { name: "Failover" }));
      expect(await screen.findByText(`Failover execution not enabled for ${label}`)).toBeInTheDocument();
      const header = document.querySelector("[data-failover-detail-header]") as HTMLElement;
      await waitFor(() => expect(header.querySelector(`[data-ha-pair='${vendor}']`)).toHaveTextContent("Pair degraded"));
      expect(header).toHaveTextContent("Both members report the same role");
      expect(header).not.toHaveTextContent("Pair healthy");
      expect(calls.some((url) => url.includes(`/api/v2/${path}/units?`))).toBe(true);
      expect(screen.queryByRole("button", { name: /Start failover|Fail over/ })).toBeNull();
    });

  it.each([["cisco_asa", "Cisco ASA"], ["fortinet", "FortiGate"]])("a %s cluster whose readiness is not available says so in words, with no detail", async (vendor, label) => {
    await open(vendor, [summaryRow(vendor, { readinessAvailable: false })]);
    fireEvent.click(screen.getByRole("tab", { name: "Failover" }));
    expect(await screen.findByText(new RegExp(`Readiness is not available yet for ${label} pairs`))).toBeInTheDocument();
    expect(document.querySelector("[data-failover-detail-header]")).toBeNull();
  });

  it("a summary that cannot be read shows the detail with an unknown pair state, never healthy", async () => {
    await open("cisco_asa", "UNREADABLE");
    fireEvent.click(screen.getByRole("tab", { name: "Failover" }));
    expect(await screen.findByText("Failover execution not enabled for Cisco ASA")).toBeInTheDocument();
    const header = document.querySelector("[data-failover-detail-header]") as HTMLElement;
    expect(header.querySelector("[data-ha-pair]")).toHaveTextContent("Pair state unknown");
    expect(header).not.toHaveTextContent("Pair healthy");
  });

  it("does not mount the failover detail (nor fetch units) while the summary is still loading", async () => {
    const members = ["m1", "m2"].map((id, i) => member("cisco_asa", id, i));
    const calls: string[] = [];
    let release: (r: Response) => void = () => undefined;
    vi.stubGlobal("fetch", vi.fn((url: string) => {
      calls.push(url);
      if (url.includes("/clusters/CLS-ROMEO-01/inventory")) return json({ cluster_member_ref: "CLS-ROMEO-01", members, contexts: [{ context: "physical", interfaces: [], routes: [] }], virtual_systems: [] });
      if (url.includes("/units?")) return json([unit("cisco_asa")]);
      if (url === "/api/v2/cp-failover/summary") return new Promise<Response>((resolve) => { release = resolve; });
      return json({});
    }));
    render(as(adminPlanes, <ClusterDetailPanels clusterRef="CLS-ROMEO-01" members={members} />));
    await screen.findByRole("tablist", { name: "Cluster detail" });
    fireEvent.click(screen.getByRole("tab", { name: "Failover" }));
    expect(await screen.findByText("Reading the pair verdict…")).toBeInTheDocument();
    expect(document.querySelector("[data-failover-detail-header]")).toBeNull();
    expect(calls.some((url) => url.includes("/units?"))).toBe(false);
    release(await json([summaryRow("cisco_asa", { readinessAvailable: false })]));
    expect(await screen.findByText(/Readiness is not available yet for Cisco ASA pairs/)).toBeInTheDocument();
    expect(calls.some((url) => url.includes("/units?"))).toBe(false);
  });

  it.each(["check_point", "palo_alto"])("a %s cluster keeps its Failover tab and shows no pair verdict", async (vendor) => {
    await open(vendor, []);
    fireEvent.click(screen.getByRole("tab", { name: "Failover" }));
    await waitFor(() => expect(document.querySelector("[data-failover-detail-header]")).not.toBeNull());
    expect(document.querySelector("[data-ha-pair]")).toBeNull();
  });
});
