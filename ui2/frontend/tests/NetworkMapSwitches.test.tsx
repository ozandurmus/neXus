import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import * as api from "../src/auth/adminApi";
import type { PathResult, TopologyMapNode, TopologyMapResponse, TopologyMiddle, TopologyMiddleDevice } from "../src/auth/adminApi";
import * as labelsApi from "../src/modules/platform-shared/labelsApi";
import { NetworkMapPanel } from "../src/product-modules/policy/networkmap/NetworkMapPanel";
import { evidenceLine } from "../src/product-modules/policy/networkmap/SwitchView";
import { layoutSwitches, type Rect, type SwitchLayout } from "../src/product-modules/policy/networkmap/switchLayout";
import { buildSwitchModel, shortAddress, siteGroups } from "../src/product-modules/policy/networkmap/switchModel";

vi.mock("../src/auth/adminApi", async (importOriginal) => ({
  ...await importOriginal<typeof import("../src/auth/adminApi")>(),
  getTopologyMap: vi.fn(), getTopologyMapRoutes: vi.fn(), queryPath: vi.fn(), listPolicies: vi.fn(),
  responsesAreMasked: vi.fn(() => false),
}));
vi.mock("../src/modules/platform-shared/labelsApi", async (importOriginal) => ({
  ...await importOriginal<typeof import("../src/modules/platform-shared/labelsApi")>(),
  getApprovedLabels: vi.fn(),
}));

const getTopologyMap = vi.mocked(api.getTopologyMap);

// ---- a synthetic estate: 7 + 9 firewalls under an outside and a core switch, two ACI fabrics, two sites ------------

/** The synthetic cluster reference of a test node: every unit of one cluster shares it. */
const clusterOf = (id: string) => `cl-${id.slice(2)}`;
const node = (id: string, vendor: string, hostname: string, over: Partial<TopologyMapNode> = {}): TopologyMapNode => ({
  node_id: id, node_kind: "ROUTING_CONTEXT", vendor, context: "physical", routing_context: "main", cluster_member_ref: clusterOf(id),
  active_member_device_id: `dev-${id}-1`, flags: [], route_count: 2,
  members: [1, 2].map((n) => ({ device_id: `dev-${id}-${n}`, hostname: n === 1 ? hostname : `${hostname}-B`, ha_role: null, collected_at: "2026-12-22T00:00:00Z" })),
  ...over,
});
const device = (id: string, kind: string, name: string, over: Partial<TopologyMiddleDevice> = {}): TopologyMiddleDevice => ({
  id, kind, vendor: kind === "aci" ? "cisco_apic" : kind === "load_balancer" ? "f5" : "cisco_nxos", name, members: [`${name}-1`, `${name}-2`],
  shown_together: false, site: "North", evidence: "PATH_RECORDS", records: 12, read_at: null, ...over,
});
const gateway = (id: string, device_id: string, address: string, over: Partial<TopologyMiddle["gateways"][number]> = {}) =>
  ({ id, device_id, address, network: `${address}/27`, outside: false, records: 137, against: 0, ...over });
const attach = (gateway_id: string, node_id: string, address: string | null, route_count = 5, over: Partial<TopologyMiddle["attachments"][number]> = {}) =>
  ({ gateway_id, node_id, address, other_addresses: [] as string[], interface_name: "eth1", route_count, default_route: false, ...over });
const link = (a: string, b: string) => ({ a, b, records: 3 });

const A = [1, 2, 3, 4, 5, 6, 7];
const B = [1, 2, 3, 4, 5, 6, 7, 8, 9];
const VENDORS = ["palo_alto", "cisco_asa", "check_point", "fortinet"];
const nn = (n: number) => String(n).padStart(2, "0");

function estate(): TopologyMapResponse {
  const nodes = [
    ...A.map((i) => node(`n-a${i}`, VENDORS[i % 4], `FW-TANGO-${nn(i)}`)),
    node("n-a1v", "cisco_asa", "FW-TANGO-01", { cluster_member_ref: clusterOf("n-a1"), context: "vsys2" }),
    ...B.map((i) => node(`n-b${i}`, VENDORS[i % 4], `FW-JULIET-${nn(i)}`)),
    node("n-v1", "check_point", "FW-PHOENIX-01"),
    ...[1, 2, 3].map((i) => node(`n-w${i}`, "check_point", `FW-VICTOR-${nn(i)}`)),
    ...[1, 2].map((i) => node(`n-s${i}`, "check_point", `FW-SIERRA-${nn(i)}`)),
    node("n-u1", "fortinet", "FW-UNIFORM-01"),
    node("n-sb", "palo_alto", "FW-ECHO-99"),
  ];
  const attachments = [
    ...A.flatMap((i) => [
      attach("g-out", `n-a${i}`, `198.51.100.${10 + i}`, 3),
      attach(i <= 2 ? "g-a" : "g-b", `n-a${i}`, i === 1 ? "192.0.2.10" : `192.0.2.${40 + i}`, i === 1 ? 102 : 20,
        i === 1 ? { other_addresses: ["192.0.2.42", "192.0.2.43"], default_route: true } : {}),
    ]),
    attach("g-a", "n-a1v", "192.0.2.11", 32),
    attach("g-atm", "n-a7", "192.0.2.130"),
    ...B.map((i) => attach("g-b", `n-b${i}`, `192.0.2.${50 + i}`, 20)),
    attach("g-aci1", "n-b8", "192.0.2.70"),
    attach("g-atm", "n-b9", "192.0.2.131"),
    attach("g-aci1", "n-v1", "192.0.2.71"),
    ...[1, 2, 3].map((i) => attach("g-aci2", `n-w${i}`, `192.0.2.${100 + i}`)),
    ...[1, 2].map((i) => attach("g-s", `n-s${i}`, `192.0.2.${170 + i}`)),
    attach("g-out", "n-sb", "198.51.100.99"),
  ];
  const middle: TopologyMiddle = {
    status: "BUILT", records: 211, oldest_record_at: "2026-12-20T12:00:00Z", newest_record_at: "2026-12-24T10:00:00Z",
    devices: [
      device("md-int", "switch", "SW-ALPHA"), device("md-core", "switch", "SW-BRAVO", { shown_together: true }),
      device("md-aci1", "aci", "ACI-TEST", { members: [] }), device("md-aci2", "aci", "ACI-INTRA", { members: [] }),
      device("md-atm", "switch", "SW-DELTA"), device("md-lb1", "load_balancer", "LB-KILO", { vendor: "citrix_adc" }),
      device("md-lb2", "load_balancer", "LB-LIMA"), device("md-rt", "router", "RT-MIKE", { vendor: "other_vendor" }),
      device("md-rt2", "router", "RT-OSCAR"), device("md-s", "switch", "SW-SIERRA", { site: "South", evidence: "DEVICE_READ", read_at: "2026-12-23T12:00:00Z" }),
    ],
    gateways: [
      gateway("g-out", "md-int", "198.51.100.5", { outside: true }),
      gateway("g-a", "md-core", "192.0.2.1", { against: 2 }), gateway("g-b", "md-core", "192.0.2.33"),
      gateway("g-aci1", "md-aci1", "192.0.2.65"), gateway("g-aci2", "md-aci2", "192.0.2.97"),
      gateway("g-atm", "md-atm", "192.0.2.129"), gateway("g-s", "md-s", "192.0.2.161"),
    ],
    attachments,
    links: [
      link("md-int", "md-lb1"), link("md-core", "md-lb2"), link("md-int", "md-rt"), link("md-core", "md-rt2"),
      link("md-core", "md-aci1"), link("md-core", "md-aci2"), link("md-rt2", "md-s"),
    ],
    unit_sites: nodes.map((n) => ({ node_id: n.node_id, site: n.node_id.startsWith("n-s") && n.node_id !== "n-sb" ? "South" : "North" })),
    standby_copies: [{ node_ids: ["n-sb"], of_node_ids: ["n-a1"], same_addresses: 3, addresses: 4 }],
    cut: { devices: 0, gateways: 0, attachments: 0, links: 0 },
  };
  return {
    status: "BUILT", snapshot_id: "tps-1", built_at: "2026-12-24T00:00:00Z",
    counts: {
      devices: nodes.length * 2, devices_without_inventory: 0, units: nodes.length, networks: 0, exits: 0, units_without_routes: 0,
      unplaced_routes: 0, units_without_collected_at: 0, oldest_collected_at: "2026-12-22T00:00:00Z",
    },
    cut: { units: 0, networks: 0, links: 0, exits: 0 },
    nodes, networks: [], links: [], exits: [], middle,
  };
}

/** 80 firewalls and 45 middle devices of every kind, with second and third connections. */
function large(): TopologyMapResponse {
  const kinds = ["switch", "aci", "load_balancer", "router", "switch"];
  const devices = Array.from({ length: 45 }, (_, i) => device(`md-${i}`, i < 2 ? "switch" : kinds[i % 5], `DEV-TANGO-${nn(i)}`, {
    site: i >= 40 ? "South" : "North",
  }));
  const gateways = devices.map((d, i) => gateway(`g-${i}`, d.id, `192.0.2.${i + 1}`, { outside: i === 0 }));
  const nodes = Array.from({ length: 80 }, (_, i) => node(`n-${i}`, VENDORS[i % 4], `FW-TANGO-${nn(i)}`));
  const attachments = nodes.flatMap((n, i) => {
    const out = [attach(i < 60 ? "g-1" : `g-${2 + (i % 40)}`, n.node_id, `192.0.2.${100 + i}`, 50)];
    if (i < 25) out.push(attach("g-0", n.node_id, `198.51.100.${i + 1}`, 40));
    if (i % 3 === 0) out.push(attach(`g-${2 + (i % 43)}`, n.node_id, `203.0.113.${i + 1}`, 5));
    if (i % 7 === 0) out.push(attach(`g-${3 + (i % 41)}`, n.node_id, null, 1));
    return out;
  });
  const links = devices.slice(2).map((d, i) => link(i % 4 === 0 ? "md-0" : "md-1", d.id));
  return {
    ...estate(), nodes,
    middle: {
      status: "BUILT", records: 900, oldest_record_at: null, newest_record_at: null, devices, gateways, attachments, links,
      unit_sites: nodes.map((n) => ({ node_id: n.node_id, site: "North" })), standby_copies: [],
      cut: { devices: 0, gateways: 0, attachments: 0, links: 0 },
    },
  };
}

const modelOf = (data: TopologyMapResponse) => buildSwitchModel(data, data.middle!);

function boxesOf(layout: SwitchLayout): (Rect & { readonly what: string })[] {
  return [
    ...layout.devices.map((d) => ({ ...d, what: `dev:${d.id}` })), ...layout.firewalls.map((f) => ({ ...f, what: `fw:${f.key}` })),
    ...layout.ports.map((p) => ({ ...p, what: p.id })), ...layout.sides.map((s) => ({ ...s, what: s.id })),
    ...layout.closedSites.map((s) => ({ ...s, what: `site:${s.site}` })),
  ];
}
const enters = (a: Rect, b: Rect) =>
  a.x < b.x + b.width - 0.5 && a.x + a.width > b.x + 0.5 && a.y < b.y + b.height - 0.5 && a.y + a.height > b.y + 0.5;

/** Every line stretch that runs through the inside of a box, named. */
function crossings(layout: SwitchLayout): string[] {
  const out: string[] = [];
  for (const line of layout.lines) {
    line.points.slice(1).forEach(([x2, y2], i) => {
      const [x1, y1] = line.points[i];
      if (x1 !== x2 && y1 !== y2) out.push(`${line.id} is slanted`);
      const run = { x: Math.min(x1, x2), y: Math.min(y1, y2), width: Math.abs(x2 - x1), height: Math.abs(y2 - y1) };
      for (const box of boxesOf(layout)) if (enters(run, box)) out.push(`${line.id} crosses ${box.what}`);
    });
  }
  return out;
}
/** Every two boxes on top of each other; a port lies on the edge of its own device by design. */
function overlaps(layout: SwitchLayout): string[] {
  const all = boxesOf(layout);
  const ofPort = new Map(layout.ports.map((p) => [p.id, `dev:${p.deviceId}`]));
  return all.flatMap((a, i) => all.slice(i + 1)
    .filter((b) => enters(a, b) && ofPort.get(a.what) !== b.what && ofPort.get(b.what) !== a.what)
    .map((b) => `${a.what} over ${b.what}`));
}

const themed = () => render(<ThemeProvider theme={m3Theme}><NetworkMapPanel /></ThemeProvider>);
const canvas = () => screen.findByTestId("switch-canvas");
const fw = (key: string) => screen.getByTestId(`switch-fw-cl-${key}`);
const port = (id: string) => document.querySelector<HTMLElement>(`[data-port="${id}"]`)!;
const faded = (el: HTMLElement) => el.getAttribute("data-faded") === "true";
const pill = (box: string, deviceId: string) => screen.getByTestId(`switch-pill:cl-${box}:${deviceId}`);

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date("2026-12-24T12:00:00Z"));
  getTopologyMap.mockReset().mockResolvedValue(estate());
  vi.mocked(api.getTopologyMapRoutes).mockReset().mockResolvedValue({ snapshot_id: "tps-1", node_id: "n-a1", total: 0, cut: 0, routes: [] });
  vi.mocked(api.listPolicies).mockReset().mockResolvedValue({ policies: [], devices: [] } as unknown as Awaited<ReturnType<typeof api.listPolicies>>);
  vi.mocked(labelsApi.getApprovedLabels).mockReset().mockResolvedValue({ groups: [], devices: {}, policies: {} });
});
afterEach(() => { vi.useRealTimers(); });

describe("the simple map's model and places", () => {
  it("has one box per cluster, hides a standby copy, and leaves a firewall with no known device out of the sites", () => {
    const model = modelOf(estate());
    expect(model.boxes).toHaveLength(7 + 9 + 1 + 3 + 2 + 1);
    expect(model.boxByKey.get("cl-a1")).toMatchObject({ units: [{ nodeId: "n-a1" }, { nodeId: "n-a1v" }] });
    expect(model.boxByKey.get("cl-a1")!.standby).toEqual({ names: ["FW-ECHO-99"], sameAddresses: 3, addresses: 4 });
    expect(model.boxByKey.has("cl-sb")).toBe(false);
    expect(model.boxByKey.get("cl-u1")!.connections).toEqual([]);
    const sites = siteGroups(model);
    expect(sites.map((s) => [s.site, s.boxKeys.size])).toEqual([["North", 20], ["South", 2]]);
    expect(["192.0.2.139/27", "192.0.2.7", null, "[REDACTED_IP]"].map(shortAddress)).toEqual([".139", ".7", "?", "[REDACTED_IP]"]);
  });

  it("gives the same places whatever order the data arrives in", () => {
    const data = estate();
    const m = data.middle!;
    const shuffled: TopologyMapResponse = {
      ...data, nodes: [...data.nodes].reverse(),
      middle: {
        ...m, devices: [...m.devices].reverse(), gateways: [...m.gateways].reverse(), attachments: [...m.attachments].reverse(),
        links: [...m.links].reverse(), unit_sites: [...m.unit_sites].reverse(), standby_copies: [...m.standby_copies].reverse(),
      },
    };
    expect(layoutSwitches(modelOf(shuffled), { width: 1520 })).toEqual(layoutSwitches(modelOf(data), { width: 1520 }));
  });

  it("stacks the outside switch, its firewalls, the core switch and its own firewalls, the fabrics below", () => {
    const layout = layoutSwitches(modelOf(estate()), { width: 1520 });
    const y = (id: string) => layout.devices.find((d) => d.id === id)!.y;
    const card = (key: string) => layout.firewalls.find((f) => f.key === `cl-${key}`)!;
    expect(layout.site).toBe("North");
    expect(y("md-int")).toBeLessThan(card("a1").y);
    expect(card("a1").y).toBeLessThan(y("md-core"));
    expect(y("md-core")).toBeLessThan(card("b1").y);
    for (const id of ["md-aci1", "md-aci2", "md-atm"]) expect(y(id)).toBeGreaterThan(card("b9").y);
    expect(layout.firewalls).toHaveLength(20);
    const core = layout.devices.find((d) => d.id === "md-core")!;
    for (const side of layout.sides.filter((s) => s.kind === "load_balancer")) expect(side.x + side.width).toBeLessThan(core.x);
    for (const side of layout.sides.filter((s) => s.kind === "router")) expect(side.x).toBeGreaterThan(core.x + core.width);
    expect(layout.closedSites).toMatchObject([{ site: "South", firewalls: 2, linkedFrom: ["RT-OSCAR"] }]);
    // A second connection of a firewall under the core goes straight down; a third one is named on the card.
    expect(layout.lines.map((l) => l.id)).toEqual(expect.arrayContaining(["below:cl-b8"]));
    expect(card("a7").alsoOn).toEqual(["SW-DELTA"]);
  });

  it("draws no line across a box and no box over another, at any width", () => {
    for (const data of [estate(), large()]) {
      const model = modelOf(data);
      for (const width of [1900, 1520, 1100, 700]) {
        for (const { site } of siteGroups(model)) {
          const layout = layoutSwitches(model, { width, site });
          expect(crossings(layout)).toEqual([]);
          expect(overlaps(layout)).toEqual([]);
        }
      }
    }
  });

  it("wraps rows to the width and still draws every firewall once", () => {
    const model = modelOf(large());
    const layout = layoutSwitches(model, { width: 1100 });
    const rows = new Set(layout.firewalls.map((f) => f.y));
    expect(rows.size).toBeGreaterThan(3);
    expect(Math.max(...layout.firewalls.map((f) => f.x + f.width))).toBeLessThanOrEqual(layout.width);
    const keys = siteGroups(model).flatMap((s) => layoutSwitches(model, { width: 1100, site: s.site }).firewalls.map((f) => f.key));
    expect(keys.sort()).toEqual(model.boxes.filter((b) => b.connections.length).map((b) => b.key).sort());
  });

  it("says where addresses and gateway holders come from, with their ages", () => {
    const data = estate();
    expect(evidenceLine(data, data.middle!, new Date())).toBe(
      "Addresses come from the firewalls' own inventory (oldest read 3 d ago). Which device holds a gateway comes from 211 path records (oldest 4 d ago, newest 2 h ago); 1 of 10 devices read from the device (oldest read 24 h ago), the others not read from the switch itself.");
    const none = { ...data.middle!, devices: data.middle!.devices.slice(0, 2) };
    expect(evidenceLine(data, none, new Date())).toContain("211 path records (oldest 4 d ago, newest 2 h ago), not read from the switch itself.");
  });
});

describe("the simple map screen", () => {
  it("opens on the simple view and goes to the detailed one and back", async () => {
    themed();
    await canvas();
    expect(screen.getByRole("button", { name: "Simple" })).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(screen.getByRole("button", { name: "Detailed" }));
    expect(screen.queryByTestId("switch-canvas")).not.toBeInTheDocument();
    expect(screen.getByLabelText("Search name, address or network")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Simple" }));
    expect(screen.getByTestId("switch-canvas")).toBeInTheDocument();
  });

  it("shows one switch object with two ports, the icons, the standby copy, the third connection and the unknown box", async () => {
    themed();
    await canvas();
    const core = screen.getAllByTestId("switch-device-md-core");
    expect(core).toHaveLength(1);
    expect(core[0]).toHaveTextContent("SW-BRAVO");
    expect(core[0]).toHaveTextContent("2 switches, 16 firewalls, 1 load balancer pair, 2 ACI fabrics");
    expect(port("g-a")).toHaveTextContent("gateway 192.0.2.1");
    expect(port("g-b")).toHaveTextContent("gateway 192.0.2.33");
    expect(fw("a1")).toHaveTextContent("FW-TANGO-01");
    expect(fw("a1")).toHaveTextContent("cluster · has a standby copy");
    expect(screen.queryByText("FW-ECHO-99")).not.toBeInTheDocument();
    expect(fw("a7")).toHaveTextContent("also on SW-DELTA");
    expect(fw("a1").querySelector("[data-icon]")).toHaveAttribute("data-icon", "firewall");
    expect(screen.getByTestId("switch-device-md-aci1").querySelector("[data-icon]")).toHaveAttribute("data-icon", "aci");
    expect(within(screen.getByTestId("switch-device-md-aci1")).getByTestId("vendor-mark")).toHaveTextContent("ACI");
    expect(screen.getByTestId("switch-side:rt:md-int").querySelector("[data-mark]")).toHaveAttribute("data-mark", "?");
    const unknown = screen.getByRole("button", { name: "1 firewall whose switch is not known yet" });
    expect(screen.queryByRole("button", { name: "FW-UNIFORM-01" })).not.toBeInTheDocument();
    fireEvent.click(unknown);
    expect(screen.getByRole("button", { name: "FW-UNIFORM-01" })).toBeInTheDocument();
    expect(screen.getByTestId("switch-evidence")).toHaveTextContent("211 path records");
  });

  it("writes the addresses short at the opening and in full when pointed at", async () => {
    themed();
    await canvas();
    expect(pill("a1", "md-core")).toHaveTextContent(".10 .11");
    expect(pill("a2", "md-core")).toHaveTextContent(".42");
    fireEvent.mouseEnter(fw("a1"));
    expect(pill("a1", "md-core")).toHaveTextContent("192.0.2.10 +1");
    expect(pill("a1", "md-int")).toHaveTextContent("198.51.100.11");
    expect(pill("a2", "md-core")).toHaveTextContent(".42");
    const card = screen.getByTestId("switch-card");
    const rows = within(card).getByRole("table", { name: "Connections of this firewall" });
    expect(rows).toHaveTextContent("198.51.100.5");
    expect(rows).toHaveTextContent("192.0.2.11");
    expect(card).toHaveTextContent("has a standby copy: FW-ECHO-99 (3 of 4 addresses the same)");
    fireEvent.mouseLeave(fw("a1"));
    expect(screen.queryByTestId("switch-card")).not.toBeInTheDocument();
    expect(pill("a1", "md-core")).toHaveTextContent(".10 .11");
  });

  it("keeps what belongs to a pointed port, fades the rest and moves nothing", async () => {
    themed();
    await canvas();
    const places = () => [...screen.getByTestId("switch-canvas").querySelectorAll<HTMLElement>("button")].map((b) => `${b.style.left},${b.style.top}`);
    const before = places();
    fireEvent.mouseEnter(port("g-a"));
    expect([faded(fw("a1")), faded(fw("a2")), faded(fw("a3")), faded(fw("b1"))]).toEqual([false, false, true, true]);
    expect([faded(port("g-a")), faded(port("g-b")), faded(port("g-out"))]).toEqual([false, true, false]);
    expect(faded(screen.getByTestId("switch-device-md-int"))).toBe(false);
    expect(faded(screen.getByTestId("switch-device-md-aci2"))).toBe(true);
    expect(places()).toEqual(before);
    const card = screen.getByTestId("switch-card");
    expect(card).toHaveTextContent("gateway 192.0.2.1");
    expect(card).toHaveTextContent("network 192.0.2.1/27");
    expect(card).toHaveTextContent("137 path records name this device; not read from the switch itself");
    expect(card).toHaveTextContent("2 path records name another device for this gateway.");
    expect(card).toHaveTextContent("shown together; not proven to be a pair");
    const table = within(card).getByRole("table", { name: "Firewalls on this gateway" });
    for (const text of ["192.0.2.10", "eth1", "192.0.2.42, 192.0.2.43", "102 routes · default route", "FW-TANGO-01 · vsys2", "32 routes"]) {
      expect(table).toHaveTextContent(text);
    }
    fireEvent.mouseLeave(port("g-a"));
    expect(faded(fw("b1"))).toBe(false);
  });

  it("points by focus, keeps by a tap or Enter with the unit's side panel, and clears on Esc", async () => {
    themed();
    await canvas();
    fireEvent.focus(fw("b1"));
    expect(screen.getByTestId("switch-card")).toHaveAttribute("data-kept", "false");
    expect(faded(fw("a1"))).toBe(true);
    fireEvent.blur(fw("b1"));
    expect(screen.queryByTestId("switch-card")).not.toBeInTheDocument();

    fireEvent.click(fw("a1"));
    fireEvent.mouseLeave(fw("a1"));
    expect(screen.getByTestId("switch-card")).toHaveAttribute("data-kept", "true");
    expect(within(screen.getByTestId("map-panel")).getByRole("heading", { name: /FW-TANGO-01/ })).toBeInTheDocument();
    fireEvent.mouseEnter(fw("b1"));
    expect(faded(fw("b1"))).toBe(true);
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByTestId("switch-card")).not.toBeInTheDocument();
    expect(screen.queryByTestId("map-panel")).not.toBeInTheDocument();
    expect(faded(fw("b1"))).toBe(false);

    fireEvent.keyDown(screen.getByTestId("switch-device-md-core").querySelector("button")!, { key: "Enter" });
    expect(screen.getByTestId("switch-card")).toHaveAttribute("data-kept", "true");
    expect(screen.getByTestId("switch-card")).toHaveTextContent("SW-BRAVO");
    expect(within(screen.getByTestId("map-panel")).getByRole("heading", { name: "SW-BRAVO" })).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("switch-canvas"));
    expect(screen.queryByTestId("switch-card")).not.toBeInTheDocument();
  });

  it("opens another site from its closed box", async () => {
    themed();
    await canvas();
    expect(screen.getByTestId("switch-site")).toHaveTextContent("North");
    fireEvent.click(screen.getByRole("button", { name: /South, 2 firewalls/ }));
    expect(screen.getByTestId("switch-site")).toHaveTextContent("South");
    expect(screen.getByTestId("switch-fw-cl-s1")).toBeInTheDocument();
    expect(screen.queryByTestId("switch-fw-cl-a1")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /North, 20 firewalls/ })).toBeInTheDocument();
  });

  it("colours only through the theme's tokens, so the dark theme follows", async () => {
    themed();
    await canvas();
    const html = screen.getByTestId("switch-view").innerHTML;
    expect(html).not.toMatch(/#[0-9a-f]{6}\b|rgb\(/i);
    expect(html).toContain("var(--nx-rdw)");
    expect(html).toContain("var(--nx-attention)");
  });

  it("draws 80 firewalls and 45 middle devices", async () => {
    getTopologyMap.mockResolvedValue(large());
    themed();
    await canvas();
    expect(screen.getAllByTestId(/^switch-fw-/).length).toBeGreaterThan(70);
  });

  it("shows today's map with the reason when the answer has no middle", async () => {
    const data = estate();
    getTopologyMap.mockResolvedValue({ ...data, middle: undefined });
    const first = themed();
    expect(await screen.findByTestId("map-no-simple")).toHaveTextContent("this server does not say what stands between the firewalls");
    expect(screen.queryByTestId("switch-canvas")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Simple" })).not.toBeInTheDocument();
    expect(screen.getByLabelText("Search name, address or network")).toBeInTheDocument();
    first.unmount();
    getTopologyMap.mockResolvedValue({ ...data, middle: { ...data.middle!, status: "NONE" } });
    themed();
    expect(await screen.findByTestId("map-no-simple")).toHaveTextContent("no path record and no device read says what stands between");
    expect(screen.queryByTestId("switch-canvas")).not.toBeInTheDocument();
  });
});

// ---- search, filters, the traced path, the list and the panel on the simple map --------------------------------------

const hop = (hop_index: number, node_id: string, nextHop: string | null) => ({
  hop_index, node_id, ingress: { segment_id: null }, egress: { segment_id: null }, verdict: "ALLOWED",
  verdict_reason: "FIRST_MATCHING_RULE", route: nextHop ? { next_hop: nextHop } : null,
});
/** Through three units of one device, the core switch, a step with no known device and into the other site. */
const PATH = {
  status: "COMPUTED", snapshot_id: "tps-1", verdict: "ALLOWED", verdict_reason: "FIRST_MATCHING_RULE", blocking_hop: null,
  ingress: { ingress_mode: "AUTO", ingress_status: "RESOLVED", candidates: [] },
  branches: [{
    branch_id: "b1", verdict: "ALLOWED", verdict_reason: "FIRST_MATCHING_RULE", termination: "DELIVERED", blocking_hop_index: null, warnings: [],
    hops: [hop(1, "n-a1", null), hop(2, "n-a1v", null), hop(3, "n-a1w", "192.0.2.1"), hop(4, "n-a3", "192.0.2.250"), hop(5, "n-s1", null)],
  }],
} as unknown as PathResult;

function withThirdUnit(): TopologyMapResponse {
  const data = estate();
  return { ...data, nodes: [...data.nodes, node("n-a1w", "cisco_asa", "FW-TANGO-01", { cluster_member_ref: clusterOf("n-a1"), context: "vsys3" })] };
}

const search = (value: string) => fireEvent.change(screen.getByLabelText("Search name, address or network"), { target: { value } });
const summary = () => screen.getByTestId("map-search-summary");
const chip = (group: string, name: RegExp) => within(screen.getByRole("group", { name: group })).getByRole("button", { name });

describe("search, filters and the traced path on the simple map", () => {
  it("lights a gateway, an interface address, a firewall and a middle device, and counts what it counts", async () => {
    themed();
    await canvas();
    search("192.0.2.33");
    expect(summary()).toHaveTextContent("1 match: 1 gateway");
    expect(port("g-b")).toHaveAttribute("data-match", "true");
    expect([faded(port("g-b")), faded(port("g-a"))]).toEqual([false, true]);
    search("192.0.2.42");
    expect(summary()).toHaveTextContent("2 matches: 2 firewalls");
    expect(fw("a1")).toHaveAttribute("data-match", "true");
    expect([faded(fw("a1")), faded(fw("a2")), faded(fw("b1"))]).toEqual([false, false, true]);
    search("sw-delta");
    expect(summary()).toHaveTextContent("1 match: 1 device in between");
    expect(screen.getByTestId("switch-device-md-atm")).toHaveAttribute("data-match", "true");
    search("");
    expect(faded(fw("b1"))).toBe(false);
  });

  it("names a hit in another site or in the closed box, with a button that opens it", async () => {
    themed();
    await canvas();
    search("UNIFORM");
    expect(screen.getByRole("list", { name: "Matches not drawn here" })).toHaveTextContent("FW-UNIFORM-01 among the firewalls whose switch is not known yet");
    fireEvent.click(screen.getByRole("button", { name: "Open that list" }));
    expect(screen.getByRole("button", { name: "FW-UNIFORM-01" })).toHaveAttribute("data-match", "true");
    search("SIERRA-01");
    expect(screen.getByRole("list", { name: "Matches not drawn here" })).toHaveTextContent("FW-SIERRA-01 in South");
    fireEvent.click(screen.getByRole("button", { name: "Open South" }));
    expect(screen.getByTestId("switch-site")).toHaveTextContent("South");
    expect(fw("s1")).toHaveAttribute("data-match", "true");
  });

  it("fades what a type or vendor filter leaves out", async () => {
    themed();
    await canvas();
    fireEvent.click(chip("Product type filter", /^Switch$/));
    expect([faded(fw("a1")), faded(screen.getByTestId("switch-device-md-core")), faded(screen.getByTestId("switch-device-md-aci1"))]).toEqual([true, false, true]);
    fireEvent.click(chip("Product type filter", /^Switch$/));
    fireEvent.click(chip("Vendor filter", /Palo Alto/));
    expect([faded(fw("a4")), faded(fw("a1")), faded(screen.getByTestId("switch-device-md-core"))]).toEqual([false, true, false]);
    expect(summary()).toHaveTextContent("pass the filters");
  });

  it("lays the path over the map: hops once per device, the device in between, an unknown step and the other site", async () => {
    getTopologyMap.mockResolvedValue(withThirdUnit());
    vi.mocked(api.queryPath).mockReset().mockResolvedValue(PATH);
    themed();
    await canvas();
    fireEvent.change(screen.getByLabelText("Source"), { target: { value: "198.51.100.130" } });
    fireEvent.change(screen.getByLabelText("Destination"), { target: { value: "203.0.113.9" } });
    fireEvent.click(screen.getByRole("button", { name: "Trace on the map" }));
    await screen.findByTestId("map-path");
    expect(screen.getAllByTestId("switch-fw-cl-a1")).toHaveLength(1);
    expect(fw("a1")).toHaveTextContent("hop 1–3");
    expect(fw("a3")).toHaveTextContent("hop 4");
    expect([faded(fw("a1")), faded(fw("a3")), faded(fw("b1"))]).toEqual([false, false, true]);
    expect(faded(screen.getByTestId("switch-device-md-core"))).toBe(false);
    expect(faded(screen.getByTestId("switch-device-md-aci1"))).toBe(true);
    const steps = screen.getByRole("list", { name: "Between the firewalls of the path" });
    expect(steps).toHaveTextContent("FW-TANGO-01 — SW-BRAVO (gateway 192.0.2.1) — FW-TANGO-03");
    expect(steps).toHaveTextContent("FW-TANGO-03 — device in between not known — FW-SIERRA-01");
    expect(screen.getByRole("button", { name: /South, 2 firewalls/ })).toHaveTextContent("on the traced path: hop 5");
    fireEvent.click(screen.getByRole("button", { name: /South, 2 firewalls/ }));
    expect(fw("s1")).toHaveTextContent("hop 5");
  });

  it("draws a plain line with words for a step with no known device between two cards of one site", async () => {
    vi.mocked(api.queryPath).mockReset().mockResolvedValue({
      ...PATH, branches: [{ ...PATH.branches[0], hops: [hop(1, "n-a1", "192.0.2.250"), hop(2, "n-a3", null)] }],
    } as unknown as PathResult);
    themed();
    await canvas();
    fireEvent.change(screen.getByLabelText("Source"), { target: { value: "198.51.100.130" } });
    fireEvent.change(screen.getByLabelText("Destination"), { target: { value: "203.0.113.9" } });
    fireEvent.click(screen.getByRole("button", { name: "Trace on the map" }));
    expect(await screen.findByTestId("switch-unknown-step")).toHaveTextContent("device in between not known");
    expect(document.querySelector('[data-line="unknown:0"]')).not.toBeNull();
  });

  it("lists the middle devices with their gateways, firewalls, evidence and age", async () => {
    themed();
    await canvas();
    fireEvent.click(screen.getByRole("button", { name: "List" }));
    const table = screen.getByRole("table", { name: "Devices between the firewalls" });
    const row = (name: string) => within(table).getByRole("button", { name }).closest("tr")!;
    for (const text of ["switch", "192.0.2.1, 192.0.2.33", "16", "path records", "oldest of all path records 4 d ago"]) {
      expect(row("SW-BRAVO")).toHaveTextContent(text);
    }
    expect(row("SW-SIERRA")).toHaveTextContent("read from the device");
    expect(row("SW-SIERRA")).toHaveTextContent("read 24 h ago");
  });

  it("opens a side panel for a middle device with gateways, firewalls, neighbours and evidence", async () => {
    themed();
    await canvas();
    fireEvent.click(screen.getByTestId("switch-device-md-core").querySelector("button")!);
    const panel = screen.getByTestId("map-panel");
    expect(within(panel).getByRole("table", { name: "Gateways of this device" })).toHaveTextContent("192.0.2.33");
    const attached = within(panel).getByRole("table", { name: "Attached firewalls" });
    expect(attached).toHaveTextContent("FW-TANGO-01");
    expect(attached).toHaveTextContent("192.0.2.10");
    expect(within(panel).getByRole("button", { name: "LB-LIMA" })).toBeInTheDocument();
    expect(panel).toHaveTextContent("not read from the switch itself");
  });
});
