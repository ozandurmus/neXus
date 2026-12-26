import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import * as api from "../src/auth/adminApi";
import type { PathResult, TopologyMapNode, TopologyMapResponse, TopologyMiddle, TopologyMiddleDevice } from "../src/auth/adminApi";
import * as labelsApi from "../src/modules/platform-shared/labelsApi";
import { NetworkMapPanel, coverageLines, shortCountsLine } from "../src/product-modules/policy/networkmap/NetworkMapPanel";
import { cardPlace } from "../src/product-modules/policy/networkmap/SwitchCard";
import { makeWord } from "../src/shared-domain/ProductIcons";
import { deviceType } from "../src/product-modules/policy/networkmap/mapModel";
import { UnitBadge } from "../src/product-modules/policy/pathanalysis/HopUnit";
import { evidenceLine, reasonLines } from "../src/product-modules/policy/networkmap/SwitchView";
import { CARD_WIDTH, MARGIN, PITCH, TALL_WIDTH, layoutSwitches, type Rect, type SwitchLayout } from "../src/product-modules/policy/networkmap/switchLayout";
import { corePairs } from "../src/product-modules/policy/networkmap/corePair";
import { buildSwitchModel, fitName, shortAddress, siteGroups, unplacedBalancers } from "../src/product-modules/policy/networkmap/switchModel";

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
    networks_of: [{ device_id: "md-s", network_id: "ts-s", address: "192.0.2.161", evidence: "DEVICE_READ", floating: false }],
    next_hops: [{ device_id: "md-s", address: "192.0.2.171", holder_id: "n-s1", default: true }],
    coverage: [{ kind: "switch", read: 2, drawn: 1, not_drawn: { NO_NETWORK_IN_MAP: 1 } }],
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
/** Every firewall asked for, so that no box under a core stays closed. */
const everything = (model: ReturnType<typeof modelOf>) => new Set(model.boxes.map((b) => `fw:${b.key}`));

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
          for (const layout of [layoutSwitches(model, { width, site }), layoutSwitches(model, { width, site, reveal: everything(model) })]) {
            expect(crossings(layout)).toEqual([]);
            expect(overlaps(layout)).toEqual([]);
          }
        }
      }
    }
  });

  it("wraps rows to the width and still draws every firewall once", () => {
    const model = modelOf(large());
    const layout = layoutSwitches(model, { width: 1100, reveal: everything(model) });
    const rows = new Set(layout.firewalls.map((f) => f.y));
    expect(rows.size).toBeGreaterThan(3);
    expect(Math.max(...layout.firewalls.map((f) => f.x + f.width))).toBeLessThanOrEqual(layout.width);
    const keys = siteGroups(model)
      .flatMap((s) => layoutSwitches(model, { width: 1100, site: s.site, reveal: everything(model) }).firewalls.map((f) => f.key));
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
    expect(card).toHaveTextContent("FW-TANGO-01");
    expect(card).toHaveTextContent("has a standby copy: FW-ECHO-99");
    expect(card).toHaveTextContent("gateway 198.51.100.5");
    expect(card).toHaveTextContent("192.0.2.11");
    expect(within(card).queryByRole("table")).not.toBeInTheDocument();
    fireEvent.mouseLeave(fw("a1"));
    expect(screen.queryByTestId("switch-card")).not.toBeInTheDocument();
    expect(pill("a1", "md-core")).toHaveTextContent(".10 .11");

    fireEvent.click(fw("a1"));
    const panel = screen.getByTestId("map-panel");
    const rows = within(panel).getByRole("table", { name: "Connections of this firewall" });
    expect(rows).toHaveTextContent("198.51.100.5");
    expect(rows).toHaveTextContent("192.0.2.11");
    expect(panel).toHaveTextContent("has a standby copy: FW-ECHO-99 (3 of 4 addresses the same)");
    expect(within(panel).getByRole("button", { name: "Panel: vsys2" })).toBeEnabled();
    fireEvent.click(within(panel).getByRole("button", { name: "Panel: vsys2" }));
    expect(screen.getByTestId("map-panel")).toHaveTextContent("Panel: main");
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
    expect(card).toHaveTextContent("2 path records name another device");
    expect(card).toHaveTextContent("shown together; not proven to be a pair");
    fireEvent.click(port("g-a"));
    expect(screen.queryByTestId("switch-card")).not.toBeInTheDocument();
    const panel = screen.getByTestId("map-panel");
    expect(panel).toHaveTextContent("137 path records name this device; not read from the switch itself");
    expect(panel).toHaveTextContent("2 path records name another device for this gateway.");
    const table = within(panel).getByRole("table", { name: "Firewalls on this gateway" });
    for (const text of ["192.0.2.10", "eth1", "192.0.2.42, 192.0.2.43", "102 routes · default route", "FW-TANGO-01 · vsys2", "32 routes"]) {
      expect(table).toHaveTextContent(text);
    }
    fireEvent.mouseLeave(port("g-a"));
    fireEvent.click(within(panel).getByRole("button", { name: "Close the panel" }));
    expect(faded(fw("b1"))).toBe(false);
  });

  it("points by focus, keeps by a tap or Enter with the unit's side panel, and clears on Esc", async () => {
    themed();
    await canvas();
    fireEvent.focus(fw("b1"));
    expect(screen.getByRole("tooltip")).toHaveTextContent("FW-JULIET-01");
    expect(faded(fw("a1"))).toBe(true);
    fireEvent.blur(fw("b1"));
    expect(screen.queryByTestId("switch-card")).not.toBeInTheDocument();

    fireEvent.mouseEnter(fw("a1"));
    fireEvent.click(fw("a1"));
    // One panel for one click: the side panel, and the short card is gone.
    expect(screen.queryByTestId("switch-card")).not.toBeInTheDocument();
    expect(screen.getAllByTestId("map-panel")).toHaveLength(1);
    fireEvent.mouseLeave(fw("a1"));
    expect(within(screen.getByTestId("map-panel")).getByRole("heading", { name: /FW-TANGO-01/ })).toBeInTheDocument();
    fireEvent.mouseEnter(fw("b1"));
    expect(faded(fw("b1"))).toBe(true);
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByTestId("switch-card")).not.toBeInTheDocument();
    expect(screen.queryByTestId("map-panel")).not.toBeInTheDocument();
    expect(faded(fw("b1"))).toBe(false);

    fireEvent.keyDown(screen.getByTestId("switch-device-md-core").querySelector("button")!, { key: "Enter" });
    expect(screen.queryByTestId("switch-card")).not.toBeInTheDocument();
    expect(within(screen.getByTestId("map-panel")).getByRole("heading", { name: "SW-BRAVO" })).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("switch-canvas"));
    expect(screen.queryByTestId("map-panel")).not.toBeInTheDocument();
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
    // The core's own firewalls are drawn; those of a closed box under it are counted on the box.
    expect(screen.getAllByTestId(/^switch-fw-/).length).toBeGreaterThanOrEqual(60);
    expect(screen.getAllByTestId("map-box-count").length).toBeGreaterThan(10);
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
const openTrace = () => fireEvent.click(screen.getByRole("button", { name: /^Trace a path/ }));
const openFilters = () => fireEvent.click(screen.getByRole("button", { name: /^Filters/ }));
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
    openFilters();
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
    openTrace();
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
    openTrace();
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

// ---- the drawing's own shape: names, margins, balancers without a place, one panel ---------------------------------

const LONG_FW = "FW-TANGO-EXTRAORDINARILY-LONG-PERIMETER-FIREWALL-NAME-0042";
const lonely = (i: number) => device(`md-x${nn(i)}`, "load_balancer", `LB-LONELY-${nn(i)}`, { site: i % 2 ? "North" : null });

/** The estate with 40 load balancers nothing links to, and a pair with long member names on the outside switch. */
function crowded(): TopologyMapResponse {
  const data = estate();
  const m = data.middle!;
  const members = ["LB-PERIMETER-APPLICATION-DELIVERY-01", "LB-PERIMETER-APPLICATION-DELIVERY-02"];
  return {
    ...data,
    nodes: data.nodes.map((n) => (n.node_id === "n-a2" ? node("n-a2", "check_point", LONG_FW) : n)),
    middle: {
      ...m,
      devices: [
        ...m.devices.map((d) => (d.id === "md-lb1" ? { ...d, members, name: members.join(" / ") } : d)),
        ...Array.from({ length: 40 }, (_, i) => lonely(i)),
      ],
    },
  };
}

/** One switch pair with 25 firewalls on it. */
function onePair(): TopologyMapResponse {
  const data = estate();
  const nodes = Array.from({ length: 25 }, (_, i) => node(`n-p${i}`, VENDORS[i % 4], `FW-TANGO-${nn(i)}`));
  return {
    ...data, nodes,
    middle: {
      ...data.middle!, devices: [device("md-core", "switch", "SW-BRAVO")], gateways: [gateway("g-a", "md-core", "192.0.2.1")],
      attachments: nodes.map((n, i) => attach("g-a", n.node_id, `192.0.2.${10 + i}`)), links: [], standby_copies: [],
      unit_sites: nodes.map((n) => ({ node_id: n.node_id, site: "North" })),
    },
  };
}

/** Boxes that touch the frame's margin, and address pills that lie on a box or on each other. */
function crowding(layout: SwitchLayout): string[] {
  const out = boxesOf(layout).filter((b) => b.x < MARGIN || b.x + b.width > layout.width - MARGIN).map((b) => `${b.what} at the edge`);
  const pills = layout.pills.map((p) => ({ what: p.id, x: p.x - CARD_WIDTH / 2, y: p.y - 9, width: CARD_WIDTH, height: 18 }));
  pills.forEach((pill, i) => {
    for (const other of [...boxesOf(layout), ...pills.slice(i + 1)]) if (enters(pill, other)) out.push(`${pill.what} over ${other.what}`);
  });
  return out;
}

/** What the drawing has to stand in at screens 1280, 1440 and 1920 px wide. */
const CANVAS_WIDTHS = [1000, 1160, 1640];

describe("the simple map matches the drawing", () => {
  it("fits a name in two lines, breaking only after a separator and ending with an ellipsis", () => {
    expect(fitName("FW-TANGO-04", 16)).toEqual(["FW-TANGO-04"]);
    expect(fitName("FW-TANGO-04", 10)).toEqual(["FW-TANGO-", "04"]);
    expect(fitName("ABCDEFGHIJKLMN", 10)).toEqual(["ABCDEFGHI\u2026"]);
    expect(fitName("LB-PERIMETER-APPLICATION +1", 10)).toEqual(["LB-", "PERIME\u2026 +1"]);
    const long = fitName(LONG_FW, 10);
    expect(long).toEqual(["FW-TANGO-", "EXTRAORDI\u2026"]);
    expect(long.every((line) => line.length <= 10)).toBe(true);
  });

  it("keeps the margin and lets no label lie on another at 1280, 1440 and 1920 px screens", () => {
    for (const data of [estate(), large(), crowded(), onePair()]) {
      const model = modelOf(data);
      for (const width of CANVAS_WIDTHS) {
        for (const { site } of siteGroups(model)) {
          const layout = layoutSwitches(model, { width, site });
          expect([...crowding(layout), ...overlaps(layout), ...crossings(layout)]).toEqual([]);
        }
      }
    }
  });

  it("draws one switch pair with 25 firewalls, each once", () => {
    const layout = layoutSwitches(modelOf(onePair()), { width: 1000 });
    expect(layout.devices).toHaveLength(1);
    expect(layout.firewalls).toHaveLength(25);
    expect(layout.sides).toEqual([]);
  });

  it("lists load balancers nothing holds in closed boxes, those without a site apart from those with one", async () => {
    const model = modelOf(crowded());
    expect(unplacedBalancers(model).size).toBe(40);
    const layout = layoutSwitches(model, { width: 1160 });
    expect(layout.unplaced).toHaveLength(40);
    expect(layout.sides.flatMap((s) => s.deviceIds).filter((id) => id.startsWith("md-x"))).toEqual([]);
    // Not a site of its own either.
    expect(siteGroups(model).map((s) => s.site)).toEqual(["North", "South"]);

    getTopologyMap.mockResolvedValue(crowded());
    themed();
    await canvas();
    const head = screen.getByRole("button", { name: "Load balancers without a known place (20)" });
    expect(head).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByText("LB-LONELY-08")).not.toBeInTheDocument();
    fireEvent.click(head);
    const list = screen.getByRole("list", { name: "Load balancers without a known place" });
    expect(within(list).getAllByRole("button")).toHaveLength(20);
    expect(within(list).getByRole("button", { name: /LB-LONELY-08/ }))
      .toHaveTextContent("no record names its site; no network of it is on the map and no default gateway of it was read");
    fireEvent.click(screen.getByRole("button", { name: "Load balancers with a site but no known holder (20)" }));
    const sited = screen.getByRole("list", { name: "Load balancers with a site but no known holder" });
    expect(within(sited).getByRole("button", { name: /LB-LONELY-07/ })).toHaveTextContent("North: no network of it is on the map");
    fireEvent.click(within(list).getByRole("button", { name: /LB-LONELY-08/ }));
    expect(within(screen.getByTestId("map-panel")).getByRole("heading", { name: "LB-LONELY-08" })).toBeInTheDocument();
  });

  it("keeps long names inside their boxes and gives them in full on hover and to a screen reader", async () => {
    getTopologyMap.mockResolvedValue(crowded());
    themed();
    await canvas();
    const lines = [...within(fw("a2")).getByTestId("map-name").children].map((line) => line.textContent!);
    expect(lines).toHaveLength(2);
    expect(lines.join("")).toContain("\u2026");
    expect(fw("a2").getAttribute("aria-label")).toContain(LONG_FW);
    fireEvent.mouseEnter(fw("a2"));
    expect(screen.getByTestId("switch-card")).toHaveTextContent(LONG_FW);
    fireEvent.mouseLeave(fw("a2"));

    const side = screen.getByTestId("switch-side:lb:md-int");
    const title = within(side).getByTestId("map-name");
    expect(title.children.length).toBeLessThanOrEqual(2);
    expect(title).toHaveTextContent("+1");
    expect(side.getAttribute("aria-label")).toContain("LB-PERIMETER-APPLICATION-DELIVERY-02");
    fireEvent.mouseEnter(side);
    expect(screen.getByTestId("switch-card")).toHaveTextContent("LB-PERIMETER-APPLICATION-DELIVERY-01 / LB-PERIMETER-APPLICATION-DELIVERY-02");
  });

  it("says 'make not known' instead of drawing a question mark box", async () => {
    expect(makeWord("other_vendor")).toBe("make not known");
    expect(makeWord("")).toBe("make not known");
    expect(makeWord("palo_alto")).not.toBe("make not known");
    themed();
    await canvas();
    const side = screen.getByTestId("switch-side:rt:md-int");
    expect(side).toHaveTextContent("make not known");
    expect(screen.getAllByTestId("vendor-mark").map((mark) => mark.textContent)).not.toContain("?");
    fireEvent.mouseEnter(side);
    expect(screen.getByTestId("switch-card")).toHaveTextContent("make not known");
  });

  it("lists the reasons the answer gives under the firewalls without a known switch, which stands last", async () => {
    const data = estate();
    const middle = { ...data.middle!, left_out: { no_record: 3, records_disagree: 1, later_reason: 2 }, records_dropped: 4 } as TopologyMiddle;
    expect(reasonLines(middle)).toEqual([
      "3 gateways not drawn: no path record or device read names a device",
      "2 gateways not drawn: later_reason",
      "1 gateway not drawn: the path records disagree on the device",
      "4 path records set aside: several firewalls answer one of its hops differently",
    ]);
    getTopologyMap.mockResolvedValue({ ...data, middle });
    themed();
    await canvas();
    expect(screen.getByRole("list", { name: "Why" })).toHaveTextContent("3 gateways not drawn");
    const box = screen.getByRole("button", { name: "1 firewall whose switch is not known yet" });
    expect(screen.getByTestId("switch-evidence").compareDocumentPosition(box) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it("says an empty answer has nothing to draw", async () => {
    const data = estate();
    getTopologyMap.mockResolvedValue({
      ...data, nodes: [],
      middle: { ...data.middle!, devices: [], gateways: [], attachments: [], links: [], unit_sites: [], standby_copies: [] },
    });
    themed();
    expect(await screen.findByText("No unit in the snapshot")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /without a known place|not known yet/ })).not.toBeInTheDocument();
  });

  it("draws a masked answer with what the server masked and keeps wide addresses inside a pill", async () => {
    vi.mocked(api.responsesAreMasked).mockReturnValue(true);
    const data = estate();
    const m = data.middle!;
    getTopologyMap.mockResolvedValue({
      ...data,
      nodes: data.nodes.map((n, i) => ({ ...n, members: n.members.map((x, j) => ({ ...x, hostname: `FW-ROMEO-${nn(i)}-${j}` })) })),
      middle: {
        ...m, devices: m.devices.map((d, i) => ({ ...d, name: `DEV-ROMEO-${nn(i)}`, members: [`DEV-ROMEO-${nn(i)}`], site: "Site 1" })),
        attachments: m.attachments.map((a) => ({ ...a, address: a.address && "[REDACTED_IP]" })),
        unit_sites: m.unit_sites.map((u) => ({ ...u, site: "Site 1" })),
      },
    });
    themed();
    await canvas();
    // The masked hint of the trace form names an example of its own, so the drawing is what is read here.
    const drawing = screen.getByTestId("switch-view");
    expect(drawing.textContent).not.toContain("SW-BRAVO");
    expect(drawing.textContent).not.toContain("FW-TANGO");
    expect(screen.getByTestId("switch-site")).toHaveTextContent("Site 1");
    const address = pill("a1", "md-core");
    expect(address).toHaveTextContent("[REDACTED_IP]");
    expect(address.style.maxWidth).toBe(`${CARD_WIDTH}px`);
    vi.mocked(api.responsesAreMasked).mockReturnValue(false);
  });

  it("never puts the short card left of the drawing's frame", () => {
    const view = { width: 1280, height: 1000 };
    expect(cardPlace({ x: 400, y: 200 }, view, 260)).toMatchObject({ left: 416, top: 216, width: 320 });
    expect(cardPlace({ x: 1200, y: 900 }, view, 260)).toMatchObject({ left: 864, bottom: 116 });
    expect(cardPlace({ x: 300, y: 200 }, { width: 640, height: 800 }, 260).left).toBe(268);
  });

  it("puts the counts in one short line with the rest behind it", async () => {
    const data = estate();
    expect(shortCountsLine(data, new Date())).toBe(`${data.counts!.units} units on the map · oldest device data 3 d ago · map built 12 h ago`);
    expect(shortCountsLine({ ...data, counts: { ...data.counts!, units_without_routes: 2 }, cut: { units: 5, networks: 0, links: 0, exits: 0 } }, new Date()))
      .toContain("1 gap in what was read · drawing cut to its size limit, +5 more units not shown");
    themed();
    await canvas();
    expect(screen.getByTestId("map-counts").getAttribute("title")).toContain("firewall devices read");
  });
});

describe("one box per device, the internet side, no empty box", () => {
  /** The estate with a gateway no device is known for, on seven firewalls, and a switch nothing hangs under. */
  function withUnknown(): TopologyMapResponse {
    const data = estate();
    const middle = data.middle!;
    return {
      ...data,
      middle: {
        ...middle,
        devices: [...middle.devices, device("md-u", "unknown", "", { name: null as unknown as string, vendor: "", members: [], evidence: "NONE", records: 0 }),
          device("md-e", "switch", "SW-EMPTY")],
        gateways: [...middle.gateways, gateway("g-u", "md-u", "198.51.100.254", { outside: true, evidence: "NONE", records: 0 }),
          gateway("g-e", "md-e", "192.0.2.193")],
        attachments: [...middle.attachments, ...A.map((i) => attach("g-u", `n-a${i}`, `198.51.100.${60 + i}`, 200, { default_route: true })),
          ...A.map((i) => attach("g-e", `n-a${i}`, `192.0.2.${200 + i}`, 1))],
      },
    };
  }

  it("draws the unknown gateway as a dashed box at the top that claims no name or vendor", async () => {
    getTopologyMap.mockResolvedValue(withUnknown());
    themed();
    await canvas();
    const box = screen.getByTestId("switch-device-md-u");
    expect(box.getAttribute("style")).toContain("dashed");
    // The accessible name is the whole text: the box's own lines are fitted to its width. No vendor follows it.
    expect(within(box).getAllByRole("button")[0].getAttribute("aria-label"))
      .toBe("Device not known: gateway 198.51.100.254: 7 firewalls send to it");
    const model = modelOf(withUnknown());
    const layout = layoutSwitches(model, { width: 1520 });
    const top = Math.min(...layout.devices.map((d) => d.y));
    expect(layout.devices.find((d) => d.id === "md-u")!.y).toBe(top);
  });

  it("names up to three firewalls in a box none of them hangs under, and draws no line across a box", () => {
    const layout = layoutSwitches(modelOf(withUnknown()), { width: 1520 });
    expect(layout.devices.find((d) => d.id === "md-e")!.elsewhere).toHaveLength(7);
    expect(layout.devices.find((d) => d.id === "md-u")!.elsewhere).toEqual([]);
    expect(crossings(layout)).toEqual([]);
    expect(overlaps(layout)).toEqual([]);
  });

  it("writes the names with the rest counted", async () => {
    getTopologyMap.mockResolvedValue(withUnknown());
    themed();
    await canvas();
    expect(within(screen.getByTestId("switch-device-md-e")).getByTestId("map-box-firewalls").textContent)
      .toMatch(/^FW-TANGO-01, FW-TANGO-02, FW-TANGO-03, \+4 more$/);
  });
});

// ---- read devices attached by network -------------------------------------------------------------------------------

/** A box of load balancers stands in the two firewalls' row, between their cards, with a short line to each. */
function expectBetween(layout: SwitchLayout, box: SwitchLayout["sides"][number], a: string, b: string) {
  const cards = [a, b].map((key) => layout.firewalls.find((f) => f.key === key)!);
  expect(cards.map((c) => c.y)).toEqual([box.y, box.y]);
  expect(cards.map((c) => Math.abs(c.x - box.x))).toEqual([PITCH, PITCH]);
  expect(layout.lines.filter((l) => l.ends.includes(box.id)).map((l) => l.ends[1]).sort()).toEqual([`fw:${a}`, `fw:${b}`]);
  expect(box.alsoOn).toEqual([]);
}

/** The estate with what a newer server adds: load balancers and a switch that stand in networks of the map. */
function standing(): TopologyMapResponse {
  const base = estate();
  const middle = base.middle!;
  const stand = (device_id: string, network_id: string, address: string) =>
    ({ device_id, network_id, address, evidence: "DEVICE_READ", floating: false });
  const hop = (device_id: string, address: string, holder_id: string) => ({ device_id, address, holder_id, default: true });
  return {
    ...base,
    networks: [
      { segment_id: "ts-a", segment_kind: "SHARED", network: "192.0.2.1/27", node_ids: ["n-a1", "n-a2"] },
      { segment_id: "ts-b", segment_kind: "SHARED", network: "192.0.2.33/27", node_ids: ["n-b1"] },
    ],
    middle: {
      ...middle,
      devices: [
        ...middle.devices, device("md-lb3", "load_balancer", "LB-NOVEMBER"), device("md-lb4", "load_balancer", "LB-OSCAR", { vendor: "citrix_adc" }),
        device("md-new", "switch", "SW-TANGO", { evidence: "DEVICE_READ" }),
      ],
      // The default next hop of a read device comes as a link with no record, to a device or to a firewall unit.
      links: [...middle.links, { a: "md-lb3", b: "n-b1", records: 0 }, { a: "md-core", b: "md-lb4", records: 0 }],
      networks_of: [
        stand("md-lb1", "ts-a", "192.0.2.4"), stand("md-lb2", "ts-a", "192.0.2.5"), stand("md-lb3", "ts-b", "192.0.2.36"),
        stand("md-lb4", "ts-b", "192.0.2.37"), stand("md-new", "ts-a", "192.0.2.6"),
      ],
      next_hops: [hop("md-lb1", "192.0.2.1", "md-core"), hop("md-lb3", "192.0.2.51", "n-b1"), hop("md-lb4", "192.0.2.33", "md-core")],
      coverage: [
        { kind: "switch", read: 1, drawn: 1, not_drawn: {} },
        { kind: "load_balancer", read: 6, drawn: 4, not_drawn: { NO_NETWORK_IN_MAP: 2 } },
      ],
    },
  };
}

describe("read devices drawn by the network they stand in", () => {
  beforeEach(() => { getTopologyMap.mockResolvedValue(standing()); });
  const layoutOf = () => layoutSwitches(modelOf(standing()), { width: 1520 });

  it("draws one box for a network two firewalls share, and no box for one a single firewall holds", () => {
    const layout = layoutOf();
    const nets = layout.sides.filter((s) => s.network);
    expect(nets.map((s) => [s.id, [...s.deviceIds].sort()])).toEqual([["side:lb:net:ts-a", ["md-lb1", "md-lb2"]]]);
    expectBetween(layout, nets[0], "cl-a1", "cl-a2");
    expect([...modelOf(standing()).hosted]).toEqual([["md-lb3", "fw:cl-b1"], ["md-lb4", "fw:cl-b1"]]);
    expect(layout.unplaced).not.toContain("md-lb3");
    expect(layout.ports.map((p) => p.port)).not.toContain("none:md-lb3");
    expect(layout.lines.map((l) => l.id).filter((id) => /md-lb3|md-lb4/.test(id))).toEqual([]);
    expect(crossings(layout)).toEqual([]);
    expect(overlaps(layout)).toEqual([]);
    // A switch that only stands in a network is linked once to the device that holds that network's gateway.
    expect(modelOf(standing()).links.filter((l) => l.a === "md-new" || l.b === "md-new")).toEqual([{ a: "md-core", b: "md-new", records: 0 }]);
  });

  it("names the box, and shows members, networks and the default next hop when pointed at, clicked or focused", async () => {
    themed();
    await canvas();
    const box = screen.getByTestId("switch-side:lb:net:ts-a");
    expect(box).toHaveTextContent("2 load balancer pairs");
    expect(box.getAttribute("aria-label")).toContain("LB-KILO (");
    expect(box.getAttribute("aria-label")).toContain("on 192.0.2.1/27");
    expect(document.querySelector('[data-line^="hop:"]')).toBeNull();
    fireEvent.mouseEnter(box);
    const card = screen.getByTestId("switch-card");
    expect(card).toHaveTextContent("2 load balancers");
    expect(card).toHaveTextContent("LB-KILO-1, LB-KILO-2");
    expect(card).toHaveTextContent("on 192.0.2.1/27 as 192.0.2.4");
    expect(card).toHaveTextContent("default next hop 192.0.2.1 on SW-BRAVO");
    expect(document.querySelector('[data-line="hop:md-lb1:md-core"]')).not.toBeNull();
    fireEvent.mouseLeave(box);
    expect(document.querySelector('[data-line^="hop:"]')).toBeNull();
    fireEvent.click(box);
    const panel = screen.getByTestId("switch-panel");
    expect(panel).toHaveTextContent("LB-LIMA");
    expect(within(panel).getByRole("button", { name: "Panel: LB-KILO" })).toBeInTheDocument();
  });

  it("says under the filters how many read devices are drawn, and why the others are not", async () => {
    themed();
    await canvas();
    const line = screen.getByTestId("map-coverage");
    expect(line).toHaveTextContent("Read devices drawn: 1 of 1 switch · 4 of 6 load balancers");
    expect(line).toHaveAttribute("title", "2 load balancers not drawn: none of its networks has a firewall on the map");
    expect(line).toHaveAttribute("tabindex", "0");
  });

  it("finds a standing device by name and by its own address, and lists that address", async () => {
    themed();
    await canvas();
    for (const query of ["LB-NOVEMBER", "192.0.2.36"]) {
      search(query);
      expect(fw("b1")).toHaveAttribute("data-match", "true");
      expect(faded(fw("b1"))).toBe(false);
      expect(screen.getByTestId("switch-lbs-fw:cl-b1")).toHaveAttribute("data-match", "true");
      expect(screen.getByTestId("switch-card")).toHaveTextContent("LB-NOVEMBER");
      expect(screen.queryByRole("list", { name: "Matches not drawn here" })).not.toBeInTheDocument();
    }
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByTestId("switch-card")).not.toBeInTheDocument();
    search("");
    fireEvent.click(screen.getByRole("button", { name: "List" }));
    const table = screen.getByRole("table", { name: "Devices between the firewalls" });
    expect(within(table).getByText("LB-NOVEMBER").closest("tr")).toHaveTextContent("192.0.2.36");
  });
});

// ---- load balancers held by a card ----------------------------------------------------------------------------------

/** Five load balancers on a network one firewall is on, one on a network two share, and one behind a fabric's gateway. */
function behindOne(): TopologyMapResponse {
  const base = estate();
  const middle = base.middle!;
  const five = [1, 2, 3, 4, 5].map((i) => device(`md-h${i}`, "load_balancer", `LB-HOTEL-${nn(i)}`, i > 3 ? { vendor: "citrix_adc" } : {}));
  const stand = (device_id: string, network_id: string, address: string) =>
    ({ device_id, network_id, address, evidence: "DEVICE_READ", floating: false });
  return {
    ...base,
    networks: [
      { segment_id: "ts-h", segment_kind: "SHARED", network: "203.0.113.0/27", node_ids: ["n-a3"] },
      { segment_id: "ts-two", segment_kind: "SHARED", network: "203.0.113.32/27", node_ids: ["n-a4", "n-a5"] },
    ],
    middle: {
      ...middle,
      devices: [
        ...middle.devices, ...five, device("md-two", "load_balancer", "LB-TWO"),
        device("md-gw", "load_balancer", "LB-FABRIC", { attached_by: "DEFAULT_GATEWAY" }),
      ],
      networks_of: [...five.map((d, i) => stand(d.id, "ts-h", `203.0.113.${i + 2}`)), stand("md-two", "ts-two", "203.0.113.34")],
      next_hops: [{ device_id: "md-gw", address: "192.0.2.65", holder_id: "md-aci1", default: true }],
    },
  };
}

describe("load balancers behind one firewall are a line in its card", () => {
  beforeEach(() => { getTopologyMap.mockResolvedValue(behindOne()); });

  it("draws no box and no line for them, and one box for a balancer two firewalls share", () => {
    const layout = layoutSwitches(modelOf(behindOne()), { width: 1520 });
    expect(layout.sides.filter((s) => s.network).map((s) => s.deviceIds)).toEqual([["md-two"]]);
    const hidden = /md-h\d|md-gw/;
    expect([...layout.sides.flatMap((s) => s.deviceIds), ...layout.devices.map((d) => d.id), ...layout.unplaced].filter((id) => hidden.test(id))).toEqual([]);
    expect(layout.lines.filter((l) => hidden.test([l.id, ...l.ends, ...l.needs, ...l.any].join(" ")))).toEqual([]);
    expect(layout.firewalls.find((f) => f.key === "cl-a3")!.alsoOn).toEqual([]);
    expect(crossings(layout)).toEqual([]);
    expect(overlaps(layout)).toEqual([]);
  });

  it("counts them by vendor in the firewall's card and in the fabric's box, and lists them when pointed at or clicked", async () => {
    themed();
    await canvas();
    const line = screen.getByTestId("switch-lbs-fw:cl-a3");
    expect(line).toHaveAttribute("aria-label", `2 ${makeWord("citrix_adc")} load balancers, 3 ${makeWord("f5")} load balancers`);
    expect(screen.getAllByTestId(/^switch-lbs-/)).toHaveLength(2);
    expect(within(screen.getByTestId("switch-device-md-aci1")).getByTestId("switch-lbs-dev:md-aci1")).toHaveTextContent("1");
    fireEvent.mouseEnter(line);
    const card = screen.getByTestId("switch-card");
    expect(card).toHaveTextContent("5 load balancers");
    expect(card).toHaveTextContent("on 203.0.113.0/27 as 203.0.113.2");
    expect(card).toHaveTextContent("+2 more devices");
    fireEvent.mouseLeave(line);
    fireEvent.click(line);
    const panel = screen.getByTestId("switch-panel");
    for (let i = 1; i <= 5; i++) expect(within(panel).getByRole("button", { name: `Panel: LB-HOTEL-${nn(i)}` })).toBeInTheDocument();
  });

  it("finds a hidden one, highlights the card that holds it and opens its list", async () => {
    themed();
    await canvas();
    search("LB-HOTEL-05");
    expect(fw("a3")).toHaveAttribute("data-match", "true");
    expect(faded(fw("a3"))).toBe(false);
    expect(screen.getByTestId("switch-card")).toHaveTextContent("LB-HOTEL-05");
    search("LB-FABRIC");
    expect(screen.getByTestId("switch-device-md-aci1")).toHaveAttribute("data-match", "true");
    expect(screen.getByTestId("switch-card")).toHaveTextContent("LB-FABRIC");
  });
});

// ---- links between switches by the networks they share ---------------------------------------------------------------

/** A core pair that joins two switches; one more switch has no link and one is read but not drawn. */
function corePair(): TopologyMapResponse {
  const data = estate();
  const nodes = [1, 2, 3].map((i) => node(`n-p${i}`, VENDORS[i % 4], `FW-TANGO-${nn(i)}`));
  const shared = (a: string, b: string, shared_networks: number) => ({ a, b, records: 0, shared_networks, evidence: "DEVICE_READ" });
  const sw = (id: string, name: string, over: Partial<TopologyMiddleDevice> = {}) =>
    device(id, "switch", name, { site: null, evidence: "DEVICE_READ", records: 0, ...over });
  return {
    ...data, nodes,
    middle: {
      ...data.middle!,
      devices: [
        sw("md-core", "SW-CORE", { site: "North" }), sw("md-a", "SW-ALPHA", { unread_links: 2 }), sw("md-b", "SW-BRAVO"), sw("md-c", "SW-CHARLIE"),
      ],
      other_switches: [sw("md-z", "SW-ZULU", { members: ["SW-ZULU-1"] })],
      unread_links: [1, 2].map((i) => ({ device_id: "md-a", address: `192.0.2.${i * 4 + 1}`, network: `192.0.2.${i * 4}/30`, other_addresses: [`192.0.2.${i * 4 + 2}`] })),
      gateways: [gateway("g-a", "md-a", "192.0.2.1")],
      attachments: nodes.map((n, i) => attach("g-a", n.node_id, `192.0.2.${10 + i}`)),
      links: [shared("md-a", "md-core", 1), shared("md-b", "md-core", 3)],
      standby_copies: [], networks_of: [], next_hops: [],
      unit_sites: nodes.map((n) => ({ node_id: n.node_id, site: "North" })),
      coverage: [{ kind: "switch", read: 5, drawn: 4, not_drawn: { NO_NETWORK_IN_MAP: 1 }, linked: 3 }],
      cut: { devices: 0, gateways: 0, attachments: 0, links: 0 },
    },
  };
}

describe("switches linked by the networks they share", () => {
  beforeEach(() => { getTopologyMap.mockResolvedValue(corePair()); });

  it("draws one line per neighbour pair of the core, a number for several networks, and lists those without a link", () => {
    const model = modelOf(corePair());
    expect([...model.lonely]).toEqual(["md-c", "md-z"]);
    const layout = layoutSwitches(model, { width: 1520 });
    const links = layout.lines.filter((l) => l.id.startsWith("link:"));
    expect(links.map((l) => [...l.ends].sort().join(" ")).sort()).toEqual(["dev:md-a dev:md-core", "dev:md-b dev:md-core"]);
    expect(links.map((l) => l.count).filter(Boolean)).toEqual([3]);
    expect(layout.devices.map((d) => d.id).sort()).toEqual(["md-a", "md-b", "md-core"]);
    expect(layout.lonely).toEqual(["md-c", "md-z"]);
    // Placed by its neighbour, so in the same site.
    expect(siteGroups(model).map((s) => s.site)).toEqual(["North"]);
    expect(crossings(layout)).toEqual([]);
    expect(overlaps(layout)).toEqual([]);
  });

  it("counts the links to devices that are not read, lights a device's own lines, and finds a switch that is not drawn", async () => {
    themed();
    await canvas();
    const coverage = screen.getByTestId("map-coverage");
    expect(coverage).toHaveTextContent("3 of 5 switches with a known link");
    expect(coverage).toHaveTextContent("2 links to devices that are not read");
    const access = screen.getByTestId("switch-device-md-a");
    expect(access).toHaveTextContent("2 not read");
    expect(screen.queryByText("192.0.2.6")).not.toBeInTheDocument();
    const lines = () => [...document.querySelectorAll('[data-line^="link:"]')];
    fireEvent.mouseEnter(within(access).getAllByRole("button")[0]);
    expect(lines().filter((l) => l.getAttribute("data-faded") === "false")).toHaveLength(1);
    fireEvent.mouseLeave(within(access).getAllByRole("button")[0]);
    fireEvent.click(within(access).getAllByRole("button")[0]);
    const table = within(screen.getByTestId("switch-panel")).getByRole("table", { name: "Links to devices that are not read" });
    expect(table).toHaveTextContent("192.0.2.6");
    fireEvent.keyDown(window, { key: "Escape" });

    const head = screen.getByRole("button", { name: "2 more switches without a known link" });
    search("SW-ZULU");
    const elsewhere = screen.getByRole("list", { name: "Matches not drawn here" });
    fireEvent.click(within(elsewhere).getByRole("button", { name: "Open that list" }));
    expect(head).toHaveAttribute("aria-expanded", "true");
    expect(within(screen.getByRole("list", { name: "Switches without a known link" })).getByRole("button", { name: /SW-ZULU/ })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "List" }));
    expect(within(screen.getByRole("table", { name: "Devices between the firewalls" })).getByText("SW-ZULU")).toBeInTheDocument();
  });
});

// ---- the opening view without lone boxes ----------------------------------------------------------------------------

describe("balancers stand by what holds them", () => {
  /** `behindOne` with a balancer on a network of two firewalls of which only one is in its site, and one without a site. */
  function placed(): TopologyMapResponse {
    const base = behindOne();
    const middle = base.middle!;
    const stand = (device_id: string, network_id: string, address: string) =>
      ({ device_id, network_id, address, evidence: "DEVICE_READ", floating: false });
    return {
      ...base,
      networks: [...base.networks, { segment_id: "ts-site", segment_kind: "SHARED", network: "203.0.113.64/27", node_ids: ["n-a6", "n-s1"] }],
      middle: {
        ...middle,
        devices: [...middle.devices, device("md-one", "load_balancer", "LB-ONE"), device("md-nowhere", "load_balancer", "LB-NOWHERE", { site: null })],
        networks_of: [...middle.networks_of!, stand("md-one", "ts-site", "203.0.113.66")],
        coverage: [{ kind: "load_balancer", read: 30, drawn: 18, not_drawn: { DEFAULT_GATEWAY_NOT_READ: 12 } }],
      },
    };
  }

  it("counts a holder once by its box and drops one of another site when one box of the site holds it", () => {
    const model = modelOf(placed());
    expect(model.hosted.get("md-one")).toBe("fw:cl-a6");
    expect(model.hosted.get("md-gw")).toBe("dev:md-aci1");
    const layout = layoutSwitches(model, { width: 1520 });
    expect(layout.unplaced).toEqual(["md-nowhere"]);
    const two = layout.sides.find((s) => s.deviceIds.includes("md-two"))!;
    expectBetween(layout, two, "cl-a4", "cl-a5");
    for (const width of CANVAS_WIDTHS) {
      const at = layoutSwitches(model, { width });
      expect([...crowding(at), ...overlaps(at), ...crossings(at)]).toEqual([]);
    }
  });

  it("lists only the one without a site, and counts on the map what a reader finds there", async () => {
    getTopologyMap.mockResolvedValue(placed());
    themed();
    await canvas();
    expect(screen.getByRole("button", { name: "Load balancers without a known place (1)" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /with a site but no known holder/ })).not.toBeInTheDocument();
    // Both members of the listed pair are off the map.
    const line = screen.getByTestId("map-coverage");
    expect(line).toHaveTextContent("16 of 30 load balancers");
    expect(line.getAttribute("title")).toContain("2 load balancers only listed under the map");
    expect(line.getAttribute("title")).not.toContain("DEFAULT_GATEWAY_NOT_READ");
  });

  it("says every closed reason in plain words", () => {
    const reasons = ["NO_ADDRESS", "NO_NETWORK_IN_MAP", "AMBIGUOUS_NETWORK", "OTHER_ROUTE_DOMAIN", "OVER_LIMIT", "DEFAULT_GATEWAY_NOT_READ"];
    const middle = { ...estate().middle!, coverage: [{ kind: "load_balancer", read: 9, drawn: 3, not_drawn: Object.fromEntries(reasons.map((r) => [r, 1])) }] };
    const why = coverageLines(middle)!.why;
    expect(why).toHaveLength(reasons.length);
    for (const line of why) expect(line).not.toMatch(/[A-Z]+_[A-Z]+/);
    expect(why.at(-1)).toBe("1 load balancer not drawn: no firewall, switch, router or fabric that was read holds its default gateway");
  });

  it("keeps the load balancer count of a card in a row of its own", async () => {
    getTopologyMap.mockResolvedValue(placed());
    themed();
    await canvas();
    const card = fw("a3");
    const count = screen.getByTestId("switch-lbs-fw:cl-a3");
    // Each of the card's text lines is one line, and the last ends above the count's row.
    const lines = [...card.children].slice(1) as HTMLElement[];
    for (const line of lines) expect(line.style.whiteSpace).toBe("nowrap");
    expect(parseFloat(count.style.top) - parseFloat(card.style.top)).toBeGreaterThanOrEqual(5 + 31 + lines.length * 15);
  });

  it("gives a box that only names firewalls its lines while it is pointed at or kept", async () => {
    const data = estate();
    const m = data.middle!;
    getTopologyMap.mockResolvedValue({ ...data, middle: { ...m,
      devices: [...m.devices, device("md-e", "switch", "SW-EMPTY")], gateways: [...m.gateways, gateway("g-e", "md-e", "192.0.2.193")],
      attachments: [...m.attachments, ...A.map((i) => attach("g-e", `n-a${i}`, `192.0.2.${200 + i}`, 1))] } });
    themed();
    await canvas();
    const box = screen.getByTestId("switch-device-md-e");
    const lines = () => document.querySelectorAll('[data-line^="named:md-e:"]');
    expect(lines()).toHaveLength(0);
    expect(within(box).getByTestId("map-box-firewalls")).toBeInTheDocument();
    fireEvent.mouseEnter(within(box).getAllByRole("button")[0]);
    expect(lines()).toHaveLength(7);
    fireEvent.mouseLeave(within(box).getAllByRole("button")[0]);
    expect(lines()).toHaveLength(0);
    fireEvent.click(within(box).getAllByRole("button")[0]);
    expect(lines()).toHaveLength(7);
  });
});

// ---- the core pair in the middle ------------------------------------------------------------------------------------

const PAIRS = [1, 2, 3, 4, 5, 6, 7, 8];
const CORE = ["md-c1", "md-c2"];

/**
 * An outside switch with three firewalls, two core switches linked to each other and to eight pairs below them (the last
 * an ACI fabric) with their firewalls, one pair that is linked only to another pair, and a router path records name.
 */
function coreEstate(): TopologyMapResponse {
  const data = estate();
  const single = (id: string, name: string, over: Partial<TopologyMiddleDevice> = {}) =>
    device(id, "switch", name, { members: [name], evidence: "DEVICE_READ", read_at: "2026-12-23T12:00:00Z", records: 0, ...over });
  const pairs = PAIRS.map((i) => device(`md-p${i}`, i === 8 ? "aci" : "switch", `SW-TANGO-${nn(i)}`, i === 8 ? { members: [] } : {}));
  const hung = [...PAIRS.map((i) => ({ id: `p${i}`, count: i === 1 ? 5 : 2 })), { id: "far", count: 1 }, { id: "out", count: 3 }];
  const nodes = hung.flatMap(({ id, count }) => Array.from({ length: count }, (_, i) =>
    node(`n-${id}-${i}`, VENDORS[i % 4], `FW-TANGO-${id}-${i}`)));
  const shared = (a: string, b: string) => ({ a, b, records: 0, shared_networks: 1, evidence: "DEVICE_READ" });
  return {
    ...data, nodes,
    middle: {
      ...data.middle!,
      devices: [
        single("md-c1", "SW-CORE-01", { unread_links: 12 }), single("md-c2", "SW-CORE-02"), ...pairs,
        device("md-far", "switch", "SW-FAR"), device("md-out", "switch", "SW-OUT"), device("md-rt", "router", "RT-MIKE"),
      ],
      gateways: [
        ...PAIRS.map((i) => gateway(`g-p${i}`, `md-p${i}`, `192.0.2.${i}`)), gateway("g-far", "md-far", "192.0.2.20"),
        gateway("g-out", "md-out", "198.51.100.1", { outside: true }),
      ],
      attachments: nodes.map((n, i) => attach(`g-${n.node_id.split("-")[1]}`, n.node_id, `203.0.113.${i + 1}`)),
      links: [
        shared("md-c1", "md-c2"), ...CORE.flatMap((c) => [...PAIRS.map((i) => shared(c, `md-p${i}`)), shared(c, "md-out")]),
        shared("md-p2", "md-far"), link("md-c1", "md-rt"),
      ],
      unread_links: [1, 2].map((i) => ({ device_id: "md-c1", address: `192.0.2.${200 + i}`, network: `192.0.2.${200 + i}/30`, other_addresses: [] })),
      unit_sites: nodes.map((n) => ({ node_id: n.node_id, site: "North" })),
      standby_copies: [], networks_of: [], next_hops: [], coverage: [],
    },
  };
}

describe("the core pair stands in the middle", () => {
  const coreOf = (layout: SwitchLayout) => layout.devices.find((d) => d.id === "md-c1")!;
  const linkTo = (layout: SwitchLayout, id: string) => layout.lines.find((l) => l.link && l.ends.includes("dev:md-c1") && l.ends.includes(`dev:${id}`))!;

  it("makes one box of two linked switches with nearly the same neighbours, by the links and never the names", () => {
    const middle = coreEstate().middle!;
    const ids = (m: TopologyMiddle) => corePairs(m).map(([a, b]) => [a.id, b.id]);
    expect(ids(middle)).toEqual([["md-c1", "md-c2"]]);
    // Not linked to each other; too few neighbours in common; two sites.
    expect(ids({ ...middle, links: middle.links.filter((l) => !(l.a === "md-c1" && l.b === "md-c2")) })).toEqual([]);
    expect(ids({ ...middle, links: middle.links.filter((l) => !(l.a === "md-c2" && /md-p[1-4]/.test(l.b))) })).toEqual([]);
    expect(ids({ ...middle, devices: middle.devices.map((d) => (d.id === "md-c2" ? { ...d, site: "South" } : d)) })).toEqual([]);
    // One neighbour of its own each way does not part them.
    expect(ids({ ...middle, links: middle.links.filter((l) => !(l.a === "md-c2" && l.b === "md-p3")) })).toEqual([["md-c1", "md-c2"]]);
    expect(corePairs(estate().middle!)).toEqual([]);

    const model = modelOf(coreEstate());
    expect(model.devices.has("md-c2")).toBe(false);
    expect(model.devices.get("md-c1")).toMatchObject({ name: "SW-CORE-01 / SW-CORE-02", members: ["SW-CORE-01", "SW-CORE-02"], core_pair: true, unread_links: 12 });
  });

  it("puts the core at full width over one row of the eight, each joined by its own short line, and the rest after", () => {
    const model = modelOf(coreEstate());
    for (const width of [1700, 1100]) {
      const layout = layoutSwitches(model, { width });
      const core = coreOf(layout);
      const at = (id: string) => layout.devices.find((d) => d.id === id)!;
      const row = PAIRS.map((i) => at(`md-p${i}`));
      expect(new Set(row.map((d) => d.y)).size).toBe(1);
      expect(row[0].y).toBeGreaterThan(core.y + core.height);
      expect(row[0].y - (core.y + core.height)).toBeLessThan(60);
      expect(at("md-out").y).toBeLessThan(core.y);
      expect(at("md-far").y).toBeGreaterThan(row[0].y);
      expect(core.width).toBeGreaterThanOrEqual(Math.max(...row.map((d) => d.x + d.width)) - Math.min(...row.map((d) => d.x)));
      const links = row.map((d) => linkTo(layout, d.id));
      for (const [i, line] of links.entries()) {
        expect(line.routed).toBeUndefined();
        expect(line.points).toEqual([[line.points[0][0], core.y + core.height], [line.points[0][0], row[i].y]]);
      }
      expect(new Set(links.map((l) => l.points[0][0])).size).toBe(8);
      expect(layout.firewalls).toHaveLength(model.boxes.length);
      for (const card of layout.firewalls.filter((f) => /-p\d/.test(f.key))) expect(card.y).toBeGreaterThan(row[0].y);
      expect([...crowding(layout), ...overlaps(layout), ...crossings(layout)]).toEqual([]);
      // About two screens.
      expect(layout.height).toBeLessThan(2000);
    }
  });

  it("puts the core's own firewalls under the row, fed down the left edge and never across a box", () => {
    const data = coreEstate();
    const middle = data.middle!;
    const own = [1, 2].map((i) => node(`n-own-${i}`, "check_point", `FW-TANGO-own-${i}`));
    const layout = layoutSwitches(modelOf({ ...data, nodes: [...data.nodes, ...own], middle: {
      ...middle, gateways: [...middle.gateways, gateway("g-c", "md-c1", "192.0.2.30")],
      attachments: [...middle.attachments, ...own.map((n, i) => attach("g-c", n.node_id, `192.0.2.${31 + i}`))],
      unit_sites: [...middle.unit_sites, ...own.map((n) => ({ node_id: n.node_id, site: "North" }))],
    } }), { width: 1700 });
    const row = PAIRS.map((i) => layout.devices.find((d) => d.id === `md-p${i}`)!);
    const cards = layout.firewalls.filter((f) => f.key.startsWith("cl-own"));
    expect(cards).toHaveLength(2);
    for (const card of cards) expect(card.y).toBeGreaterThan(Math.max(...row.map((d) => d.y + d.height)));
    for (const [i, d] of row.entries()) expect(linkTo(layout, `md-p${i + 1}`).points).toHaveLength(2);
    expect([...crowding(layout), ...overlaps(layout), ...crossings(layout)]).toEqual([]);
  });

  it("lights exactly what belongs to a box or a line, the same by pointer and by focus", async () => {
    getTopologyMap.mockResolvedValue(coreEstate());
    themed();
    await canvas();
    const box = (id: string) => screen.getByTestId(`switch-device-${id}`);
    const lit = () => [...document.querySelectorAll('[data-line^="link:"][data-faded="false"]')].map((l) => l.getAttribute("data-line")).sort();
    const line = screen.getByTestId("switch-link:md-c1:md-p3");
    for (const [on, off] of [[fireEvent.mouseEnter, fireEvent.mouseLeave], [fireEvent.focus, fireEvent.blur]]) {
      on(line);
      expect(lit()).toEqual(["link:md-c1:md-p3"]);
      expect([faded(box("md-c1")), faded(box("md-p3")), faded(box("md-p4")), faded(box("md-far"))]).toEqual([false, false, true, true]);
      expect(screen.getByTestId("switch-card")).toHaveTextContent("SW-CORE-01 / SW-CORE-02 to SW-TANGO-03");
      off(line);
      const pair = within(box("md-p2")).getAllByRole("button")[0];
      on(pair);
      expect(lit()).toEqual(["link:md-c1:md-p2", "link:md-p2:md-far"]);
      expect([faded(box("md-c1")), faded(box("md-far")), faded(box("md-p3"))]).toEqual([false, false, true]);
      off(pair);
    }
    expect(box("md-c1")).toHaveTextContent("core pair");
    fireEvent.click(line);
    expect(screen.getByTestId("switch-panel")).toHaveTextContent("drawn as one: the two are linked and join the same switches");
  });

  it("names the other side at each end of a line that runs round other boxes", async () => {
    const data = coreEstate();
    const middle = data.middle!;
    // Two boxes of the row that are not beside each other.
    getTopologyMap.mockResolvedValue({ ...data, middle: { ...middle, links: [...middle.links, { a: "md-p1", b: "md-p8", records: 2 }] } });
    themed();
    await canvas();
    const ends = [0, 1].map((i) => screen.getByTestId(`switch-end-link:md-p1:md-p8-${i}`));
    expect(ends.map((e) => e.textContent)).toEqual(["to SW-TANGO-08", "to SW-TANGO-01"]);
    fireEvent.focus(ends[0]);
    expect(document.querySelectorAll('[data-line^="link:"][data-faded="false"]')).toHaveLength(1);
    expect(screen.queryByTestId("switch-end-link:md-c1:md-p1-0")).not.toBeInTheDocument();
  });

  it("counts links that are not read in a small number with the networks on hover, and ties a router only while pointed at", async () => {
    getTopologyMap.mockResolvedValue(coreEstate());
    themed();
    await canvas();
    const unread = screen.getByTestId("switch-unread-md-c1");
    expect(unread).toHaveTextContent("12 not read");
    expect(unread.getAttribute("title")).toBe("12 links to devices that are not read: 192.0.2.201/30, 192.0.2.202/30, +10 more");
    fireEvent.mouseEnter(within(screen.getByTestId("switch-device-md-c1")).getAllByRole("button")[0]);
    expect(screen.getByTestId("switch-card")).toHaveTextContent("12 not read: 192.0.2.201/30, 192.0.2.202/30, +10 more");
    fireEvent.mouseLeave(within(screen.getByTestId("switch-device-md-c1")).getAllByRole("button")[0]);

    const router = screen.getByTestId("switch-side:rt:md-c1");
    const tie = () => document.querySelector('[data-line="side:side:rt:md-c1"]');
    expect(tie()).toBeNull();
    fireEvent.focus(router);
    expect(tie()).not.toBeNull();
    fireEvent.blur(router);
    expect(tie()).toBeNull();
  });
});

// ---- the measured shape of a large site -----------------------------------------------------------------------------

const NEIGHBOURS = ["p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8", "p9", "x1", "x2"];
const HELD: Readonly<Record<string, number>> = { p1: 4, p2: 2, p3: 2, p4: 2, p5: 2, p6: 2, p7: 2, p8: 2, p9: 2, x1: 3, x2: 1 };
/** Seven networks with load balancers between two of the core's firewalls; the first two between the same two. */
const BETWEEN: readonly (readonly [number, number])[] = [[0, 1], [0, 1], [3, 4], [6, 7], [9, 10], [11, 12], [13, 14]];

/**
 * A core pair with 15 firewalls, nine of them also on one of three outside switches; nine switch pairs and two fabrics
 * joined to the core, each with firewalls of its own; seven balancer networks between firewalls.
 */
function measured(): TopologyMapResponse {
  const data = estate();
  const own = Array.from({ length: 15 }, (_, i) => node(`n-c${nn(i)}`, VENDORS[i % 4], `FW-TANGO-${nn(i)}`));
  const held = NEIGHBOURS.flatMap((id) => Array.from({ length: HELD[id] }, (_, i) => node(`n-${id}k${i}`, VENDORS[i % 4], `FW-JULIET-${id}-${i}`)));
  const nodes = [...own, ...held];
  const outer = [1, 2, 3];
  return {
    ...data, nodes,
    networks: BETWEEN.map(([a, b], i) => ({ segment_id: `ts-${i}`, segment_kind: "SHARED", network: `203.0.113.${i * 32}/27`, node_ids: [own[a].node_id, own[b].node_id] })),
    middle: {
      ...data.middle!,
      devices: [
        device("md-core", "switch", "SW-CORE"),
        ...outer.map((i) => device(`md-o${i}`, "switch", `SW-OUTER-${nn(i)}`)),
        ...NEIGHBOURS.map((id) => device(`md-${id}`, id.startsWith("x") ? "aci" : "switch", `SW-${id.toUpperCase()}-SIERRA`,
          id.startsWith("x") ? { members: [] } : {})),
        ...BETWEEN.map((_, i) => device(`md-lb${i}`, "load_balancer", `LB-KILO-${nn(i)}`)),
      ],
      gateways: [
        gateway("g-c", "md-core", "192.0.2.1"),
        ...outer.map((i) => gateway(`g-o${i}`, `md-o${i}`, `198.51.100.${i}`, { outside: true })),
        ...NEIGHBOURS.map((id, i) => gateway(`g-${id}`, `md-${id}`, `192.0.2.${i + 2}`)),
      ],
      attachments: [
        ...own.map((n, i) => attach("g-c", n.node_id, `192.0.2.${20 + i}`)),
        ...own.slice(0, 9).map((n, i) => attach(`g-o${Math.floor(i / 3) + 1}`, n.node_id, `198.51.100.${20 + i}`)),
        ...held.map((n, i) => attach(`g-${n.node_id.slice(2).split("k")[0]}`, n.node_id, `192.0.2.${100 + i}`)),
      ],
      links: [...NEIGHBOURS.map((id) => link("md-core", `md-${id}`)), ...outer.map((i) => link(`md-o${i}`, "md-core"))],
      networks_of: BETWEEN.map((_, i) => ({ device_id: `md-lb${i}`, network_id: `ts-${i}`, address: `203.0.113.${i * 32 + 2}`, evidence: "DEVICE_READ", floating: false })),
      unit_sites: nodes.map((n) => ({ node_id: n.node_id, site: "North" })),
      standby_copies: [], next_hops: [], coverage: [],
    },
  };
}

describe("the core's neighbours stand beside each other with their own lines", () => {
  const rowOf = (layout: SwitchLayout) => NEIGHBOURS.map((id) => layout.devices.find((d) => d.id === `md-${id}`)!);
  const coreLinks = (layout: SwitchLayout) => layout.lines.filter((l) => l.link && l.ends.includes("dev:md-core"));
  const sound = (layout: SwitchLayout) => [...crowding(layout), ...overlaps(layout), ...crossings(layout)];
  /** The x of the stretch of a link that reaches the core. */
  const coreX = (line: SwitchLayout["lines"][number]) =>
    (line.link!.a === "md-core" ? line.points[0][0] : line.points[line.points.length - 1][0]);

  it("stays about two screens high at 1700 px, every link of the core its own short path", () => {
    const layout = layoutSwitches(modelOf(measured()), { width: 1700 });
    expect(layout.height).toBeLessThanOrEqual(2400);
    const core = layout.devices.find((d) => d.id === "md-core")!;
    const row = rowOf(layout);
    expect(row.every((d) => d.tall && d.width === TALL_WIDTH && d.height > 0.7 * d.width)).toBe(true);
    const ys = [...new Set(row.map((d) => d.y))].sort((a, b) => a - b);
    expect(ys).toHaveLength(2);
    expect(ys[0] - (core.y + core.height)).toBeLessThan(60);
    const links = coreLinks(layout);
    expect(links).toHaveLength(NEIGHBOURS.length + 3);
    for (const line of links) {
      expect(line.routed).toBeFalsy();
      // Straight, or bent once on the way from the box.
      expect(line.points.length).toBeLessThanOrEqual(3);
    }
    expect(new Set(links.filter((l) => l.link!.a === "md-core").map(coreX)).size).toBe(NEIGHBOURS.length);
    expect(sound(layout)).toEqual([]);
    expect(layout.firewalls.filter((f) => f.key.startsWith("cl-c"))).toHaveLength(15);
  });

  it("makes one card of two networks between the same two firewalls, and leaves no hole in a column", () => {
    const layout = layoutSwitches(modelOf(measured()), { width: 1700 });
    const cards = layout.sides.filter((s) => s.network);
    expect(cards).toHaveLength(6);
    expect(cards.find((s) => s.deviceIds.length === 2)).toMatchObject({ network: "2 networks", networks: ["203.0.113.0/27", "203.0.113.32/27"] });
    // In the column under each outside switch the cards stand two beside each other; only the last row may be short.
    for (const id of [1, 2, 3].map((i) => `md-o${i}`)) {
      const top = layout.devices.find((d) => d.id === id)!;
      const inside = [...layout.firewalls, ...cards].filter((r) => r.x >= top.x && r.x + r.width <= top.x + top.width
        && r.y > top.y && r.y < layout.devices.find((d) => d.id === "md-core")!.y);
      const rows = [...new Set(inside.map((r) => r.y))].sort((a, b) => a - b).map((y) => inside.filter((r) => r.y === y).length);
      expect(rows.slice(0, -1).every((n) => n >= 2)).toBe(true);
      expect(rows.length).toBeLessThanOrEqual(Math.ceil(inside.length / 2));
    }
  });

  it("draws the firewalls of a box only while it is open, at any width and with all of them open", () => {
    const model = modelOf(measured());
    const ids = NEIGHBOURS.map((id) => `md-${id}`);
    for (const width of [1700, 1100, 700]) {
      const closed = layoutSwitches(model, { width, open: new Map(ids.map((id) => [id, false])) });
      expect(closed.firewalls.filter((f) => !f.key.startsWith("cl-c"))).toEqual([]);
      expect(rowOf(closed).every((d) => d.fold!.open === false && d.fold!.keys.length > 0)).toBe(true);
      const all = layoutSwitches(model, { width, open: new Map(ids.map((id) => [id, true])) });
      expect(all.firewalls).toHaveLength(model.boxes.length);
      expect([...sound(closed), ...sound(all)]).toEqual([]);
      // Nothing of the row moves when a box opens.
      expect(rowOf(all).map((d) => [d.x, d.y])).toEqual(rowOf(closed).map((d) => [d.x, d.y]));
    }
    // By itself a box opens only while the height goal holds.
    expect(layoutSwitches(model, { width: 1700 }).height).toBeLessThanOrEqual(2400);
  });

  it("opens and closes a box by mouse and by keyboard, and says its firewalls while it is closed", async () => {
    getTopologyMap.mockResolvedValue(measured());
    themed();
    await canvas();
    const box = () => screen.getByTestId("switch-device-md-p1");
    const button = () => within(box()).getAllByRole("button")[0];
    const drawn = () => screen.queryByTestId("switch-fw-cl-p1k0");
    const open = () => box().getAttribute("data-open") === "true";
    const first = open();
    expect(!!drawn()).toBe(first);
    fireEvent.click(button());
    expect(open()).toBe(!first);
    expect(!!drawn()).toBe(!first);
    fireEvent.keyDown(button(), { key: "Enter" });
    expect(open()).toBe(first);
    if (open()) fireEvent.click(button());
    expect(drawn()).toBeNull();
    expect(button()).toHaveAttribute("aria-expanded", "false");
    fireEvent.keyDown(window, { key: "Escape" });
    fireEvent.mouseEnter(button());
    expect(screen.getByTestId("switch-card")).toHaveTextContent("4 firewalls not drawn: FW-JULIET-p1-0, FW-JULIET-p1-1");
  });

  it("opens the box that holds a search hit", async () => {
    getTopologyMap.mockResolvedValue(measured());
    themed();
    await canvas();
    const box = screen.getByTestId("switch-device-md-p1");
    if (box.getAttribute("data-open") === "true") fireEvent.click(within(box).getAllByRole("button")[0]);
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByTestId("switch-fw-cl-p1k0")).not.toBeInTheDocument();
    search("FW-JULIET-p1-0");
    expect(fw("p1k0")).toHaveAttribute("data-match", "true");
    expect(screen.queryByRole("list", { name: "Matches not drawn here" })).not.toBeInTheDocument();
    search("");
    expect(screen.queryByTestId("switch-fw-cl-p1k0")).not.toBeInTheDocument();
  });
});

describe("routers on the network map", () => {
  /** The estate with the middle device two firewalls reach by a third connection turned into a router. */
  const withRouter = (evidence: "DEVICE_READ" | "PATH_RECORDS"): TopologyMapResponse => {
    const data = estate();
    return { ...data, middle: { ...data.middle!, devices: data.middle!.devices.map((d) => (d.id === "md-atm"
      ? { ...d, kind: "router", vendor: "cisco_iosxr", evidence } : d)) } };
  };

  it("draws a router that was read among the middle devices, with the router icon", async () => {
    const data = withRouter("DEVICE_READ");
    const layout = layoutSwitches(modelOf(data), { width: 1520 });
    expect(layout.devices.map((d) => d.id)).toContain("md-atm");
    expect(layout.sides.flatMap((s) => s.deviceIds)).not.toContain("md-atm");

    getTopologyMap.mockResolvedValue(data);
    themed();
    await canvas();
    const router = screen.getByTestId("switch-device-md-atm");
    expect(router).toHaveAttribute("data-kind", "router");
    expect(router.querySelector("[data-icon]")).toHaveAttribute("data-icon", "router");
  });

  it("lists a read router with no known link and never draws a routing unit as a firewall", () => {
    const data = estate();
    const unit = node("n-rt9", "cisco_ios", "RT-ALONE", { node_kind: "ROUTER" });
    const model = modelOf({ ...data, nodes: [...data.nodes, unit], middle: { ...data.middle!,
      other_switches: [device("md-x", "router", "RT-ALONE", { vendor: "cisco_ios", evidence: "DEVICE_READ" })] } });
    expect([...model.lonely]).toContain("md-x");
    expect(model.boxes.map((b) => b.name)).not.toContain("RT-ALONE");
  });

  it("calls a Cisco router a router on the map and on a path hop", () => {
    expect(deviceType("cisco_iosxr")).toBe("router");
    expect(deviceType("cisco_ios")).toBe("router");
    render(<UnitBadge hop={{ node_kind: "ROUTER", vendor: "cisco_iosxr" }} />);
    expect(screen.getByText("Router")).toBeInTheDocument();
  });
});
