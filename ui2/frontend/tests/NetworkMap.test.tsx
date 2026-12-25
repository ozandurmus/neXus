import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import * as api from "../src/auth/adminApi";
import type { PathResult, TopologyMapNode, TopologyMapResponse } from "../src/auth/adminApi";
import * as labelsApi from "../src/modules/platform-shared/labelsApi";
import { parseTraceIngress, traceFromUnitHref } from "../src/contracts/traceTupleLink";
import { NetworkMapPanel, countsLine, gapLines } from "../src/product-modules/policy/networkmap/NetworkMapPanel";
import { mapEdges } from "../src/product-modules/policy/networkmap/MapCanvas";
import {
  buildDrawing, buildModel, deviceType, exitId, junctionId, layoutDrawing, neighbourhood, pathOverlay, search, visibleIds,
} from "../src/product-modules/policy/networkmap/mapModel";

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
const getRoutes = vi.mocked(api.getTopologyMapRoutes);
const queryPath = vi.mocked(api.queryPath);

const node = (id: string, vendor: string, hostname: string, over: Partial<TopologyMapNode> = {}): TopologyMapNode => ({
  node_id: id, node_kind: "ROUTING_CONTEXT", vendor, context: "physical", routing_context: "main", cluster_member_ref: null,
  active_member_device_id: `dev-${id}`, flags: [], route_count: 2,
  members: [{ device_id: `dev-${id}`, hostname, ha_role: null, collected_at: "2026-12-22T00:00:00Z" }], ...over,
});
const link = (node_id: string, segment_id: string, address: string, zone: string | null = null) =>
  ({ node_id, segment_id, interface_name: "eth1", address, zone });
const net = (segment_id: string, network: string, node_ids: string[]) =>
  ({ segment_id, segment_kind: "SHARED", network, node_ids });

/** Two firewalls joined directly, both with a switch on a shared network, a lone firewall, and one unread next hop. */
const SNAPSHOT: TopologyMapResponse = {
  status: "BUILT", snapshot_id: "tps-1", built_at: "2026-12-24T00:00:00Z",
  counts: {
    devices: 4, devices_without_inventory: 1, units: 4, networks: 4, exits: 1, units_without_routes: 1, unplaced_routes: 0,
    units_without_collected_at: 0, oldest_collected_at: "2026-12-22T00:00:00Z",
  },
  cut: { units: 0, networks: 0, links: 0, exits: 0 },
  nodes: [
    node("tn-a", "check_point", "FW-TANGO-04"),
    node("tn-b", "palo_alto", "FW-JULIET-06"),
    node("tn-s", "cisco_nxos", "SW-BRAVO-02"),
    node("tn-z", "fortinet", "FW-MIKE-09", { route_count: 0 }),
  ],
  networks: [
    net("ts-p2p", "192.0.2.0/30", ["tn-a", "tn-b"]),
    net("ts-lan", "192.0.2.64/27", ["tn-a", "tn-b", "tn-s"]),
    net("ts-out", "198.51.100.0/24", ["tn-b"]),
    net("ts-lone", "198.51.100.128/25", ["tn-a"]),
  ],
  links: [
    link("tn-a", "ts-p2p", "192.0.2.1/30", "inside"), link("tn-b", "ts-p2p", "192.0.2.2/30"),
    link("tn-a", "ts-lan", "192.0.2.65/27"), link("tn-b", "ts-lan", "192.0.2.66/27"), link("tn-s", "ts-lan", "192.0.2.67/27"),
    link("tn-b", "ts-out", "198.51.100.1/24"), link("tn-a", "ts-lone", "198.51.100.129/25"),
  ],
  exits: [{
    address: "198.51.100.254", network: "198.51.100.0/24", route_count: 7, firewall_count: 1, default_route: true,
    vsx_link: false, share_percent: 100, segment_id: "ts-out", node_ids: ["tn-b"],
  }],
};
const EXIT = exitId("ts-out", "198.51.100.254");

const endpoint = (segment_id: string | null) => ({ attachment_id: null, segment_id, interface_name: "eth1", zone: null });
const hop = (hop_index: number, node_id: string, inSeg: string | null, outSeg: string | null, verdict = "ALLOWED", nextHop: string | null = null) => ({
  hop_index, node_id, ingress: endpoint(inSeg), egress: endpoint(outSeg), verdict, verdict_reason: verdict === "ALLOWED" ? "FIRST_MATCHING_RULE" : "UNKNOWN_HOP",
  route: nextHop ? { next_hop: nextHop } : null,
});
function pathResult(over: Record<string, unknown>): PathResult {
  return {
    status: "COMPUTED", snapshot_id: "tps-1", verdict: "UNKNOWN", verdict_reason: "UNKNOWN_HOP", blocking_hop: null,
    ingress: { ingress_mode: "AUTO", ingress_status: "RESOLVED", candidates: [] },
    branches: [], ...over,
  } as unknown as PathResult;
}
const LEAVES = pathResult({
  branches: [{
    branch_id: "b1", verdict: "UNKNOWN", verdict_reason: "UNKNOWN_HOP", termination: "EXITS_KNOWN_TOPOLOGY", blocking_hop_index: null, warnings: [],
    hops: [hop(1, "tn-a", "ts-lone", "ts-p2p"), hop(2, "tn-b", "ts-p2p", "ts-out", "UNKNOWN", "198.51.100.254")],
  }],
});
const BLOCKED = pathResult({
  verdict: "DENIED", verdict_reason: "DENIED_AT_HOP",
  branches: [{
    branch_id: "b1", verdict: "DENIED", verdict_reason: "DENIED_AT_HOP", termination: "BLOCKED", blocking_hop_index: 2, warnings: [],
    hops: [hop(1, "tn-a", "ts-lone", "ts-p2p"), hop(2, "tn-b", "ts-p2p", "ts-out", "DENIED")],
  }],
});

const themed = () => render(<ThemeProvider theme={m3Theme}><NetworkMapPanel /></ThemeProvider>);
const stateOf = (id: string) => screen.getByTestId(`map-node-${id}`).getAttribute("data-state");

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date("2026-12-24T12:00:00Z"));
  getTopologyMap.mockReset().mockResolvedValue(SNAPSHOT);
  getRoutes.mockReset().mockResolvedValue({
    snapshot_id: "tps-1", node_id: "tn-b", total: 3, cut: 1,
    routes: [
      { destination: "default", next_hop: "198.51.100.254", interface_name: "eth1", protocol: "static", next_hop_kind: "IP", active: true },
      { destination: "203.0.113.0/24", next_hop: null, interface_name: "eth2", protocol: "connected", next_hop_kind: "CONNECTED", active: null },
    ],
  });
  queryPath.mockReset();
  vi.mocked(api.listPolicies).mockReset().mockResolvedValue({
    policies: [{ id: "p1", targets: [{ deviceId: "dev-tn-b", name: "FW-JULIET-06", context: "vsys1", syncStatus: "IN_SYNC" }] }],
    devices: [],
  } as unknown as Awaited<ReturnType<typeof api.listPolicies>>);
  vi.mocked(api.responsesAreMasked).mockReturnValue(false);
  vi.mocked(labelsApi.getApprovedLabels).mockReset().mockResolvedValue({
    groups: [{ id: "g-site", name: "Site", labels: [{ id: "l-one", name: "Site One" }] }],
    devices: { "dev-tn-a": ["l-one"] }, policies: {},
  });
});
afterEach(() => { vi.useRealTimers(); window.history.replaceState(null, "", "/"); });

describe("the drawing model", () => {
  const model = buildModel(SNAPSHOT);
  const drawing = buildDrawing(model);

  it("draws devices and the links between them, folds a network of one device into its count, and keeps unread places apart", () => {
    expect(drawing.nodes.map((n) => n.id).sort()).toEqual([EXIT, junctionId("ts-lan"), "tn-a", "tn-b", "tn-s", "tn-z"].sort());
    expect(drawing.edges.filter((e) => e.kind === "pair")).toMatchObject([{ segmentIds: ["ts-p2p"] }]);
    expect(drawing.edges.filter((e) => e.kind === "junction")).toHaveLength(3);
    expect(drawing.edges.filter((e) => e.kind === "exit")).toMatchObject([{ a: "tn-b", b: EXIT }]);
    expect(model.unitById.get("tn-a")).toMatchObject({ aloneCount: 1, sharedCount: 2, type: "firewall" });
    expect(model.unitById.get("tn-s")?.type).toBe("switch");
    expect(["cisco_apic", "f5_bigip", "citrix_adc", "something"].map(deviceType)).toEqual(["aci", "load_balancer", "load_balancer", "other"]);
  });

  it("places every node the same way each time, whatever order the data arrives in", () => {
    const shuffled = buildModel({
      ...SNAPSHOT, nodes: [...SNAPSHOT.nodes].reverse(), networks: [...SNAPSHOT.networks].reverse(), links: [...SNAPSHOT.links].reverse(),
    });
    const one = layoutDrawing(drawing);
    const two = layoutDrawing(buildDrawing(shuffled));
    expect(new Map([...two].sort())).toEqual(new Map([...one].sort()));
    expect(new Set([...one.values()].map((p) => `${p.x},${p.y}`)).size).toBe(drawing.nodes.length);
  });

  it("finds by name, interface address, leaving address, holding network and written network", () => {
    expect(search(model, "juliet").matches).toEqual(["tn-b"]);
    expect(search(model, "192.0.2.67").matches).toEqual(["tn-s"]);
    expect(search(model, "198.51.100.254").matches).toEqual([EXIT]);
    expect(search(model, "192.0.2.70")).toMatchObject({ matches: [junctionId("ts-lan")], summary: "1 match: no unit holds the address; it lies in 192.0.2.64/27" });
    expect([...search(model, "192.0.2.0/30").matches].sort()).toEqual(["tn-a", "tn-b"]);
    expect(search(model, "nothing").summary).toBe("No device, address or network on the map matches.");
    expect(search(model, "  ").matches).toEqual([]);
  });

  it("lights a chosen node's neighbours and keeps filtered-out units out with their places", () => {
    expect([...neighbourhood(model, "tn-s")].sort()).toEqual([junctionId("ts-lan"), "tn-a", "tn-b", "tn-s"].sort());
    expect(neighbourhood(model, "tn-z").size).toBe(1);
    const only = visibleIds(model, drawing, (u) => u.vendor === "check_point");
    expect([...only].sort()).toEqual([junctionId("ts-lan"), "tn-a"].sort());
    expect(visibleIds(model, drawing, () => false, new Set(["tn-b"])).has(EXIT)).toBe(true);
  });

  it("lays a path over the map in hop order, to where it leaves the known network", () => {
    const overlay = pathOverlay(model, LEAVES, "b1");
    expect(overlay.steps.map((s) => s.nodeId)).toEqual(["tn-a", "tn-b"]);
    expect(overlay.leavesAfter).toBe("tn-b");
    expect(overlay.leavesTo).toBe(EXIT);
    expect(overlay.end).toBe("Leaves the known network after FW-JULIET-06 (to 198.51.100.254).");
    const lit = mapEdges({ model, drawing, visible: new Set(drawing.nodes.map((n) => n.id)), selected: null, overlay })
      .filter((e) => e.data?.lit).map((e) => e.data?.kind).sort();
    expect(lit).toEqual(["exit", "pair"]);
    expect(pathOverlay(model, pathResult({ branches: [] }), null).steps).toEqual([]);
  });

  it("says each thing the snapshot could not say", () => {
    expect(countsLine(SNAPSHOT, new Date())).toBe(
      "4 firewall devices read, 4 units on the map · 4 networks · 1 place where paths leave the known network · oldest device data 3 d ago · map built 12 h ago");
    expect(gapLines({ ...SNAPSHOT, cut: { units: 3, networks: 0, links: 0, exits: 0 } })).toEqual([
      "1 device with no inventory read: its links are UNKNOWN.",
      "1 unit with no route read: where its paths leave is UNKNOWN.",
      "The drawing is cut to its size limit: +3 more units, +0 more networks, +0 more interface links, +0 more leaving places are not shown.",
    ]);
  });
});

describe("the Network map screen", () => {
  it("draws firewalls, a switch and an unread place with its route count", async () => {
    themed();
    expect(await screen.findByTestId("map-node-tn-a")).toHaveTextContent("FW-TANGO-04");
    expect(screen.getByTestId("map-node-tn-a").querySelector("[data-shape]")).toHaveAttribute("data-shape", "firewall");
    expect(screen.getByTestId("map-node-tn-s").querySelector("[data-shape]")).toHaveAttribute("data-shape", "switch");
    expect(screen.getByTestId(`map-node-${EXIT}`)).toHaveTextContent("Unread device · 7 routes");
    expect(screen.getByTestId("map-node-tn-a")).toHaveTextContent("1 own network");
    expect(screen.getByTestId("map-counts")).toHaveTextContent("1 place where paths leave the known network");
  });

  it("draws 400 units", async () => {
    const nodes = Array.from({ length: 400 }, (_, i) => node(`tn-${i}`, i % 5 ? "check_point" : "cisco_nxos", `FW-TANGO-${i}`));
    const networks = Array.from({ length: 399 }, (_, i) => net(`ts-${i}`, `192.0.2.${(i % 64) * 4}/30`, [`tn-${Math.floor(i / 8)}`, `tn-${i + 1}`]));
    getTopologyMap.mockResolvedValue({ ...SNAPSHOT, nodes, networks, links: [], exits: [] });
    themed();
    await waitFor(() => expect(document.querySelectorAll('[data-testid^="map-node-tn-"]')).toHaveLength(400));
  });

  it("centres and highlights what a search finds", async () => {
    themed();
    await screen.findByTestId("map-node-tn-a");
    fireEvent.change(screen.getByLabelText("Search name, address or network"), { target: { value: "192.0.2.67" } });
    expect(stateOf("tn-s")).toBe("match");
    expect(stateOf("tn-a")).toBe("normal");
    expect(screen.getByTestId("network-map-canvas")).toHaveAttribute("data-centred", "tn-s");
    expect(screen.getByTestId("map-search-summary")).toHaveTextContent("1 match");
  });

  it("choosing a device fades the rest and opens its interfaces, routes and links", async () => {
    themed();
    fireEvent.click(await screen.findByTestId("map-node-tn-b"));
    expect(stateOf("tn-b")).toBe("selected");
    expect(stateOf("tn-a")).toBe("neighbour");
    expect(stateOf("tn-z")).toBe("faded");
    const panel = within(screen.getByTestId("map-panel"));
    expect(panel.getByRole("heading", { name: "FW-JULIET-06" })).toBeInTheDocument();
    expect(panel.getByText(/data read/)).toHaveTextContent("3 d ago");
    expect(panel.getByRole("table", { name: "Interfaces" })).toHaveTextContent("198.51.100.0/24");
    expect(panel.getByRole("link", { name: "Device page" })).toHaveAttribute("href", "/m/inventory/devices?device_id=dev-tn-b");
    expect(await panel.findByRole("link", { name: "Policy" })).toHaveAttribute("href", "/m/policy/rules?device_id=dev-tn-b");
    expect(panel.getByRole("link", { name: "Trace from here" })).toHaveAttribute("href", "/m/policy/trace?mode=path#ingress=tn-b");
    const routes = await panel.findByRole("table", { name: "Routes" });
    expect(routes).toHaveTextContent("203.0.113.0/24");
    expect(panel.getByText(/more routes were not sent/)).toHaveTextContent("+1 more routes");
    fireEvent.change(panel.getByLabelText("Filter routes"), { target: { value: "connected" } });
    expect(panel.getByRole("table", { name: "Routes" })).not.toHaveTextContent("198.51.100.254");
    fireEvent.click(panel.getByRole("button", { name: "Close the panel" }));
    expect(screen.queryByTestId("map-panel")).not.toBeInTheDocument();
    expect(stateOf("tn-z")).toBe("normal");
  });

  it("says routes are UNKNOWN when none were read, and that no policy names the device", async () => {
    getRoutes.mockResolvedValue({ snapshot_id: "tps-1", node_id: "tn-z", total: 0, cut: 0, routes: [] });
    themed();
    fireEvent.click(await screen.findByTestId("map-node-tn-z"));
    expect(await screen.findByText("Routes UNKNOWN: none were read for this unit.")).toBeInTheDocument();
    expect(await screen.findByText("No stored policy names this device.")).toBeInTheDocument();
    expect(screen.getByText("Interfaces UNKNOWN: none were read for this unit.")).toBeInTheDocument();
  });

  const trace = async (result: PathResult) => {
    queryPath.mockResolvedValue(result);
    themed();
    await screen.findByTestId("map-node-tn-a");
    fireEvent.change(screen.getByLabelText("Source"), { target: { value: "198.51.100.130" } });
    fireEvent.change(screen.getByLabelText("Destination"), { target: { value: "203.0.113.9" } });
    fireEvent.click(screen.getByRole("button", { name: "Trace on the map" }));
    return screen.findByTestId("map-path");
  };

  it("draws the traced path with the existing query: hops in order and where it leaves the known network", async () => {
    const summary = await trace(LEAVES);
    expect(queryPath).toHaveBeenCalledWith({ src: "198.51.100.130", dst: "203.0.113.9", protocol: "tcp", port: 443 });
    expect(within(summary).getAllByRole("listitem").map((li) => li.textContent?.split(":")[0])).toEqual(["FW-TANGO-04", "FW-JULIET-06"]);
    expect(summary).toHaveTextContent("Leaves the known network after FW-JULIET-06");
    expect(stateOf("tn-a")).toBe("path");
    expect(stateOf(EXIT)).toBe("path");
    expect(stateOf("tn-z")).toBe("faded");
    expect(screen.getByTestId("map-node-tn-b")).toHaveTextContent("Hop 2 · Leaves the known network");
    fireEvent.click(screen.getByRole("button", { name: "Clear path" }));
    expect(stateOf("tn-z")).toBe("normal");
  });

  it("marks where a path is blocked, in words as well as colour", async () => {
    const summary = await trace(BLOCKED);
    expect(summary).toHaveTextContent("Blocked at FW-JULIET-06 (hop 2).");
    expect(stateOf("tn-b")).toBe("blocked");
    expect(screen.getByTestId("map-node-tn-b")).toHaveTextContent("BLOCKED");
  });

  it("does not draw a path computed on another snapshot", async () => {
    queryPath.mockResolvedValue({ ...BLOCKED, snapshot_id: "tps-2" });
    themed();
    await screen.findByTestId("map-node-tn-a");
    fireEvent.change(screen.getByLabelText("Source"), { target: { value: "198.51.100.130" } });
    fireEvent.change(screen.getByLabelText("Destination"), { target: { value: "203.0.113.9" } });
    fireEvent.click(screen.getByRole("button", { name: "Trace on the map" }));
    expect(await screen.findByText("The path is from a newer map")).toBeInTheDocument();
    expect(stateOf("tn-b")).toBe("normal");
  });

  it("filters by vendor and by site label, and says how much is hidden", async () => {
    themed();
    await screen.findByTestId("map-node-tn-a");
    fireEvent.click(screen.getByRole("button", { name: "Palo Alto" }));
    expect(screen.queryByTestId("map-node-tn-a")).not.toBeInTheDocument();
    expect(screen.getByTestId("map-search-summary")).toHaveTextContent("Showing 1 of 4 units");
    fireEvent.click(screen.getByRole("button", { name: "Palo Alto" }));
    fireEvent.click(await screen.findByRole("button", { name: "Site ▾" }));
    fireEvent.click(await screen.findByRole("menuitemcheckbox", { name: /Site One/ }));
    expect(screen.getByTestId("map-search-summary")).toHaveTextContent("Showing 1 of 4 units");
    expect(screen.getByTestId("map-node-tn-a")).toBeInTheDocument();
  });

  it("holds the same data as a list every row of which the keyboard reaches and opens", async () => {
    themed();
    await screen.findByTestId("map-node-tn-a");
    fireEvent.click(screen.getByRole("button", { name: "List" }));
    const units = screen.getByRole("table", { name: "Units on the map" });
    for (const name of ["FW-TANGO-04", "FW-JULIET-06", "SW-BRAVO-02", "FW-MIKE-09"]) {
      const row = within(units).getByRole("button", { name });
      expect(row.tagName).toBe("BUTTON");
      expect(row).not.toHaveAttribute("tabindex", "-1");
    }
    expect(screen.getByRole("table", { name: "Places where paths leave the known network" })).toHaveTextContent("198.51.100.254");
    expect(screen.getByRole("table", { name: "Shared networks" })).toHaveTextContent("192.0.2.64/27");
    const mike = within(units).getByRole("button", { name: "FW-MIKE-09" });
    mike.focus();
    expect(document.activeElement).toBe(mike);
    fireEvent.click(mike);
    expect(within(screen.getByTestId("map-panel")).getByRole("heading", { name: "FW-MIKE-09" })).toBeInTheDocument();
  });

  it("shows a masked session what the server masked and says how to type a query", async () => {
    vi.mocked(api.responsesAreMasked).mockReturnValue(true);
    getTopologyMap.mockResolvedValue({
      ...SNAPSHOT,
      nodes: SNAPSHOT.nodes.map((n, i) => ({ ...n, members: n.members.map((m) => ({ ...m, hostname: `FW-ROMEO-0${i + 1}` })) })),
    });
    themed();
    expect(await screen.findByTestId("map-node-tn-a")).toHaveTextContent("FW-ROMEO-01");
    expect(document.body.textContent).not.toContain("SW-BRAVO-02");
    expect(screen.getByText(/This session sees masked names and addresses/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Search name, address or network"), { target: { value: "romeo-02" } });
    expect(stateOf("tn-b")).toBe("match");
  });

  it("states an unbuilt topology and a refused read as what they are", async () => {
    getTopologyMap.mockResolvedValue({ status: "NOT_BUILT", nodes: [], networks: [], links: [], exits: [] });
    const first = themed();
    expect(await screen.findByText("Topology not built")).toBeInTheDocument();
    first.unmount();
    getTopologyMap.mockRejectedValue({ status: 403, message: "ACTION_REFUSED" });
    themed();
    expect(await screen.findByText(/This account cannot view or change it/)).toBeInTheDocument();
  });
});

describe("Trace from here", () => {
  it("carries only an opaque unit id, in the fragment", () => {
    expect(traceFromUnitHref("tn-9")).toBe("/m/policy/trace?mode=path#ingress=tn-9");
    expect(parseTraceIngress("#ingress=tn-9")).toBe("tn-9");
    expect(parseTraceIngress("#ingress=a b")).toBeNull();
    expect(parseTraceIngress("#tuple=192.0.2.1,192.0.2.2,tcp,443")).toBeNull();
    expect(parseTraceIngress("#ingress=")).toBeNull();
  });
});
