import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { SessionContext } from "../src/auth/SessionContext";
import { TopologyPanel } from "../src/product-modules/policy/pathanalysis/TopologyPanel";
import * as api from "../src/auth/adminApi";
import type { ApiError, TopologyConflictView, TopologyOverrideView, TopologySnapshotView } from "../src/auth/adminApi";

vi.mock("../src/auth/adminApi", async (importOriginal) => ({
  ...await importOriginal<typeof import("../src/auth/adminApi")>(),
  getTopology: vi.fn(),
  getTopologyOverrides: vi.fn(),
  getTopologyExits: vi.fn(),
  revokeTopologyOverride: vi.fn(),
  rebuildTopology: vi.fn(),
  responsesAreMasked: vi.fn(() => false),
}));

const getTopology = vi.mocked(api.getTopology);
const getOverrides = vi.mocked(api.getTopologyOverrides);
const getExits = vi.mocked(api.getTopologyExits);
const revoke = vi.mocked(api.revokeTopologyOverride);
const responsesAreMasked = vi.mocked(api.responsesAreMasked);
const refusal = (status: number, body: Record<string, unknown>): ApiError => ({ status, body });
const wrap = (node: React.ReactNode, permissions?: string[]) => (
  <ThemeProvider theme={m3Theme}>
    {permissions
      ? <SessionContext.Provider value={{ displayName: "Synthetic user", roleTokens: [], permissions, onSignOut: vi.fn() }}>{node}</SessionContext.Provider>
      : node}
  </ThemeProvider>);

const conflict = (id: string, kind: string, resolution = "OPEN"): TopologyConflictView =>
  ({ conflict_id: id, conflict_kind: kind, resolution, device_id: "dev-tango-04", peer_device_id: null, context: "vrf-a", network: "192.0.2.0/24", node_ids: [] });
const built = (conflicts: TopologyConflictView[], extra: Partial<TopologySnapshotView> = {}): TopologySnapshotView => ({
  status: "BUILT", snapshot_id: "snap-1", built_at: "2026-12-05T08:00:00Z", held_is_latest: true,
  counts: { conflicts: conflicts.length, overrides_applied: 1, overrides_unmatched: 1 },
  conflicts, nodes: [], segments: [], attachments: [], ...extra,
});
const override = (id: string, status: string, extra: Partial<TopologyOverrideView> = {}): TopologyOverrideView => ({
  override_id: id, override_action: "FORCE_LINK", link_kind: "L3_LINK",
  a: { device_id: "dev-tango-04", context: "vrf-a", interface_name: "eth1" },
  b: { device_id: "dev-juliet-06", context: "vrf-b", interface_name: "eth2" },
  assumed_subnet: "198.51.100.0/24", reason_code: "VERIFIED_CABLING", created_at: "2026-12-01T00:00:00Z", revoked_at: null,
  orphaned: false, override_status: status, no_match_reason: null, ...extra,
});

async function open() {
  fireEvent.click(screen.getByTestId("topology-panel-toggle"));
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date("2026-12-05T12:00:00Z"));
  getTopology.mockReset(); getOverrides.mockReset(); revoke.mockReset();
  vi.mocked(api.rebuildTopology).mockReset();
  responsesAreMasked.mockReturnValue(false);
  getOverrides.mockResolvedValue({ overrides: [] });
  getExits.mockReset();
  getExits.mockResolvedValue({ status: "BUILT", total_routes: 0, unplaced_routes: 0, units_without_routes: 0, devices_without_inventory: 0, exits: [] });
});
afterEach(() => { vi.useRealTimers(); vi.restoreAllMocks(); });

describe("TopologyPanel", () => {
  it("fetches nothing until it is opened", async () => {
    getTopology.mockResolvedValue(built([]));
    render(wrap(<TopologyPanel />));
    expect(getTopology).not.toHaveBeenCalled();
    expect(getOverrides).not.toHaveBeenCalled();
    expect(screen.queryByTestId("topology-conflicts")).toBeNull();
    await open();
    expect(await screen.findByTestId("topology-conflicts")).toBeInTheDocument();
    expect(getTopology).toHaveBeenCalledTimes(1);
    expect(getOverrides).toHaveBeenCalledTimes(1);
  });

  it("lists the exit addresses in the server's order with the cap counted", async () => {
    getTopology.mockResolvedValue(built([]));
    const row = (i: number) => ({ address: `192.0.2.${i}`, network: "192.0.2.0/24", route_count: 100 - i, firewall_count: 2, default_route: i === 1, vsx_link: false, share_percent: 3.5 });
    getExits.mockResolvedValue({ status: "BUILT", total_routes: 2000, unplaced_routes: 0, units_without_routes: 0, devices_without_inventory: 0, exits: Array.from({ length: 27 }, (_, i) => row(i + 1)) });
    render(wrap(<TopologyPanel />));
    await open();
    const section = await screen.findByTestId("topology-exits");
    expect(section).toHaveTextContent("27 next-hop addresses");
    expect(section).toHaveTextContent("+2 more");
    const rows = within(section).getAllByRole("row");
    expect(rows).toHaveLength(26);
    expect(rows[1]).toHaveTextContent("192.0.2.1");
    expect(rows[1]).toHaveTextContent("yes");
  });

  it("exits that cannot be read are UNKNOWN, not an empty list", async () => {
    getTopology.mockResolvedValue(built([]));
    getExits.mockRejectedValue(new Error("synthetic"));
    render(wrap(<TopologyPanel />));
    await open();
    expect(await screen.findByTestId("topology-exits-unknown")).toBeInTheDocument();
  });

  it("not built: says so in words, offers the rebuild button, lists no conflicts", async () => {
    getTopology.mockResolvedValue({ status: "NOT_BUILT", nodes: [], segments: [], attachments: [], latest_snapshot: null, held_is_latest: false });
    render(wrap(<TopologyPanel />));
    await open();
    expect(await screen.findByText(/NOT_BUILT: no topology is held/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Rebuild topology from the stored inventory" })).toBeInTheDocument();
    expect(screen.queryByTestId("topology-conflicts")).toBeNull();
  });

  it("built: prints the evidence age, the counts and a newer-build sentence only when held_is_latest is false", async () => {
    getTopology.mockResolvedValue(built([conflict("c-1", "HA_ROUTE_DRIFT")], { held_is_latest: false }));
    render(wrap(<TopologyPanel />));
    await open();
    const header = await screen.findByTestId("topology-header");
    expect(header).toHaveTextContent("Evidence age: 4 h ago.");
    expect(header).toHaveTextContent("1 conflict in the held topology");
    expect(header).toHaveTextContent("1 overrides applied, 1 unmatched");
    expect(header).toHaveTextContent("A newer stored build exists than the one held");
    expect(header).not.toHaveTextContent(/healthy|correct/i);
  });

  it("built and latest: no newer-build sentence", async () => {
    getTopology.mockResolvedValue(built([]));
    render(wrap(<TopologyPanel />));
    await open();
    expect(await screen.findByText("The held topology records no conflicts.")).toBeInTheDocument();
    expect(screen.queryByText(/A newer stored build/)).toBeNull();
  });

  it("groups conflicts by kind with counts, a plain meaning and OPEN / OVERRIDDEN words; an unknown kind prints raw", async () => {
    getTopology.mockResolvedValue(built([
      conflict("c-1", "DUPLICATE_PRIVATE_PREFIX"), conflict("c-2", "DUPLICATE_PRIVATE_PREFIX", "OVERRIDDEN"),
      conflict("c-3", "OVERRIDE_NO_MATCH"), conflict("c-4", "FUTURE_KIND"),
    ]));
    render(wrap(<TopologyPanel />));
    await open();
    const dup = await screen.findByText(/DUPLICATE_PRIVATE_PREFIX: 2 conflicts \(1 open, 1 resolved by an override\)/);
    const group = dup.closest("[data-kind]") as HTMLElement;
    expect(within(group).getByText(/same private network number/)).toBeInTheDocument();
    const rows = group.querySelectorAll("li");
    expect(rows[0]).toHaveAttribute("data-resolution", "OPEN");
    expect(rows[0]).toHaveTextContent("192.0.2.0/24 · context vrf-a · OPEN · device dev-tango-04");
    expect(rows[1]).toHaveAttribute("data-resolution", "OVERRIDDEN");
    expect(rows[1]).toHaveTextContent("resolved by an override in this build");
    expect(screen.getByText(/OVERRIDE_NO_MATCH: 1 conflict /)).toBeInTheDocument();
    const unknown = screen.getByText(/FUTURE_KIND: 1 conflict /).closest("[data-kind]") as HTMLElement;
    expect(within(unknown).getByText("No description for this conflict kind.")).toBeInTheDocument();
  });

  it("caps one kind at 25 rows and prints +N more", async () => {
    getTopology.mockResolvedValue(built(Array.from({ length: 26 }, (_, i) => conflict(`c-${i}`, "DUPLICATE_ADDRESS"))));
    render(wrap(<TopologyPanel />));
    await open();
    const group = (await screen.findByText(/DUPLICATE_ADDRESS: 26 conflicts/)).closest("[data-kind]") as HTMLElement;
    expect(group.querySelectorAll("li")).toHaveLength(25);
    expect(within(group).getByText("+1 more")).toBeInTheDocument();
  });

  it("lists overrides of every status with its sentence, note and creator for an unmasked session, and the revoked ones in the sub-list", async () => {
    getTopology.mockResolvedValue(built([]));
    getOverrides.mockResolvedValue({ overrides: [
      override("ovr-1", "APPLIED", { override_note: "synthetic note", created_by: "synthetic-admin" }),
      override("ovr-2", "NO_EFFECT"),
      override("ovr-3", "NO_MATCH", { no_match_reason: "DEVICE_REMOVED" }),
      override("ovr-4", "PENDING_REBUILD"),
      override("ovr-5", "REVOKED", { revoked_at: "2026-12-04T12:00:00Z" }),
    ] });
    render(wrap(<TopologyPanel />));
    await open();
    const table = await screen.findByTestId("topology-overrides");
    expect(within(table).getByText("The override changes nothing in this build.")).toBeInTheDocument();
    expect(within(table).getByText(/Reason: DEVICE_REMOVED\./)).toBeInTheDocument();
    expect(within(table).getByText(/Revoke it or re-create it against the current inventory/)).toBeInTheDocument();
    expect(within(table).getByText("Not in the held topology until it is rebuilt.")).toBeInTheDocument();
    expect(within(table).getByText("Note: synthetic note")).toBeInTheDocument();
    expect(within(table).getByText("Created by synthetic-admin")).toBeInTheDocument();
    expect(within(table).getAllByText(/^(APPLIED|NO_EFFECT|NO_MATCH|PENDING_REBUILD)$/)).toHaveLength(4);
    expect(table.querySelector('tr[data-override="ovr-5"]')).toBeNull();
    const revoked = screen.getByTestId("topology-revoked");
    expect(revoked).toHaveTextContent("ovr-5");
    expect(revoked).toHaveTextContent("24 h ago");
  });

  it("caps the override table at 50 rows with +N more", async () => {
    getTopology.mockResolvedValue(built([]));
    getOverrides.mockResolvedValue({ overrides: Array.from({ length: 51 }, (_, i) => override(`ovr-${i}`, "APPLIED")) });
    render(wrap(<TopologyPanel />));
    await open();
    const table = await screen.findByTestId("topology-overrides");
    expect(table.querySelectorAll("tbody tr")).toHaveLength(50);
    expect(within(table).getByText("+1 more")).toBeInTheDocument();
  });

  it("a masked session sees it read-only: no revoke, no rebuild, no note, no creator", async () => {
    responsesAreMasked.mockReturnValue(true);
    getTopology.mockResolvedValue({ status: "NOT_BUILT", nodes: [], segments: [], attachments: [] });
    getOverrides.mockResolvedValue({ overrides: [override("ovr-1", "APPLIED", { override_note: "leaked", created_by: "leaked-user" })] });
    render(wrap(<TopologyPanel />));
    await open();
    await screen.findByTestId("topology-overrides");
    expect(screen.queryByRole("button", { name: /Revoke/ })).toBeNull();
    expect(screen.queryByRole("button", { name: /Rebuild/ })).toBeNull();
    expect(screen.queryByText(/leaked/)).toBeNull();
  });

  it("a session without the Admin plane sees no revoke button; with it, one per non-revoked override", async () => {
    getTopology.mockResolvedValue(built([]));
    getOverrides.mockResolvedValue({ overrides: [override("ovr-1", "APPLIED"), override("ovr-2", "REVOKED", { revoked_at: "2026-12-04T12:00:00Z" })] });
    const first = render(wrap(<TopologyPanel />, ["Operations"]));
    await open();
    await screen.findByTestId("topology-overrides");
    expect(screen.queryByRole("button", { name: /Revoke/ })).toBeNull();
    first.unmount();
    render(wrap(<TopologyPanel />, ["Admin"]));
    await open();
    await screen.findByTestId("topology-overrides");
    expect(screen.getAllByRole("button", { name: /^Revoke / })).toHaveLength(1);
  });

  it("revoke: confirms naming the override, sends one POST, reloads the overrides and shows the rebuild hint and button", async () => {
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(true);
    getTopology.mockResolvedValue(built([]));
    getOverrides.mockResolvedValueOnce({ overrides: [override("ovr-1", "APPLIED")] })
      .mockResolvedValue({ overrides: [override("ovr-1", "REVOKED", { revoked_at: "2026-12-05T11:59:00Z" })] });
    revoke.mockResolvedValue({ override_id: "ovr-1", override_status: "REVOKED" });
    render(wrap(<TopologyPanel />));
    await open();
    fireEvent.click(await screen.findByRole("button", { name: "Revoke ovr-1" }));
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(confirm.mock.calls[0][0]).toContain("ovr-1");
    expect(confirm.mock.calls[0][0]).toContain("changes only at the next rebuild");
    expect(await screen.findByText("Revoked; rebuild the topology to apply it.")).toBeInTheDocument();
    expect(revoke).toHaveBeenCalledTimes(1);
    expect(revoke).toHaveBeenCalledWith("ovr-1");
    await waitFor(() => expect(getOverrides).toHaveBeenCalledTimes(2));
    expect(screen.getByRole("button", { name: "Rebuild topology from the stored inventory" })).toBeInTheDocument();
    expect(await screen.findByTestId("topology-revoked")).toHaveTextContent("ovr-1");
    expect(screen.queryByRole("button", { name: "Revoke ovr-1" })).toBeNull();
  });

  it("a declined confirmation sends nothing", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(false);
    getTopology.mockResolvedValue(built([]));
    getOverrides.mockResolvedValue({ overrides: [override("ovr-1", "APPLIED")] });
    render(wrap(<TopologyPanel />));
    await open();
    fireEvent.click(await screen.findByRole("button", { name: "Revoke ovr-1" }));
    expect(revoke).not.toHaveBeenCalled();
  });

  it.each([
    ["403", refusal(403, { code: "WRONG_ROLE" }), "Only a Security Administrator can revoke an override; nothing was revoked."],
    ["401", refusal(401, { code: "UNAUTHENTICATED" }), "The session is not signed in; nothing was revoked."],
    ["409 code", refusal(409, { code: "OVERRIDE_ALREADY_REVOKED" }), "This override was already revoked (OVERRIDE_ALREADY_REVOKED); reload to see it."],
    ["other", refusal(500, { code: "BOOM" }), "The revoke was refused (BOOM); nothing was revoked."],
  ])("revoke refusal %s: prints the code in words and keeps the row", async (_name, error, word) => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    getTopology.mockResolvedValue(built([]));
    getOverrides.mockResolvedValue({ overrides: [override("ovr-1", "APPLIED")] });
    revoke.mockRejectedValue(error);
    render(wrap(<TopologyPanel />));
    await open();
    fireEvent.click(await screen.findByRole("button", { name: "Revoke ovr-1" }));
    expect(await screen.findByText(word)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Revoke ovr-1" })).toBeInTheDocument();
    expect(screen.queryByText("Revoked; rebuild the topology to apply it.")).toBeNull();
    expect(getOverrides).toHaveBeenCalledTimes(1);
  });

  it("a double click sends one request", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    getTopology.mockResolvedValue(built([]));
    getOverrides.mockResolvedValue({ overrides: [override("ovr-1", "APPLIED")] });
    let release: (v: { override_id: string; override_status: string }) => void = () => {};
    revoke.mockReturnValue(new Promise((resolve) => { release = resolve; }));
    render(wrap(<TopologyPanel />));
    await open();
    const button = await screen.findByRole("button", { name: "Revoke ovr-1" });
    fireEvent.click(button);
    fireEvent.click(button);
    fireEvent.click(screen.getByRole("button", { name: "Revoking…" }));
    expect(revoke).toHaveBeenCalledTimes(1);
    await act(async () => { release({ override_id: "ovr-1", override_status: "REVOKED" }); });
  });

  it("a topology read failure prints UNKNOWN, never an empty list", async () => {
    getTopology.mockRejectedValue(new Error("down"));
    render(wrap(<TopologyPanel />));
    await open();
    expect(await screen.findByText("UNKNOWN: the topology could not be read.")).toBeInTheDocument();
    expect(screen.queryByTestId("topology-conflicts")).toBeNull();
    expect(screen.queryByText("The held topology records no conflicts.")).toBeNull();
  });

  it("an unexpected answer shape prints UNKNOWN as well", async () => {
    getTopology.mockResolvedValue({ status: "BUILT" } as unknown as TopologySnapshotView);
    render(wrap(<TopologyPanel />));
    await open();
    expect(await screen.findByText("UNKNOWN: the topology could not be read.")).toBeInTheDocument();
  });

  it("an overrides read failure prints UNKNOWN for the overrides and keeps the conflicts", async () => {
    getTopology.mockResolvedValue(built([conflict("c-1", "HA_ROUTE_DRIFT")]));
    getOverrides.mockRejectedValue(new Error("down"));
    render(wrap(<TopologyPanel />));
    await open();
    expect(await screen.findByText("UNKNOWN: the link overrides could not be read.")).toBeInTheDocument();
    expect(screen.getByText(/HA_ROUTE_DRIFT: 1 conflict /)).toBeInTheDocument();
  });

  it("always prints the create-command line", async () => {
    getTopology.mockResolvedValue(built([]));
    render(wrap(<TopologyPanel />));
    await open();
    expect(await screen.findByText("Overrides are created with the command topology-override-add (see the CLI reference).")).toBeInTheDocument();
  });
});

describe("revokeTopologyOverride request", () => {
  it("posts to the URL-encoded revoke route without a body", async () => {
    vi.useRealTimers();
    const original = await vi.importActual<typeof import("../src/auth/adminApi")>("../src/auth/adminApi");
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ override_id: "ovr/1", override_status: "REVOKED" }), { status: 200, headers: { "Content-Type": "application/json" } }));
    vi.stubGlobal("fetch", fetchMock);
    try {
      await original.revokeTopologyOverride("ovr/1");
    } finally { vi.unstubAllGlobals(); }
    const calls = (fetchMock.mock.calls as unknown as [string, RequestInit][]).filter(([url]) => url.includes("/revoke"));
    expect(calls).toHaveLength(1);
    expect(calls[0][0]).toBe("/api/v2/topology/overrides/ovr%2F1/revoke");
    expect(calls[0][1].method).toBe("POST");
    expect(calls[0][1].body).toBeUndefined();
  });
});
